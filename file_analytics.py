"""Single-pass, bounded regular-file analytics. Filename suffixes are heuristics."""
import os
import re
import time
from collections import defaultdict

TYPES = {
    "Video": "mp4 mov mkv avi webm m4v mpg mpeg 3gp wmv flv",
    "Images": "jpg jpeg png heic heif gif webp tiff tif bmp svg raw dng cr2 nef avif",
    "Audio": "mp3 m4a wav flac aac ogg opus aiff aif",
    "Documents": "pdf doc docx ppt pptx xls xlsx pages numbers keynote txt md rtf epub odt",
    "Archives / installers": "zip tar gz bz2 xz 7z rar dmg pkg iso tgz zst",
    "Source code": "py js jsx ts tsx c h cpp hpp swift go rs java kt rb php css html sql sh ipynb m mm",
    "Structured data": "json jsonl csv xml yaml yml toml parquet plist",
    "Databases": "db sqlite sqlite3 wal db3 mdb",
    "AI models": "gguf safetensors onnx mlmodel pt pth ckpt",
    "Binaries / libraries": "exe dll dylib so a o bin class jar wasm",
    "Fonts": "ttf otf woff woff2",
    "Logs": "log",
}
EXT_TYPE = {x: k for k, values in TYPES.items() for x in values.split()}
AGE = ("0–30 days", "30–90 days", "90–365 days", "365+ days", "Future / unknown")
PERSONAL = {"Personal media", "Movies", "Pictures", "Documents", "Other user files", "Archives / installers"}


def extension(name):
    suffix = os.path.splitext(name)[1].lower().lstrip(".")
    if not suffix:
        return "(no extension)"
    # Bound the key space and avoid treating opaque hashes or long names as types.
    return suffix if re.fullmatch(r"[a-z0-9_+-]{1,12}", suffix) else "(other suffix)"


def file_type(name, ext, category):
    if ext == "(no extension)":
        if category == "AI models / AI data" and name.startswith("sha256-"):
            return "AI model blobs (path heuristic)"
        return "No extension"
    return EXT_TYPE.get(ext, "Other")


def age_bucket(mtime, reference):
    if mtime is None or not isinstance(mtime, (int, float)) or not 0 < mtime <= reference:
        return AGE[4]
    days = (reference - mtime) / 86400
    return AGE[0 if days < 30 else 1 if days < 90 else 2 if days < 365 else 3]


def packed(v):
    return {"allocated_bytes": v[0], "logical_bytes": v[1], "entries": v[2]}


class FileAnalytics:
    def __init__(self, top_factory, share=False):
        self.reference = time.time()
        self.share = share
        self.data = {scope: {key: defaultdict(lambda: [0, 0, 0])
                            for key in ("extensions", "types", "ages", "type_age")}
                     for scope in ("all", "personal")}
        self.old_personal = top_factory(30)
        self.ext_truncated = False

    @staticmethod
    def add_value(bucket, key, size):
        v = bucket[key]
        v[0] += size.allocated
        v[1] += size.logical
        v[2] += size.entries

    def observe(self, name, path, category, st, size):
        if not size.entries:
            return
        ext = extension(name)
        kind = file_type(name, ext, category)
        if self.share and ext not in EXT_TYPE and not ext.startswith("("):
            ext = "(other suffix)"
        age = age_bucket(getattr(st, "st_mtime", None), self.reference)
        personal = category in PERSONAL
        for scope in ("all", "personal") if personal else ("all",):
            d = self.data[scope]
            # Every regular file still counts; pool rare additional suffixes.
            key = ext
            if key not in d["extensions"] and len(d["extensions"]) >= 2048:
                key = "(other suffixes)"
                self.ext_truncated = True
            self.add_value(d["extensions"], key, size)
            self.add_value(d["types"], kind, size)
            self.add_value(d["ages"], age, size)
            self.add_value(d["type_age"], (kind, age), size)
        if personal and age == AGE[3]:
            self.old_personal.add(path, size)

    def export(self, path_value):
        result = {}
        for scope, groups in self.data.items():
            out = {}
            for k in ("extensions", "types", "ages"):
                out[k] = [{"label": key, **packed(v)} for key, v in sorted(groups[k].items(), key=lambda x: (-x[1][0], x[0]))]
            out["type_age"] = [{"type": key[0], "age": key[1], **packed(v)}
                               for key, v in sorted(groups["type_age"].items())]
            out["total"] = packed([sum(v[i] for v in groups["types"].values()) for i in range(3)])
            result[scope] = out
        return {"version": 1, "reference_unix": self.reference, "basis": "unique regular files; suffix-based type; modification time",
                "extension_limit_reached": self.ext_truncated, "scopes": result,
                "old_personal_files": [{"path": path_value(p), "allocated_bytes": a, "logical_bytes": l}
                                       for _, p, a, l in self.old_personal.rows()]}
