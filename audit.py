#!/usr/bin/env python3
"""Read-only macOS storage audit. Python 3.8+, standard library only.

Default: scan the APFS Data volume once, without following links or mounts.
Prints to stdout; progress to stderr. --share redacts every filesystem path.
No network, deletion, automatic privilege escalation or arbitrary file-content reads.
Optional --model-details reads small Ollama manifest metadata only.
"""
import argparse
import errno
import hashlib
import heapq
import json
import os
import plistlib
import stat
import sqlite3
import subprocess
import sys
import time
import threading
import resource
import datetime
from xml.parsers.expat import ExpatError
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from file_analytics import FileAnalytics
import diagnostics, file_index, reports, atexit, uuid, tempfile, re
import power

GIB = 1024 ** 3
SYSTEM_ROOTS = {"private", "System", "usr", "bin", "sbin", "cores", "etc", "var"}
DEP_NAMES = {"node_modules", ".venv", "venv", ".git", "__pycache__", ".next",
             ".turbo", ".gradle", ".tox", ".pytest_cache", ".mypy_cache"}
DEV_HOME = {".npm", ".nvm", ".pnpm-store", ".yarn", ".vscode", ".vscode-insiders",
            ".cargo", ".rustup", ".gradle", ".m2", ".docker", ".pyenv",
            ".rbenv", ".bun", ".cocoapods", ".conda", ".local", ".gem"}
AI_HOME = {".ollama", ".lmstudio", ".cache/huggingface", ".cache/torch",
           ".cache/whisper", ".cache/ollama", ".cache/lm-studio"}
MEDIA = {".mp4", ".mov", ".mkv", ".avi", ".heic", ".jpg", ".jpeg", ".png",
         ".webp", ".raw", ".dng", ".wav", ".mp3", ".m4a", ".flac", ".webm"}
ARCHIVES = {".zip", ".tar", ".gz", ".xz", ".7z", ".rar", ".dmg", ".iso", ".pkg"}
DOCS = {".pdf", ".doc", ".docx", ".ppt", ".pptx", ".xls", ".xlsx", ".txt", ".md"}

@dataclass
class Size:
    allocated: int = 0
    logical: int = 0
    entries: int = 0
    def add(self, other):
        self.allocated += other.allocated
        self.logical += other.logical
        self.entries += other.entries

def fmt(n):
    if n is None:
        return "unavailable"
    if abs(n) >= GIB:
        return f"{n / GIB:,.2f} GiB"
    if abs(n) >= 1024 ** 2:
        return f"{n / 1024 ** 2:,.2f} MiB"
    if abs(n) >= 1024:
        return f"{n / 1024:,.2f} KiB"
    return f"{n:,} B"

class Top:
    """Bounded heap; deterministic ordering for ties."""
    def __init__(self, limit, logical=False):
        self.limit = limit
        self.logical = logical
        self.heap = []
    def add(self, path, size):
        key = size.logical if self.logical else size.allocated
        if key <= 0:
            return
        item = (key, path, size.allocated, size.logical)
        if len(self.heap) < self.limit:
            heapq.heappush(self.heap, item)
        elif item > self.heap[0]:
            heapq.heapreplace(self.heap, item)
    def rows(self):
        return sorted(self.heap, reverse=True)

def home_tail(p):
    return p[2:] if len(p) >= 2 and p[0] == "Users" and p[1] != "Shared" else None

def library_tail(p):
    h = home_tail(p)
    if h and h[0] == "Library":
        return h[1:]
    if p and p[0] == "Library":
        return p[1:]
    return None

def app_root(p):
    """Outer application bundle in an Applications tree."""
    h = home_tail(p)
    q = h if h is not None else p
    return bool(q and q[0] == "Applications" and q[-1].lower().endswith(".app"))

def classify(p, inherited, is_dir):
    """One category per entry. Recognized roots inherit classification."""
    if inherited is not None:
        return inherited, inherited
    if not p:
        return "Filesystem root", None
    h = home_tail(p)
    lib = library_tail(p)
    if p[0] == "Applications" or (h and h[0] == "Applications"):
        return "Installed applications", "Installed applications"
    if h:
        h2 = "/".join(h[:2])
        if h[0] in AI_HOME or h2 in AI_HOME:
            return "AI models / AI data", "AI models / AI data"
        if h[0] in DEV_HOME and h[0] != ".cache":
            return "Developer tools / data", "Developer tools / data"
        if h[0] == ".Trash":
            return "Trash", "Trash"
        # Allow known AI subdirectories within ~/.cache to override generic cache.
        if h[0] == ".cache" and len(h) > 1:
            return "Caches", "Caches"
    if lib:
        first = lib[0]
        if first == "Developer" or first in {"Python", "Android", "pnpm"}:
            return "Developer tools / data", "Developer tools / data"
        if first == "Application Support" and len(lib) > 1:
            if lib[1].lower() in {"ollama", "lm studio", "lmstudio", "huggingface"}:
                return "AI models / AI data", "AI models / AI data"
            if lib[1] in {"MobileSync"}:
                return "Device backups", "Device backups"
            if lib[1] in {"Code", "Cursor", "Docker", "JetBrains"}:
                return "Developer tools / data", "Developer tools / data"
        if first == "Caches" and len(lib) > 1:
            return "Caches", "Caches"
        if first in {"Containers", "Group Containers", "Application Support",
                     "Preferences", "Saved Application State", "HTTPStorages",
                     "WebKit", "Safari", "Logs", "Cookies"} and len(lib) > 1:
            return "Application data", "Application data"
        if first == "Mobile Documents" or first == "CloudStorage":
            return "Cloud-sync data (local)", "Cloud-sync data (local)"
        return "Other Library data", None
    if p[0] == "opt" or p[:2] == ("usr", "local"):
        return "Developer tools / data", "Developer tools / data"
    if is_dir and p[-1] in DEP_NAMES and p[0] == "Users":
        return "Project dependencies / build / Git", "Project dependencies / build / Git"
    if p[0] == "Users":
        if h and h[0] == "Pictures":
            return "Pictures", None
        if h and h[0] == "Movies":
            return "Movies", None
        if not is_dir:
            ext = os.path.splitext(p[-1])[1].lower()
            if ext in MEDIA:
                return "Personal media", None
            if ext in ARCHIVES:
                return "Archives / installers", None
            if ext in DOCS:
                return "Documents", None
        if h and h[0] == ".cache":
            return "Caches", None
        return "Other user files", None
    if p[0] in SYSTEM_ROOTS:
        return "System-managed Data files", None
    return "Other Data volume files", None

def detail_group(p):
    """Rank immediate app-data/cache owners, plus outer dependency roots."""
    lib = library_tail(p)
    h = home_tail(p)
    if lib and len(lib) == 2:
        if lib[0] == "Application Support" and lib[1].lower() in {"ollama", "lm studio", "lmstudio", "huggingface"}:
            return "AI locations"
        if lib[0] == "Caches":
            return "Cache owners"
        if lib[0] in {"Application Support", "Containers", "Group Containers",
                      "HTTPStorages", "WebKit", "Logs"}:
            return "App-data owners"
    if h and (len(h) == 1 and h[0] in AI_HOME or "/".join(h) in AI_HOME):
        return "AI locations"
    if h and len(h) == 2 and h[0] == ".cache":
        return "Cache owners"
    if (h and len(h) == 1 and h[0] in DEV_HOME) or (lib and len(lib) == 1 and lib[0] in {"Developer", "Python", "Android", "pnpm"}) or p in {("opt","homebrew"),("usr","local")}:
        return "Developer locations"
    return None

VERSION = "8.0.0"
DEFAULT_ROOT = "/System/Volumes/Data"
SCHEMA_VERSION = 2
CACHE_NAMES = {"cache", "caches", "code cache", "gpucache", "shadercache",
               "grshadercache", "crx_cache", "_cacache", "_npx"}
BUILD_NAMES = {".next", ".turbo", "__pycache__", ".pytest_cache", ".mypy_cache"}
RUNTIME_NAMES = {"node_modules", ".venv", "venv", ".tox", ".gradle"}
APP_ALIASES = {
    "chrome": "Google Chrome", "google chrome": "Google Chrome",
    "com.google.chrome": "Google Chrome", "googleupdater": "Google (shared)",
    "google": "Google (shared)", "code": "Visual Studio Code",
    "visual studio code": "Visual Studio Code", "com.microsoft.vscode": "Visual Studio Code",
    "mathworks": "MATLAB", "matlab": "MATLAB", "lghub": "Logitech G HUB",
    "logi": "Logitech G HUB", "logitech g hub": "Logitech G HUB",
    "telegram desktop": "Telegram", "telegram": "Telegram", "spotify": "Spotify",
    "com.spotify.client": "Spotify", "docker": "Docker", "com.docker.docker": "Docker",
    "ollama": "Ollama", "codex": "Codex", "com.openai.codex": "Codex",
    "codex-runtimes": "Codex", "chatgpt": "ChatGPT", "com.openai.chat": "ChatGPT",
    "notion": "Notion", "obsidian": "Obsidian", "obs": "OBS",
    "obs-studio": "OBS", "zoom.us": "Zoom", "us.zoom.xos": "Zoom",
    "slack": "Slack", "raycast": "Raycast", "com.raycast.macos": "Raycast",
    "github desktop": "GitHub Desktop", "cursor": "Cursor", "gemini": "Gemini",
}
NOTES = [
    "Sizes are integer bytes. Allocated = st_blocks * 512; logical = st_size.",
    "Hard links are attributed to the first path encountered; APFS clones are not deduplicated.",
    "Allocated sizes are not guaranteed reclaimable bytes. Snapshots, clones, compression and concurrent changes affect storage.",
    "App ownership and cleanup candidates are path-based heuristics, not permission to delete.",
    "Rankings and app summaries overlap the disjoint categories; never add them together.",
    "The tree is bounded. Other entries include omitted children, direct files and directory metadata.",
    "Partial scans are not a full-volume reconciliation. A missing ranked path is not evidence of deletion.",
    "No files are deleted or modified. Optional JSON/history output writes only the requested report paths.",
]

def size_json(sz):
    return {"allocated_bytes": sz.allocated, "logical_bytes": sz.logical, "entries": sz.entries}

def safe_app(name):
    if name.lower().startswith("matlab_r"):
        return "MATLAB"
    return APP_ALIASES.get(name.lower(), name)

def owner_for(parts, parent, is_dir, in_app):
    """Only infer ownership at recognizable boundaries, not per leaf."""
    if not parts:
        return None
    if not in_app and is_dir and app_root(parts):
        return (safe_app(parts[-1][:-4]), "binary", "bundle")
    if parent and parent[1] == "binary":
        return parent
    h = home_tail(parts)
    lib = library_tail(parts)
    if h and len(h) == 1:
        known = {".ollama": ("Ollama", "models"), ".vscode": ("Visual Studio Code", "extensions"),
                 ".vscode-insiders": ("VS Code Insiders", "extensions"),
                 ".codex": ("Codex", "data"), ".docker": ("Docker", "data")}
        if h[0] in known:
            name, component = known[h[0]]
            return (name, component, "path")
    if lib and len(lib) == 2 and lib[0] in {"Application Support", "Containers", "Group Containers", "Caches", "Logs", "WebKit", "HTTPStorages", "Preferences"}:
        name = APP_ALIASES.get(lib[1].lower())
        if name:
            component = "cache" if lib[0] == "Caches" else "data"
            return (name, component, "shared" if name == "Google (shared)" else "path")
    if lib and len(lib) == 3 and lib[0] in {"Application Support", "Caches"} and lib[1].lower() == "google":
        name = APP_ALIASES.get(lib[2].lower())
        if name:
            return (name, "cache" if lib[0] == "Caches" else "data", "path" if name != "Google (shared)" else "shared")
    if h and len(h) == 2 and h[0] == ".cache" and h[1] in APP_ALIASES:
        return (APP_ALIASES[h[1]], "cache", "path")
    if parent and is_dir:
        if parts[-1].lower() in CACHE_NAMES and parent[1] not in {"models", "binary"}:
            return (parent[0], "cache", parent[2])
        if parts[-1] == "OptGuideOnDeviceModel" and parent[0] == "Google Chrome":
            return (parent[0], "on-device AI model", "path")
    return parent

def classify_v2(parts, inherited, is_dir, owner):
    if owner and owner[1] == "on-device AI model":
        return "AI models / AI data", "AI models / AI data"
    if owner and owner[1] == "cache":
        return "Caches", "Caches"
    h = home_tail(parts)
    if is_dir and h and len(h) == 2 and h[0] == ".npm" and h[1] in {"_cacache", "_npx"}:
        return "Caches", "Caches"
    return classify(parts, inherited, is_dir)

def cleanup_for(parts, category, owner, is_dir, parent):
    # Candidate roots never overlap. A parent candidate wins even if descendants differ.
    if parent or not parts:
        return parent
    name = parts[-1]
    h = home_tail(parts)
    lib = library_tail(parts)
    if owner and owner[1] == "binary":
        return None
    if is_dir:
        if h and len(h) == 1 and h[0] == ".Trash":
            return ("review", "Trash", "Review contents and empty Trash only after checking.")
        if h and len(h) == 1 and h[0] == ".ollama":
            return ("review", "Local models", "Use ollama list, then remove individual unused models via Ollama; never delete shared blobs manually.")
        if owner and owner[1] == "on-device AI model":
            return ("review", "Browser AI model", "Inspect Chrome on-device model settings; model may be downloaded again.")
        if h and len(h) == 2 and h[0] == ".npm" and h[1] in {"_cacache", "_npx"}:
            return ("regenerable", "npm downloads / npx cache", "Use npm cache tools; cached packages may need downloading again.")
        if category == "Caches":
            if lib and len(lib) == 2 and lib[0] == "Caches" and lib[1].lower() in {"homebrew", "pip"}:
                return ("regenerable", "Package-manager cache", "Use the package manager's supported cleanup command; downloads may be needed again.")
            # Do not mark an entire system cache or app profile for removal.
            if h and ((lib and len(lib) == 2 and lib[0] == "Caches") or
                      (len(h) == 2 and h[0] == ".cache")):
                return ("review", "User cache", "Prefer the owning application's cache controls. Some caches contain offline content.")
            if owner and name.lower() in CACHE_NAMES and (h or owner[0] == "Logitech G HUB"):
                return ("review", "Application cache", "Quit the app and use supported cache management; app may restore these files.")
        if h and not (lib or owner) and category != "System-managed Data files":
            if name in RUNTIME_NAMES:
                return ("review", "Project dependency / environment", "Remove only if reproducible from lockfiles or requirements; rebuild before use.")
            if name in BUILD_NAMES:
                return ("regenerable", "Build / interpreter artifact", "Rebuild from source; keep project source and configurations.")
    elif h and h[0] in {"Desktop", "Movies", "Downloads"} and category in {"Personal media", "Movies"} and name.lower().startswith("screen recording"):
        return ("move", "Screen recording", "Move to external storage after verifying the copy; keep originals until verified.")
    return None

class Tree:
    """Global bound, no per-subtree tree copies. Ancestors outrank equal-sized descendants."""
    def __init__(self, count, min_bytes, depth):
        self.count, self.min_bytes, self.depth = count, min_bytes, depth
        self.heap = []
    def add(self, parts, size):
        if not parts or len(parts) > self.depth or size.allocated < self.min_bytes:
            return
        item = (size.allocated, -len(parts), parts, size.logical, size.entries)
        if len(self.heap) < self.count:
            heapq.heappush(self.heap, item)
        elif item > self.heap[0]:
            heapq.heapreplace(self.heap, item)
    def export(self, audit):
        sizes = {(): audit.total}
        for a, _, p, l, n in self.heap:
            sizes[p] = Size(a, l, n)
        children = defaultdict(list)
        for p in sizes:
            if p:
                parent = p[:-1]
                while parent not in sizes:
                    parent = parent[:-1]
                children[parent].append(p)
        def node(p):
            path = os.path.join(audit.root, *p)
            size = sizes[p]
            kids = sorted(children[p], key=lambda q: (-sizes[q].allocated, q))
            shown = Size()
            for q in kids: shown.add(sizes[q])
            remainder = Size(size.allocated - shown.allocated, size.logical - shown.logical, size.entries - shown.entries)
            return {"path": audit.path_value(path), "name": audit.path_value(path) if audit.share else (p[-1] if p else os.path.basename(audit.root) or "/"),
                    **size_json(size), "other": size_json(remainder),
                    "children": [node(q) for q in kids]}
        return node(())

def usage():
    r = resource.getrusage(resource.RUSAGE_SELF)
    return {"user_cpu_seconds": round(r.ru_utime, 4), "system_cpu_seconds": round(r.ru_stime, 4),
            "peak_rss_bytes": int(r.ru_maxrss * (1 if sys.platform == "darwin" else 1024))}

class Monitor:
    """One lightweight heartbeat thread. Slow syscall tracking is bounded."""
    def __init__(self, audit, interval, slow):
        self.audit, self.interval, self.slow = audit, interval, slow
        self.stop_event = threading.Event()
        self.thread = None
        self.operation = ("starting", audit.root, time.monotonic())
        self.trace = []
        self.slow_heap = []
        self.slow_count = 0
        self.dropped_samples = 0
        self.operations = defaultdict(lambda: [0, 0.0, 0.0])
        self.prev = (0.0, 0)
        self.start_usage = usage()
        self.progress_path = None
    def begin(self, op, path):
        now = time.monotonic()
        self.operation = (op, path, now)
        return now
    def end(self, op, path, start):
        now = time.monotonic()
        elapsed = now - start
        self.operation = ("processing", path, now)
        row = self.operations[op]
        row[0] += 1
        row[1] += elapsed
        row[2] = max(row[2], elapsed)
        if elapsed >= self.slow:
            self.slow_count += 1
            item = (elapsed, self.slow_count, op, path, start-self.audit.start)
            if len(self.slow_heap) < 100:
                heapq.heappush(self.slow_heap, item)
            elif item > self.slow_heap[0]:
                heapq.heapreplace(self.slow_heap, item)
    def call(self, op, path, fn, *args, **kwargs):
        start = self.begin(op, path)
        try:
            return fn(*args, **kwargs)
        finally:
            self.end(op, path, start)
    def sample(self, display=False):
        a = self.audit
        now = time.monotonic()
        elapsed = now-a.start
        prev_time, prev_count = self.prev
        rate = (a.visited-prev_count) / max(0.001, elapsed-prev_time)
        self.prev = (elapsed, a.visited)
        op, path, started = self.operation
        row = {"elapsed_seconds": round(elapsed, 3), "entries": a.visited,
               "regular_files": a.regular, "directories": a.directories,
               "allocated_bytes": a.total.allocated, "errors": sum(a.errors.values()),
               "entries_per_second": round(rate, 1), **usage(),
               "operation": op, "operation_path": a.path_value(path),
               "operation_age_seconds": round(max(0, now-started), 3)}
        if len(self.trace) < 2048:
            self.trace.append(row)
        else:
            self.dropped_samples += 1
        if self.progress_path:
            # Same private, generated job directory; publish atomically for local viewer.
            temp=None
            try:
                fd,temp=tempfile.mkstemp(prefix=".atlas-progress-",dir=self.progress_path.parent)
                with os.fdopen(fd,"w") as f:
                    json.dump({"samples":self.trace[-180:],"phase":"traversal"},f,ensure_ascii=True)
                    if os.geteuid()==0 and "SUDO_UID" in os.environ:os.fchown(f.fileno(),int(os.environ["SUDO_UID"]),int(os.environ["SUDO_GID"]))
                os.replace(temp,self.progress_path);temp=None
            except OSError:pass
            finally:
                if temp:
                    try:os.unlink(temp)
                    except OSError:pass
        if display:
            msg = (f"{elapsed:7.1f}s | {a.visited:>10,} entries | {rate:>8,.0f}/s | "
                   f"{fmt(a.total.allocated)} | RSS peak {fmt(row['peak_rss_bytes'])} | errors {row['errors']}")
            if row["operation_age_seconds"] >= self.slow:
                msg += f" | waiting {row['operation_age_seconds']:.1f}s: {op} {a.label(path)}"
            print(msg, file=sys.stderr, flush=True)
    def start(self):
        self.sample()
        if self.interval:
            def loop():
                while not self.stop_event.wait(self.interval):
                    self.sample(True)
            self.thread = threading.Thread(target=loop, daemon=True)
            self.thread.start()
    def stop(self):
        self.stop_event.set()
        if self.thread:
            self.thread.join()
        self.sample()
    def export(self):
        a = self.audit
        now = usage()
        return {"engine": a.engine,
                "metadata_strategy": ("readdir_fstatat_batched" if a.native_eager else
                                      "readdir_batched_lstat_filtered" if a.native is not None else "scandir_lstat"),
                "native_batches": a.native.batches if a.native is not None else 0,
                "native_records": a.native.records if a.native is not None else 0,
                "scan_seconds": round(a.scan_seconds, 4),
                "total_seconds": round(time.monotonic()-a.start, 4),
                "entries_per_second": round(a.visited/max(0.000001, a.scan_seconds), 2),
                "user_cpu_seconds": round(now["user_cpu_seconds"]-self.start_usage["user_cpu_seconds"], 4),
                "system_cpu_seconds": round(now["system_cpu_seconds"]-self.start_usage["system_cpu_seconds"], 4),
                "peak_rss_bytes": now["peak_rss_bytes"],
                "slow_operation_threshold_seconds": self.slow,
                "slow_operation_count": self.slow_count,
                "slow_operations": [{"duration_seconds": round(d, 4), "operation": op,
                                     "path": a.path_value(p), "start_seconds": round(t, 4)}
                                    for d, _, op, p, t in sorted(self.slow_heap, reverse=True)],
                "operation_totals": {op: {"calls": v[0], "seconds": round(v[1], 4),
                                          "max_seconds": round(v[2], 4)} for op, v in sorted(self.operations.items())},
                "progress_samples": self.trace,
                "dropped_samples": self.dropped_samples,
                "top_level_timings": sorted(a.top_timings, key=lambda x: -x["seconds"])}

def profile_allows(parts, profile, includes):
    if not parts or profile == "full":
        return True
    if profile == "custom":
        return any(parts[:len(q)] == q or q[:len(parts)] == parts for q in includes)
    if parts[0] == "Users":
        if profile == "cleanup" or len(parts) <= 2:
            return True
        h = parts[2:]
        names = DEV_HOME | RUNTIME_NAMES | BUILD_NAMES | {".ollama", ".lmstudio", ".cache", ".supabase", ".codex",
                            "Developer", "Projects", "Desktop", "Documents", "Downloads"}
        if h[0] in names:
            return True
        if h[0] == "Library":
            return len(h) == 1 or h[1] in {"Developer", "Python", "Android", "pnpm", "Caches", "Application Support"}
        return False
    if parts[0] == "Applications":
        return profile == "cleanup"
    for q in [("opt",), ("usr", "local"), ("Library", "Developer"), ("Library", "Caches"),
              ("Library", "Application Support"), ("Library", "Logs")]:
        if parts[:len(q)] == q or q[:len(parts)] == parts:
            return True
    return False


@dataclass
class Frame:
    path: str
    parts: tuple
    iterator: object
    size: Size
    locked: object
    inside_app: bool
    inside_dep: bool
    group: object = None
    extra_group: object = None
    owner: object = None
    candidate: object = None
    candidate_root: bool = False
    entered: float = 0.0
    start_entries: int = 0

class Audit:
    def __init__(self, root, limit=25, progress=5, share=False, profile="full", includes=(), tree_nodes=1500, tree_min=4*1024**2, tree_depth=16, slow=0.5, model_details=False, engine="python"):
        self.root = os.path.abspath(root)
        self.limit = limit
        self.progress = progress
        self.share = share
        self.salt = os.urandom(16)
        self.categories = defaultdict(Size)
        self.root_groups = defaultdict(Size)
        self.home_groups = Top(limit)
        self.dependency_types = defaultdict(Size)
        self.groups = defaultdict(lambda: Top(limit))
        self.files = Top(limit)
        self.logical_files = Top(limit, logical=True)
        self.folders = Top(limit)
        self.errors = Counter()
        self.examples = []
        self.error_examples_by_type = defaultdict(list)
        self.links = set()
        self.duplicate_links = 0
        self.skipped_mounts = 0
        self.visited = 0
        self.directories = 0
        self.regular = 0
        self.symlinks = 0
        self.start = time.monotonic()
        self.total = Size()
        self.profile, self.includes = profile, includes
        self.tree = Tree(tree_nodes, tree_min, tree_depth)
        self.apps = defaultdict(lambda: defaultdict(Size))
        self.app_sources = defaultdict(set)
        self.cleanup_totals = defaultdict(Size)
        self.cleanup_top = Top(limit)
        self.cleanup_metadata = {}
        self.pruned_count = 0
        self.pruned_examples = []
        self.top_timings = []
        self.scan_seconds = 0
        self.model_details = model_details
        self.model_names = []
        self.model_blobs = {}
        self.model_truncated = False
        self.model_errors = 0
        self.engine = engine
        self.native = None
        if engine == "native":
            from native_scan import NativeBackend
            self.native = NativeBackend()
        self.native_eager = self.native is not None and profile == "full"
        self.file_analytics = FileAnalytics(Top, share)
        self.file_index = None
        self.monitor = Monitor(self, progress, slow)

    def path_value(self, path):
        if self.share:
            digest = hashlib.blake2s(os.fsencode(path), key=self.salt, digest_size=10).hexdigest()
            return "path#" + digest
        return path

    def label(self, path):
        return json.dumps(self.path_value(path), ensure_ascii=True)

    def add_candidate(self, path, size, candidate):
        self.cleanup_top.add(path, size)
        # Retain metadata only for entries currently in the bounded heap.
        if any(item[1] == path for item in self.cleanup_top.heap):
            self.cleanup_metadata[path] = candidate
        if len(self.cleanup_metadata) > self.limit * 2:
            keep = {item[1] for item in self.cleanup_top.heap}
            self.cleanup_metadata = {k: v for k, v in self.cleanup_metadata.items() if k in keep}


    def error(self, path, exc):
        key = errno.errorcode.get(getattr(exc, "errno", None), type(exc).__name__)
        self.errors[key] += 1
        if len(self.examples) < 12:
            self.examples.append((path, key))
        if len(self.error_examples_by_type[key]) < 4:
            self.error_examples_by_type[key].append({"path": self.path_value(path),
                                                    "elapsed_seconds": round(time.monotonic()-self.start,4)})

    def count(self, p, st, category, owner=None, candidate=None):
        # Deduplicate non-directory hard links, including symlinks where applicable.
        if not stat.S_ISDIR(st.st_mode) and st.st_nlink > 1:
            key = (st.st_dev, st.st_ino)
            if key in self.links:
                self.duplicate_links += 1
                return Size()
            self.links.add(key)
        sz = Size(st.st_blocks * 512, st.st_size, 1)
        self.total.add(sz)
        self.categories[category].add(sz)
        self.root_groups[p[0] if p else "(root)"].add(sz)
        if owner:
            self.apps[owner[0]][owner[1]].add(sz)
        if candidate:
            self.cleanup_totals[candidate[0]].add(sz)
        else:
            self.cleanup_totals["not flagged"].add(sz)
        return sz

    def open_dir(self, path, st):
        try:
            if self.native is not None:
                return self.monitor.call("native_open", path, self.native.open, path, st,
                                         self.monitor, eager=self.native_eager)
            return self.monitor.call("scandir_open", path, os.scandir, path)
        except OSError as exc:
            self.error(path, exc)
            return iter(())

    def finish(self, frame):
        iterator = frame.iterator
        if hasattr(iterator, "close"):
            iterator.close()
        if frame.parts:
            self.folders.add(frame.path, frame.size)
            self.tree.add(frame.parts, frame.size)
            if frame.candidate_root:
                self.add_candidate(frame.path, frame.size, frame.candidate)
            if len(frame.parts) == 1:
                self.top_timings.append({"path": self.path_value(frame.path), "seconds": round(time.monotonic()-frame.entered, 4),
                                         "new_entries": self.visited-frame.start_entries+1, **size_json(frame.size)})
            if len(frame.parts) == 3 and frame.parts[0] == "Users":
                self.home_groups.add(frame.path, frame.size)
            if frame.group:
                self.groups[frame.group].add(frame.path, frame.size)
                if frame.group == "Project dependency/build roots":
                    self.dependency_types[frame.parts[-1]].add(frame.size)
            if frame.extra_group:
                self.groups[frame.extra_group].add(frame.path, frame.size)

    def scan(self):
        st = self.monitor.call("root_stat", self.root, os.lstat, self.root)
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError("Scan root must be a real directory, not a symlink.")
        dev = st.st_dev
        root_sz = self.count((), st, "Filesystem root")
        self.visited = self.directories = 1
        stack = [Frame(self.root, (), self.open_dir(self.root, st), root_sz, None, False, False)]
        try:
            while stack:
                frame = stack[-1]
                try:
                    entry = (next(frame.iterator) if self.native is not None else
                             self.monitor.call("directory_next", frame.path, next, frame.iterator))
                except (StopIteration, OSError) as exc:
                    if isinstance(exc, OSError):
                        self.error(frame.path, exc)
                    self.finish(frame)
                    stack.pop()
                    if stack:
                        stack[-1].size.add(frame.size)
                    continue
                self.visited += 1
                parts = frame.parts + (entry.name,)
                if not profile_allows(parts, self.profile, self.includes):
                    self.pruned_count += 1
                    if len(self.pruned_examples) < 50:
                        self.pruned_examples.append(self.path_value(entry.path))
                    continue
                try:
                    st = (entry.stat(follow_symlinks=False) if self.native_eager else
                          self.monitor.call("entry_stat", entry.path, entry.stat, follow_symlinks=False))
                except OSError as exc:
                    self.error(entry.path, exc)
                    continue
                if self.file_index and (st.st_dev,st.st_ino)==self.file_index.identity:
                    continue
                if st.st_dev != dev:
                    self.skipped_mounts += 1
                    continue
                kind = st.st_mode
                is_dir = stat.S_ISDIR(kind)
                # Resolve only at directory boundaries; files inherit app ownership.
                owner = owner_for(parts, frame.owner, is_dir, frame.inside_app) if is_dir or (frame.owner is None and len(parts) <= 5) else frame.owner
                if owner and owner != frame.owner:
                    sources = self.app_sources[owner]
                    if len(sources) < 12: sources.add(entry.path)
                if not is_dir and frame.locked is not None and owner == frame.owner:
                    category = locked = frame.locked
                else:
                    category, locked = classify_v2(parts, frame.locked, is_dir, owner)
                candidate = frame.candidate
                if candidate is None and (is_dir or entry.name.lower().startswith("screen recording")):
                    candidate = cleanup_for(parts, category, owner, is_dir, None)
                sz = self.count(parts, st, category, owner, candidate)
                if is_dir:
                    self.directories += 1
                    is_app = app_root(parts) and not frame.inside_app
                    is_dep = entry.name in DEP_NAMES and not frame.inside_dep and parts[0] == "Users" and not frame.inside_app
                    group = "Installed app bundles" if is_app else ("Project dependency/build roots" if is_dep else detail_group(parts))
                    # An AI app-support directory belongs in both diagnostic views.
                    lib = library_tail(parts)
                    extra = "App-data owners" if group == "AI locations" and lib and lib[0] == "Application Support" else None
                    if group == "AI locations" and home_tail(parts) and home_tail(parts)[0] == ".cache":
                        extra = "Cache owners"
                    entered = time.monotonic()
                    stack.append(Frame(entry.path, parts, self.open_dir(entry.path, st), sz, locked,
                                       frame.inside_app or is_app, frame.inside_dep or is_dep, group, extra,
                                       owner, candidate, bool(candidate and not frame.candidate), entered, self.visited))
                else:
                    if stat.S_ISREG(kind):
                        self.regular += 1
                        self.file_analytics.observe(entry.name, entry.path, category, st, sz)
                        if self.file_index:
                            self.file_index.add(entry.path,entry.name,category,owner,st,sz)
                        self.files.add(entry.path, sz)
                        self.logical_files.add(entry.path, sz)
                        if len(parts) >= 6 and parts[2] == ".ollama":
                            self.observe_model(parts, entry.path, st, sz)
                        if candidate and not frame.candidate:
                            self.add_candidate(entry.path, sz, candidate)
                    elif stat.S_ISLNK(kind):
                        self.symlinks += 1
                    # Rank large loose files directly in named data/cache owner roots too.
                    group = detail_group(parts)
                    if group:
                        self.groups[group].add(entry.path, sz)
                    if len(parts) == 3 and parts[0] == "Users":
                        self.home_groups.add(entry.path, sz)
                    frame.size.add(sz)
        finally:
            for frame in stack:
                if hasattr(frame.iterator, "close"):
                    frame.iterator.close()
        self.scan_seconds = time.monotonic()-self.start
        return self.total

    def observe_model(self, parts, path, st, sz):
        # Path-derived model names even without reading manifests. Optional bounded JSON metadata access.
        if len(parts) < 6 or parts[0] != "Users" or parts[2:4] != (".ollama", "models"):
            return
        if parts[4] == "blobs" and len(parts) == 6:
            if self.model_details and len(self.model_blobs) < 8192:
                self.model_blobs[(parts[1], parts[-1])] = sz.allocated
            elif self.model_details:
                self.model_truncated = True
            return
        if parts[4] != "manifests" or len(parts) < 8:
            return
        if len(self.model_names) >= 512:
            self.model_truncated = True
            return
        name = "/".join(parts[5:-1])+":"+parts[-1]
        record = {"name": self.path_value(name) if self.share else name, "path": self.path_value(path),
                  "allocated_bytes": None, "_user": parts[1], "_digests": []}
        if self.model_details and st.st_size <= 1024**2:
            started = self.monitor.begin("ollama_manifest_read", path)
            try:
                fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
                with os.fdopen(fd, "rb") as f:
                    current = os.fstat(f.fileno())
                    if (current.st_ino, current.st_dev) != (st.st_ino, st.st_dev) or not stat.S_ISREG(current.st_mode):
                        raise ValueError("manifest changed")
                    raw = f.read(1024**2+1)
                    if len(raw) > 1024**2: raise ValueError("manifest too large")
                    data = json.loads(raw)
                for obj in [data.get("config") or {}, *(data.get("layers") or [])]:
                    digest = obj.get("digest", "")
                    if isinstance(digest, str) and digest.startswith("sha256:") and len(digest) == 71:
                        record["_digests"].append(digest.replace(":", "-", 1))
            except (OSError, ValueError, TypeError, AttributeError):
                self.model_errors += 1
            finally:
                self.monitor.end("ollama_manifest_read", path, started)
        self.model_names.append(record)

    def models(self):
        out = []
        for record in self.model_names:
            row = {k:v for k,v in record.items() if not k.startswith("_")}
            keys = [(record["_user"], d) for d in set(record["_digests"])]
            if keys and all(k in self.model_blobs for k in keys):
                row["allocated_bytes"] = sum(self.model_blobs[k] for k in keys)
            out.append(row)
        return sorted(out, key=lambda x: x["name"])

def diskutil_plist(*args):
    try:
        cp = subprocess.run(["/usr/sbin/diskutil", *args], capture_output=True,
                            check=True, timeout=30)
        return plistlib.loads(cp.stdout), None
    except (OSError, subprocess.SubprocessError, ValueError, plistlib.InvalidFileException, ExpatError) as exc:
        return None, type(exc).__name__

def integer(d, *keys):
    for key in keys:
        v = d.get(key)
        if isinstance(v, int) and not isinstance(v, bool):
            return v
    return None

def apfs_summary(info, apfs):
    """Interpret diskutil plist, never guess container from the first entry."""
    if not isinstance(info, dict) or not isinstance(apfs, dict):
        return None
    dev = info.get("DeviceIdentifier")
    ref = info.get("APFSContainerReference")
    for c in apfs.get("Containers", []):
        volumes = c.get("Volumes", [])
        for v in volumes:
            if (dev and v.get("DeviceIdentifier") == dev) or (
                ref and c.get("ContainerReference") == ref and v.get("MountPoint") == "/System/Volumes/Data"
            ):
                return c, v
    return None

def print_top(audit, title, top):
    print(f"\n=== {title} ===")
    print(f"{'Allocated':>14} {'Logical':>14}  Path")
    rows = top.rows()
    if not rows:
        print("(none found)")
    for _, path, allocated, logical in rows:
        print(f"{fmt(allocated):>14} {fmt(logical):>14}  {audit.label(path)}")

def print_report(audit):
    print(f"MAC STORAGE AUDIT V{VERSION} — read-only, one filesystem traversal")
    print("Profile:",audit.profile, "| explicitly excluded entries:",audit.pruned_count)
    print("Scan root:", audit.label(audit.root))
    try:
        fs = os.statvfs(audit.root)
        print("Filesystem available to caller (shared on APFS):", fmt(fs.f_bavail * fs.f_frsize))
    except OSError:
        print("Filesystem available: unavailable")
    print("Path mode:", "anonymous per-run IDs; no names" if audit.share else "local paths; review before sharing")
    print(f"Entries encountered: {audit.visited:,} | directories: {audit.directories:,} | "
          f"regular files: {audit.regular:,} | symlinks: {audit.symlinks:,}")
    print(f"Scan time: {audit.scan_seconds:.2f}s")
    print("Duplicate hard-link entries skipped:", audit.duplicate_links)
    print("Cross-device entries skipped:", audit.skipped_mounts)
    print("Total allocated:", fmt(audit.total.allocated))
    print("Total logical (includes directory metadata sizes):", fmt(audit.total.logical))
    print("\n=== DISJOINT CLASSIFICATION (one bucket per counted entry) ===")
    print(f"{'Allocated':>14} {'Logical':>14} {'Share':>7}  Category")
    for name, sz in sorted(audit.categories.items(), key=lambda x: x[1].allocated, reverse=True):
        share = sz.allocated / max(1, audit.total.allocated) * 100
        print(f"{fmt(sz.allocated):>14} {fmt(sz.logical):>14} {share:6.1f}%  {name}")
    print(f"{fmt(audit.total.allocated):>14} {fmt(audit.total.logical):>14}  100.0%  TOTAL")
    print("\n=== TOP-LEVEL DATA DIRECTORIES (disjoint, independent view) ===")
    for name, sz in sorted(audit.root_groups.items(), key=lambda x: x[1].allocated, reverse=True):
        # Standard top-level names are useful locally; anonymize all in --share.
        label = audit.label(os.path.join(audit.root, name))
        print(f"{fmt(sz.allocated):>14} {fmt(sz.logical):>14}  {label}")
    print_top(audit, "Largest immediate home entries (all users)", audit.home_groups)
    print("\n=== DEPENDENCY / BUILD ROOTS BY OUTERMOST TYPE ===")
    for name, sz in sorted(audit.dependency_types.items(), key=lambda x: x[1].allocated, reverse=True):
        print(f"{fmt(sz.allocated):>14} {fmt(sz.logical):>14}  {name}")
    print("\nDetailed rankings below overlap the categories and can overlap each other.")
    for group in ["Installed app bundles", "App-data owners", "Cache owners",
                  "Developer locations", "AI locations", "Project dependency/build roots"]:
        print_top(audit, group, audit.groups[group])
    print_top(audit, "Largest folders (nested; do not add together)", audit.folders)
    print_top(audit, "Largest regular files by allocated space", audit.files)
    print_top(audit, "Largest regular files by logical size", audit.logical_files)
    print("\n=== COVERAGE / ERRORS ===")
    print("Filesystem errors:", sum(audit.errors.values()))
    for key, number in audit.errors.most_common():
        print(f"  {key}: {number:,}")
    for path, key in audit.examples:
        print(f"  example {key}: {audit.label(path)}")
    if audit.errors:
        print("Scan incomplete: unreadable/disappearing entries may hide additional bytes.")
    print("Hard links are charged to the first encountered path; APFS clones are not deduplicated.")
    print("Logical size differs for sparse, compressed and cloud-placeholder files.")
    print("Classifications and app-owner names are path heuristics, not proof of ownership.")
    print("No scanned files were modified or deleted. Optional --model-details reads only known small Ollama manifests.")

def collect_allocation(root, audit):
    started = time.monotonic()
    out = {"available": False, "filesystem_available_bytes": None, "physical_disks": [], "volumes": [],
           "snapshots": {}, "errors": [], "metadata_seconds": 0.0, "data_residual_bytes": None}
    try:
        fs = os.statvfs(root)
        out["filesystem_available_bytes"] = fs.f_bavail * fs.f_frsize
    except OSError:
        out["errors"].append("statvfs unavailable")
    if sys.platform != "darwin" or root != DEFAULT_ROOT:
        out["errors"].append("APFS metadata requires default macOS Data root")
        out["metadata_seconds"] = round(time.monotonic()-started, 4)
        return out
    info, e1 = diskutil_plist("info", "-plist", root)
    apfs, e2 = diskutil_plist("apfs", "list", "-plist")
    physical, e3 = diskutil_plist("list", "-plist", "internal", "physical")
    if isinstance(physical, dict):
        for d in physical.get("AllDisksAndPartitions", []):
            out["physical_disks"].append({"capacity_bytes": integer(d,"Size","TotalSize"),
                "partitions": [{"type": part.get("Content","Partition"), "capacity_bytes": integer(part,"Size")}
                               for part in d.get("Partitions",[])]})
    elif e3:
        out["errors"].append("physical disk: "+e3)
    match = apfs_summary(info, apfs)
    if not match:
        out["errors"].append("Data container match: "+(e1 or e2 or "unrecognized plist schema"))
    else:
        c, data = match
        ceiling = integer(c,"CapacityCeiling")
        free = integer(c,"CapacityFree")
        used = integer(c,"CapacityInUse")
        if used is None and ceiling is not None and free is not None:
            used = ceiling-free
        data_used = integer(data,"CapacityInUse")
        out.update(available=True, container_capacity_bytes=ceiling, container_free_bytes=free,
                   container_allocated_bytes=used, data_allocated_bytes=data_used)
        for v in c.get("Volumes",[]):
            roles = v.get("Roles") or []
            if isinstance(roles,str): roles = [roles]
            out["volumes"].append({"role": "/".join(roles) if roles else "Unspecified role",
                                   "allocated_bytes": integer(v,"CapacityInUse")})
        sizes = [v["allocated_bytes"] for v in out["volumes"]]
        out["container_residual_bytes"] = used-sum(sizes) if used is not None and all(x is not None for x in sizes) else None
        # Only full-volume scope may report a residual; coverage limitations remain explicit.
        if data_used is not None and audit.profile == "full":
            out["data_residual_bytes"] = data_used-audit.total.allocated
        for path, role in [("/", "System"), (root, "Data")]:
            snaps, err = diskutil_plist("apfs","listSnapshots",path,"-plist")
            if snaps is None:
                snaps, err = diskutil_plist("apfs","listSnapshots","-plist",path)
            listing = snaps.get("Snapshots") if isinstance(snaps,dict) else None
            out["snapshots"][role] = len(listing) if isinstance(listing,list) else None
            if not isinstance(listing,list): out["errors"].append(role+" snapshots unavailable")
    out["metadata_seconds"] = round(time.monotonic()-started, 4)
    return out

def rank_json(audit, top):
    return [{"path": audit.path_value(p), "allocated_bytes": a, "logical_bytes": l}
            for _,p,a,l in top.rows()]

def make_report(audit, allocation):
    apps = []
    for name, parts in audit.apps.items():
        total = Size()
        components = []
        for component, sz in sorted(parts.items()):
            total.add(sz)
            matching = [(key, paths) for key, paths in audit.app_sources.items()
                        if key[:2] == (name,component)]
            # Some app roots are known bundle paths; associated data is heuristic.
            sources = [{"path": audit.path_value(p), "confidence":key[2]}
                       for key, paths in matching for p in sorted(paths)]
            components.append({"component":component, **size_json(sz), "sources":sources})
        apps.append({"name":audit.path_value(name) if audit.share else name,
                     **size_json(total),"components":components})
    apps.sort(key=lambda x:(-x["allocated_bytes"],x["name"]))
    candidates = []
    for _,path,a,l in audit.cleanup_top.rows():
        risk, kind, method = audit.cleanup_metadata[path]
        candidates.append({"path":audit.path_value(path),"allocated_bytes":a,"logical_bytes":l,
                           "risk":risk,"kind":kind,"recommendation":method})
    def classified(groups):
        return [{"category":k, **size_json(v)} for k,v in sorted(groups.items(),key=lambda x:(-x[1].allocated,x[0]))]
    rankings = {k:rank_json(audit,v) for k,v in sorted(audit.groups.items())}
    rankings.update(folders=rank_json(audit,audit.folders), files_allocated=rank_json(audit,audit.files),
                    files_logical=rank_json(audit,audit.logical_files), home_entries=rank_json(audit,audit.home_groups))
    return {"schema_version": SCHEMA_VERSION, "scanner_version": VERSION,
            "timestamp_utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "scope":{"root":audit.path_value(audit.root),"profile":audit.profile,
                     "partial":audit.profile!="full" or audit.root!=DEFAULT_ROOT,
                     "share":audit.share,"includes":[audit.path_value("/".join(q)) for q in audit.includes],
                     "excluded_entries":audit.pruned_count,"excluded_examples":audit.pruned_examples,
                     "cross_device_skips":audit.skipped_mounts},
            "summary":{**size_json(audit.total),"encountered_entries":audit.visited,
                       "directories":audit.directories,"regular_files":audit.regular,"symlinks":audit.symlinks,
                       "duplicate_hardlinks":audit.duplicate_links,"error_count":sum(audit.errors.values())},
            "apfs":allocation, "categories":classified(audit.categories),
            "root_groups":[{"path":audit.path_value(os.path.join(audit.root,k)),**size_json(v)}
                           for k,v in sorted(audit.root_groups.items(),key=lambda x:(-x[1].allocated,x[0]))],
            "dependency_types":classified(audit.dependency_types),"applications":apps,
            "rankings":rankings,"cleanup":{"summary":classified(audit.cleanup_totals),
                                          "candidates":candidates,"guaranteed_reclaimable_bytes":None},
            "tree":audit.tree.export(audit),
            "tree_settings":{"max_nodes_excluding_root":audit.tree.count,"minimum_allocated_bytes":audit.tree.min_bytes,
                             "max_depth":audit.tree.depth},
            "ollama":{"models":audit.models(),"details_enabled":audit.model_details,
                      "truncated":audit.model_truncated,"manifest_errors":audit.model_errors,
                      "note":"Model names derive from manifest paths. Referenced blob totals overlap if models share blobs."},
            "errors":{"counts":dict(sorted(audit.errors.items())),
                      "examples":[{"path":audit.path_value(p),"error":k} for p,k in audit.examples],
                      "examples_by_type":dict(sorted(audit.error_examples_by_type.items()))},
            "file_analytics":audit.file_analytics.export(audit.path_value),
            "performance":audit.monitor.export(), "notes":NOTES}

def compare_reports(current, previous):
    if previous.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("Comparison requires a V2 JSON report.")
    a,b = current["scope"],previous["scope"]
    same = all(a.get(k)==b.get(k) for k in ("root","profile","includes")) and not (a.get("share") or b.get("share"))
    if not same:
        return {"comparable":False,"reason":"Different roots/profiles/includes or anonymous path IDs."}
    p,q = current["performance"],previous["performance"]
    return {"comparable":True, "previous_timestamp_utc":previous.get("timestamp_utc"),
            "previous_scanner_version":previous.get("scanner_version"),
            "engine":p.get("engine","python"), "previous_engine":q.get("engine","python"),
            "scan_seconds_change":round(p["scan_seconds"]-q["scan_seconds"],3),
            "scan_speed_ratio":round(q["scan_seconds"]/max(p["scan_seconds"],1e-9),3),
            "entries_per_second_change":round(p["entries_per_second"]-q["entries_per_second"],2),
            "peak_rss_bytes_change":p["peak_rss_bytes"]-q["peak_rss_bytes"],
            "entries_change":current["summary"]["encountered_entries"]-previous["summary"]["encountered_entries"],
            "error_count_change":current["summary"]["error_count"]-previous["summary"]["error_count"],
            "allocated_bytes_change":current["summary"]["allocated_bytes"]-previous["summary"]["allocated_bytes"],
            "note":"Same requested scope does not guarantee equal filesystem contents, permissions or cache state."}

def print_v2(report):
    print("\n=== V2 APPLICATION FOOTPRINTS ===")
    for row in report["applications"][:30]:
        print(f"{fmt(row['allocated_bytes']):>14}  {json.dumps(row['name'])}")
        for comp in row["components"]:
            print(f"  {fmt(comp['allocated_bytes']):>12}  {comp['component']}")
    print("Ownership inferred from recognized paths. Shared Google data is reported separately.")
    print("\n=== CLEANUP CANDIDATES (NOT GUARANTEED RECLAIMABLE) ===")
    for row in report["cleanup"]["summary"]:
        print(f"{fmt(row['allocated_bytes']):>14}  {row['category']}")
    for row in report["cleanup"]["candidates"]:
        print(f"{fmt(row['allocated_bytes']):>14}  [{row['risk']}] {row['kind']}: {json.dumps(row['path'])}")
        print("  "+row["recommendation"])
    print("\n=== OLLAMA ===")
    for model in report["ollama"]["models"]:
        print(f"{fmt(model['allocated_bytes']):>14}  {json.dumps(model['name'])}")
    if not report["ollama"]["details_enabled"]:
        print("Model names from paths; use --model-details to read small known manifest files and estimate referenced blob sizes.")
    print("\n=== APFS ===")
    a=report["apfs"]
    for disk in a["physical_disks"]:
        print("Physical disk:", fmt(disk["capacity_bytes"]))
        for partition in disk["partitions"]:
            print(f"  {partition['type']}: {fmt(partition['capacity_bytes'])}")
    for key in ("container_capacity_bytes","container_allocated_bytes","container_free_bytes","data_allocated_bytes","data_residual_bytes","container_residual_bytes"):
        if key in a: print(key.replace("_bytes","").replace("_"," ").capitalize()+":",fmt(a[key]))
    for v in a["volumes"]:
        print(f"  {v['role']}: {fmt(v['allocated_bytes'])}")
    for role,n in a["snapshots"].items():
        print(f"  {role} snapshots: {n if n is not None else 'unavailable'} (not sized)")
    if report["scope"]["partial"]: print("PARTIAL SCAN: no full-volume reconciliation.")
    for err in a["errors"]: print("  "+err)
    p=report["performance"]
    print("\n=== STATISTICS & SLOW OPERATIONS ===")
    print(f"Version {VERSION} | engine {p.get('engine', 'python')} | scan {p['scan_seconds']:.3f}s | APFS {a['metadata_seconds']:.3f}s | total {p['total_seconds']:.3f}s")
    print(f"Entries/s: {p['entries_per_second']:,.0f} | CPU user {p['user_cpu_seconds']:.2f}s | system {p['system_cpu_seconds']:.2f}s | peak RSS {fmt(p['peak_rss_bytes'])}")
    print(f"Slow operations >= {p['slow_operation_threshold_seconds']}s: {p['slow_operation_count']}")
    for op,stats in p["operation_totals"].items():
        print(f"  {op:18} {stats['calls']:>12,} calls | {stats['seconds']:8.3f}s cumulative | {stats['max_seconds']:.3f}s max")
    for row in p["slow_operations"][:15]:
        print(f"  {row['start_seconds']:7.2f}s +{row['duration_seconds']:.3f}s {row['operation']}: {json.dumps(row['path'])}")
    print("Error examples by type (including rare timeouts):")
    for kind,rows in report["errors"]["examples_by_type"].items():
        for row in rows:
            print(f"  {row['elapsed_seconds']:7.2f}s {kind}: {json.dumps(row['path'])}")
    print("Top-level folder timings:")
    for row in p["top_level_timings"][:20]:
        print(f"  {row['seconds']:8.3f}s | {row['new_entries']:>10,} entries | {fmt(row['allocated_bytes']):>13} | {json.dumps(row['path'])}")
    print("Timing trace samples:",len(p["progress_samples"]))
    if "comparison" in report:
        print("\n=== PERFORMANCE COMPARISON ===")
        print(json.dumps(report["comparison"],indent=2))
    print("\nNotes:")
    for note in report["notes"]: print(" - "+note)

def write_json_new(path, report):
    # Do not overwrite preexisting files (or follow a preexisting symlink).
    fd=os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd,"w",encoding="utf-8") as f:
        if hasattr(os,"geteuid") and os.geteuid()==0 and "SUDO_UID" in os.environ and "SUDO_GID" in os.environ:
            os.fchown(f.fileno(), int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"]))
        json.dump(report,f,ensure_ascii=True,indent=2,allow_nan=False)
        f.write("\n")

def parse_args():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version",action="version",version=VERSION)
    parser.add_argument("--engine",choices=["python","native"],default="python",
                        help="Python recommended; legacy V4 native mode has no file age metadata")
    parser.add_argument("--top",type=int,default=30)
    parser.add_argument("--progress",type=float,default=2.0,help="heartbeat interval seconds (0 to disable)")
    parser.add_argument("--slow",type=float,default=0.5,help="slow operation threshold seconds")
    parser.add_argument("--share",action="store_true",help="anonymize names and paths; per-run IDs cannot be used for path diffs")
    parser.add_argument("--root",default=DEFAULT_ROOT,help="alternative Data-layout root, chiefly for tests")
    parser.add_argument("--profile",choices=["full","cleanup","developer","custom"],default="full")
    parser.add_argument("--skip-system",action="store_true",help="alias for --profile cleanup")
    parser.add_argument("--include",action="append",default=[],help="root-relative path for custom profile; repeatable")
    parser.add_argument("--tree-nodes",type=int,default=1500)
    parser.add_argument("--tree-min-mib",type=float,default=4)
    parser.add_argument("--tree-depth",type=int,default=16)
    parser.add_argument("--model-details",action="store_true",help="read small known Ollama manifest JSON files to estimate referenced blob sizes")
    parser.add_argument("--progress-file",type=Path,help=argparse.SUPPRESS)
    parser.add_argument("--snapshot",action="store_true",help="save JSON and complete SQLite file index in the private Desktop report folder")
    parser.add_argument("--json",metavar="PATH",help="write new JSON report; '-' for JSON-only stdout")
    parser.add_argument("--compare",metavar="PATH",help="compare performance with earlier V2 JSON report")
    args=parser.parse_args()
    if args.skip_system:
        if args.profile not in {"full","cleanup"}: parser.error("--skip-system conflicts with this profile")
        args.profile="cleanup"
    if args.profile=="custom" and not args.include: parser.error("custom profile requires --include")
    if args.profile!="custom" and args.include: parser.error("--include requires custom profile")
    includes=[]
    for raw in args.include:
        parts=tuple(raw.strip("/").split("/"))
        if raw.startswith("/") or not raw or any(x in {"",".",".."} for x in parts):
            parser.error("--include must be a root-relative path without . or ..")
        includes.append(parts)
    args.includes=tuple(sorted(set(includes)))
    if not (1<=args.top<=200 and 0<=args.progress<=3600 and 0.01<=args.slow<=3600 and
            1<=args.tree_nodes<=10000 and 0<=args.tree_min_mib<=1e6 and 1<=args.tree_depth<=64):
        parser.error("Invalid ranking, timing or tree bounds.")
    return args

def main():
    args=parse_args()
    snapshot_id=None
    if args.snapshot:
        if args.share or args.engine!="python" or args.json:
            print("--snapshot requires Python, private paths, and no --json.",file=sys.stderr);return 2
        directory=reports.folder()
        uid=int(os.environ.get("SUDO_UID",os.getuid()))
        if directory.is_symlink() or not directory.is_dir() or directory.stat().st_uid!=uid or directory.stat().st_mode&0o077:
            print("Run python3 reports.py as your normal user first.",file=sys.stderr);return 2
        snapshot_id=uuid.uuid4().hex
        name="storage-"+datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        args.json=str(directory/(name+".json"))
    root=os.path.abspath(args.root)
    if sys.platform!="darwin" and root==DEFAULT_ROOT:
        print("Default scan requires macOS; --root is for a test layout.",file=sys.stderr); return 2
    prior=None
    if args.compare:
        try:
            with open(args.compare,"r",encoding="utf-8") as f: prior=json.load(f)
            if not isinstance(prior,dict) or prior.get("schema_version")!=SCHEMA_VERSION:
                raise ValueError("expected V2 JSON")
        except (OSError, ValueError) as exc:
            print("Cannot read previous report:", type(exc).__name__,file=sys.stderr); return 2
    if args.json and args.json!="-" and os.path.lexists(args.json):
        print("JSON destination exists; choose a new filename.",file=sys.stderr); return 2
    try:
        audit=Audit(root,args.top,args.progress,args.share,args.profile,args.includes,
                    args.tree_nodes,int(args.tree_min_mib*1024**2),args.tree_depth,args.slow,args.model_details,args.engine)
    except (OSError, ImportError, AttributeError) as exc:
        print("Cannot initialize metadata engine:", exc, file=sys.stderr); return 2
    if snapshot_id:
        try:
            audit.file_index=file_index.IndexWriter(directory/(name+".sqlite"),snapshot_id)
            atexit.register(audit.file_index.close)
        except (OSError,ValueError,sqlite3.Error) as exc:
            print("Cannot create file index:",exc,file=sys.stderr);return 2
    if args.progress_file:
        if not args.snapshot or args.progress_file.parent.resolve()!=directory.resolve() or not re.fullmatch(r"\.atlas-job-[A-Za-z0-9_-]+\.progress\.json",args.progress_file.name):
            print("Invalid private snapshot progress destination.",file=sys.stderr);return 2
        audit.monitor.progress_path=args.progress_file
    print("Metadata engine:", args.engine, file=sys.stderr)
    if args.profile!="full":
        print(f"PARTIAL scan profile: {args.profile}; skipped roots are not measured.",file=sys.stderr)
    audit.monitor.start()
    try:
        audit.scan()
    except KeyboardInterrupt:
        print("Scan interrupted; no complete report.",file=sys.stderr); return 130
    except (sqlite3.Error,OverflowError) as exc:
        print(f"Cannot write file index: {type(exc).__name__}: {exc}; no complete report.",file=sys.stderr)
        if audit.file_index: audit.file_index.close()
        return 1
    except (OSError,ValueError) as exc:
        print(f"Cannot scan root: {type(exc).__name__}",file=sys.stderr); return 1
    finally:
        audit.monitor.stop()
    print("Filesystem traversal finished; collecting APFS metadata and compiling report.",file=sys.stderr,flush=True)
    allocation=collect_allocation(root,audit)
    report=make_report(audit,allocation)
    report["power"]=power.collect()
    report["diagnostics"]=diagnostics.collect(args.share)
    if audit.file_index:
        try:
            t=time.monotonic()
            audit.file_index.finish()
            report["file_index"]={"version":1,"snapshot_id":snapshot_id,"filename":name+".sqlite","entries":audit.file_index.count,"bytes":audit.file_index.target.stat().st_size,"finalize_seconds":round(time.monotonic()-t,3)}
        except (OSError,ValueError,sqlite3.Error,OverflowError) as exc:
            print("Cannot finalize file index:",exc,file=sys.stderr);return 1
    if prior:
        try: report["comparison"]=compare_reports(report,prior)
        except (ValueError,KeyError,TypeError,ZeroDivisionError):
            report["comparison"]={"comparable":False,"reason":"Malformed or incompatible prior report."}
    if args.json=="-":
        json.dump(report,sys.stdout,ensure_ascii=True,indent=2,allow_nan=False)
        print()
    else:
        print_report(audit)
        print_v2(report)
        print("\n=== FILE TYPE AND AGE (unique regular files) ===")
        scopes=report["file_analytics"]["scopes"]
        for group in ("types","ages"):
            for item in scopes["all"][group][:15]:
                print(f"{fmt(item['allocated_bytes']):>14}  {item['entries']:>10,}  {item['label']}")
        b=report["power"]
        print("\n=== BATTERY ===")
        for key in ("charge_percent","cycle_count","maximum_capacity_percent","condition","external_power","charging","system_load_watts","battery_power_watts"):
            value=b.get(key)
            print(key+": "+("unavailable" if value is None else str(value)))
        if args.json:
            try: write_json_new(args.json,report)
            except (OSError,ValueError) as exc:
                print("Cannot write new JSON report:",type(exc).__name__,file=sys.stderr); return 1
            print("\nJSON report saved:",audit.label(args.json))
    return 0

if __name__=="__main__":
    sys.exit(main())
