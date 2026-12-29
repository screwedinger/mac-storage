#!/usr/bin/env python3
"""Read-only macOS storage audit. Python 3.8+, standard library only.

Default: scan the APFS Data volume once, without following links or mounts.
Prints to stdout; progress to stderr. --share redacts every filesystem path.
No network, deletion, file-content reads, or automatic privilege escalation.
"""
import argparse
import errno
import hashlib
import heapq
import json
import os
import plistlib
import stat
import subprocess
import sys
import time
from xml.parsers.expat import ExpatError
from collections import Counter, defaultdict
from dataclasses import dataclass, field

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

class Audit:
    def __init__(self, root, limit=25, progress=5, share=False):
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
        self.links = set()
        self.duplicate_links = 0
        self.skipped_mounts = 0
        self.visited = 0
        self.directories = 0
        self.regular = 0
        self.symlinks = 0
        self.start = time.monotonic()
        self.next_progress = self.start + progress if progress else float("inf")
        self.total = Size()

    def label(self, path):
        if self.share:
            digest = hashlib.blake2s(os.fsencode(path), key=self.salt, digest_size=6).hexdigest()
            return "path#" + digest
        # JSON quoting prevents filenames with newlines/control chars from injecting report lines.
        return json.dumps(path, ensure_ascii=True)

    def error(self, path, exc):
        key = errno.errorcode.get(getattr(exc, "errno", None), type(exc).__name__)
        self.errors[key] += 1
        if len(self.examples) < 12:
            self.examples.append((path, key))

    def count(self, p, st, category):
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
        return sz

    def open_dir(self, path):
        try:
            return os.scandir(path)
        except OSError as exc:
            self.error(path, exc)
            return iter(())

    def finish(self, frame):
        iterator = frame.iterator
        if hasattr(iterator, "close"):
            iterator.close()
        if frame.parts:
            self.folders.add(frame.path, frame.size)
            if len(frame.parts) == 3 and frame.parts[0] == "Users":
                self.home_groups.add(frame.path, frame.size)
            if frame.group:
                self.groups[frame.group].add(frame.path, frame.size)
                if frame.group == "Project dependency/build roots":
                    self.dependency_types[frame.parts[-1]].add(frame.size)
            if frame.extra_group:
                self.groups[frame.extra_group].add(frame.path, frame.size)

    def scan(self):
        st = os.lstat(self.root)
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError("Scan root must be a real directory, not a symlink.")
        dev = st.st_dev
        root_sz = self.count((), st, "Filesystem root")
        self.visited = self.directories = 1
        stack = [Frame(self.root, (), self.open_dir(self.root), root_sz, None, False, False)]
        try:
            while stack:
                frame = stack[-1]
                try:
                    entry = next(frame.iterator)
                except (StopIteration, OSError) as exc:
                    if isinstance(exc, OSError):
                        self.error(frame.path, exc)
                    self.finish(frame)
                    stack.pop()
                    if stack:
                        stack[-1].size.add(frame.size)
                    continue
                self.visited += 1
                if self.visited % 1024 == 0 and time.monotonic() >= self.next_progress:
                    print(f"Scanned {self.visited:,} entries | {fmt(self.total.allocated)} | "
                          f"{time.monotonic()-self.start:.0f}s | errors {sum(self.errors.values())}",
                          file=sys.stderr, flush=True)
                    self.next_progress = time.monotonic() + self.progress
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError as exc:
                    self.error(entry.path, exc)
                    continue
                if st.st_dev != dev:
                    self.skipped_mounts += 1
                    continue
                parts = frame.parts + (entry.name,)
                kind = st.st_mode
                is_dir = stat.S_ISDIR(kind)
                category, locked = classify(parts, frame.locked, is_dir)
                sz = self.count(parts, st, category)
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
                    stack.append(Frame(entry.path, parts, self.open_dir(entry.path), sz, locked,
                                       frame.inside_app or is_app, frame.inside_dep or is_dep, group, extra))
                else:
                    if stat.S_ISREG(kind):
                        self.regular += 1
                        self.files.add(entry.path, sz)
                        self.logical_files.add(entry.path, sz)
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
        return self.total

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

def print_allocation(root, audit):
    if sys.platform != "darwin" or root != "/System/Volumes/Data":
        print("\nAPFS: not queried (requires default macOS Data volume).")
        return
    print("\n=== PHYSICAL SSD / APFS (diskutil metadata) ===")
    info, e1 = diskutil_plist("info", "-plist", root)
    apfs, e2 = diskutil_plist("apfs", "list", "-plist")
    physical, e3 = diskutil_plist("list", "-plist", "internal", "physical")
    if physical:
        for d in physical.get("AllDisksAndPartitions", []):
            n = integer(d, "Size", "TotalSize")
            if n is not None:
                print(f"Internal physical disk: {n/1e9:.2f} GB ({fmt(n)})")
                for part in d.get("Partitions", []):
                    print(f"  {part.get('Content','Partition')}: {fmt(integer(part,'Size'))}")
    elif e3:
        print("Physical disk query unavailable:", e3)
    match = apfs_summary(info, apfs)
    if not match:
        print(f"Could not match Data volume to its APFS container ({e1 or e2 or 'unrecognized plist schema'}).")
        return
    c, data = match
    ceiling = integer(c, "CapacityCeiling")
    free = integer(c, "CapacityFree")
    used = integer(c, "CapacityInUse")
    if used is None and ceiling is not None and free is not None:
        used = ceiling - free
    print("Container capacity:", fmt(ceiling))
    print("Container allocated:", fmt(used))
    print("Container free:", fmt(free))
    vol_sum = 0
    complete = True
    print("Volume allocations (not independent free-space pools):")
    for v in c.get("Volumes", []):
        roles = v.get("Roles") or []
        if isinstance(roles, str):
            roles = [roles]
        name = "/".join(roles) if roles else "Unspecified role"
        n = integer(v, "CapacityInUse")
        if n is None:
            complete = False
        else:
            vol_sum += n
        print(f"  {name:25} {fmt(n)}")
    if complete and used is not None:
        print("Container allocated minus sum of volume allocations:", fmt(used-vol_sum))
    data_used = integer(data, "CapacityInUse")
    print("Data volume allocated:", fmt(data_used))
    print("Scanned Data allocated (sum of st_blocks):", fmt(audit.total.allocated))
    if data_used is not None:
        print("Data reconciliation residual (volume minus scan):", fmt(data_used-audit.total.allocated))
    for path, role in [("/", "System"), (root, "Data")]:
        snaps, error = diskutil_plist("apfs", "listSnapshots", path, "-plist")
        if snaps is None:
            # Some versions place -plist before the volume.
            snaps, error = diskutil_plist("apfs", "listSnapshots", "-plist", path)
        if snaps is not None:
            listing = snaps.get("Snapshots")
            if isinstance(listing, list):
                print(f"{role} snapshots: {len(listing)} (not separately sized)")
            else:
                print(f"{role} snapshot count: unavailable (unrecognized plist schema)")
        else:
            print(f"{role} snapshot count: unavailable ({error})")
    print("Residual is not a precise snapshot size: clones, metadata, permissions,")
    print("live file changes and different APFS accounting can make it positive or negative.")

def print_top(audit, title, top):
    print(f"\n=== {title} ===")
    print(f"{'Allocated':>14} {'Logical':>14}  Path")
    rows = top.rows()
    if not rows:
        print("(none found)")
    for _, path, allocated, logical in rows:
        print(f"{fmt(allocated):>14} {fmt(logical):>14}  {audit.label(path)}")

def print_report(audit):
    print("MAC STORAGE AUDIT — read-only, one filesystem traversal")
    print("Scan root:", audit.label(audit.root))
    try:
        fs = os.statvfs(audit.root)
        print("Filesystem available to caller (shared on APFS):", fmt(fs.f_bavail * fs.f_frsize))
    except OSError:
        print("Filesystem available: unavailable")
    print("Path mode:", "anonymous per-run IDs; no names" if audit.share else "local paths; review before sharing")
    print(f"Entries encountered: {audit.visited:,} | directories: {audit.directories:,} | "
          f"regular files: {audit.regular:,} | symlinks: {audit.symlinks:,}")
    print(f"Scan time: {time.monotonic()-audit.start:.2f}s")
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
    print("No files were opened for contents, modified or deleted by the scanner.")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--top", type=int, default=25, help="entries per ranking (default 25)")
    parser.add_argument("--progress", type=float, default=5, help="progress interval in seconds; 0 disables")
    parser.add_argument("--share", action="store_true", help="replace all paths with anonymous per-run IDs")
    parser.add_argument("--root", default="/System/Volumes/Data", help="alternative scan root (testing only; category paths assume Data layout)")
    args = parser.parse_args()
    if not 1 <= args.top <= 200 or not 0 <= args.progress <= 3600:
        parser.error("--top must be 1–200; --progress must be 0–3600")
    root = os.path.abspath(args.root)
    if sys.platform != "darwin" and args.root == "/System/Volumes/Data":
        parser.error("Default scan requires macOS; specify --root only for testing.")
    audit = Audit(root, args.top, args.progress, args.share)
    try:
        audit.scan()
    except KeyboardInterrupt:
        print("Scan interrupted; no complete report produced.", file=sys.stderr)
        return 130
    except (OSError, ValueError) as exc:
        print(f"Cannot scan root ({type(exc).__name__}). Check path and permissions.", file=sys.stderr)
        return 1
    print_report(audit)
    print_allocation(root, audit)
    print(f"\nTotal elapsed: {time.monotonic()-audit.start:.2f}s")
    return 0

if __name__ == "__main__":
    sys.exit(main())
