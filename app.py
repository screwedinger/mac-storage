#!/usr/bin/env python3
"""Local-only Storage Atlas dashboard. Never run as root."""
import argparse
import hashlib
import http.server
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import threading
import time
import webbrowser
import power

MAX_REPORT = 50 * 1024**2
NAME = re.compile(r"storage-\d{8}-\d{6}\.json")
ID = re.compile(r"[a-f0-9]{64}")
DEFAULT_STORE = Path.home() / "Library/Application Support/Storage Atlas/reports"
SOURCE = Path(__file__).resolve().with_name("viewer.html")


def validate(raw):
    if len(raw) > MAX_REPORT:
        raise ValueError("Report exceeds 50 MiB")
    d = json.loads(raw)
    if not isinstance(d, dict) or d.get("schema_version") != 2:
        raise ValueError("Not a schema-2 Storage Atlas report")
    for k in ("summary", "scope", "tree", "performance", "apfs"):
        if not isinstance(d.get(k), dict):
            raise ValueError("Missing report structure")
    if not isinstance(d.get("timestamp_utc"), str):
        raise ValueError("Missing timestamp")
    return d


def read_regular(path):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as f:
        before = os.fstat(f.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_REPORT:
            raise ValueError("Not an eligible report file")
        raw = f.read(MAX_REPORT + 1)
        after = os.fstat(f.fileno())
        if before.st_size != len(raw) or before.st_mtime_ns != after.st_mtime_ns or before.st_size != after.st_size:
            raise ValueError("Report still being written")
        return raw


class Store:
    def __init__(self, directory, desktop=None):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, mode=0o700, exist_ok=True)
        if self.directory.is_symlink() or not self.directory.is_dir():
            raise ValueError("Report store must be a real directory")
        if self.directory.stat().st_mode & 0o077:
            raise ValueError("Report store permissions must be private (0700)")
        self.desktop = desktop
        self.seen = {}
        self.index = {}
        self.lock = threading.RLock()
        for p in self.directory.glob("*.json"):
            if ID.fullmatch(p.stem):
                try:
                    raw = read_regular(p)
                    if hashlib.sha256(raw).hexdigest() == p.stem:
                        self._index(p.stem, raw, validate(raw))
                except (OSError, ValueError, UnicodeError):
                    continue

    def _index(self, key, raw, data):
        self.index[key] = {"id": key, "bytes": len(raw), "timestamp_utc": data["timestamp_utc"],
                           "name": "storage-" + data["timestamp_utc"][:19].replace(":", "").replace("-", "") + ".json"}

    def save(self, raw):
        d = validate(raw)
        raw = json.dumps(d, ensure_ascii=True, sort_keys=True, separators=(",",":"), allow_nan=False).encode("utf-8")
        if len(raw)>MAX_REPORT: raise ValueError("Canonical report exceeds 50 MiB")
        key = hashlib.sha256(raw).hexdigest()
        with self.lock:
            if key in self.index:
                return self.index[key]
            path = self.directory / (key + ".json")
            # The final file appears only after the complete report has been written.
            fd, temp = tempfile.mkstemp(prefix=".incoming-", dir=self.directory)
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(raw)
                    f.flush()
                    os.fsync(f.fileno())
                try:
                    os.link(temp, path)
                except FileExistsError:
                    # Verify existing file rather than following or overwriting it.
                    if hashlib.sha256(read_regular(path)).hexdigest() != key:
                        raise ValueError("Existing report is invalid")
                self._index(key, raw, d)
            finally:
                os.unlink(temp)
            return self.index[key]

    def refresh(self):
        with self.lock:
            if self.desktop is not None:
                try:
                    with os.scandir(self.desktop) as entries:
                        for e in entries:
                            if not NAME.fullmatch(e.name):
                                continue
                            try:
                                s = e.stat(follow_symlinks=False)
                                if not stat.S_ISREG(s.st_mode):
                                    continue
                                stamp = (s.st_ino, s.st_mtime_ns, s.st_size)
                                if self.seen.get(e.name) == stamp:
                                    continue
                                self.save(read_regular(e.path))
                                self.seen[e.name] = stamp
                            except (OSError, ValueError, UnicodeError):
                                # Incomplete output can be retried on next refresh.
                                continue
                except OSError:
                    pass
            return sorted(self.index.values(), key=lambda x: x["timestamp_utc"], reverse=True)

    def get(self, key):
        if not ID.fullmatch(key) or key not in self.index:
            raise KeyError(key)
        return read_regular(self.directory / (key + ".json"))


class PowerCache:
    def __init__(self):
        self.lock = threading.Lock()
        self.health = {}
        self.health_at = -1e9
        self.last = None
        self.at = -1e9
    def get(self):
        with self.lock:
            now = time.monotonic()
            if self.last is not None and now-self.at < 4:
                return self.last
            if now-self.health_at > 60:
                self.health = power.profiler_health() if power.sys.platform == "darwin" else {}
                self.health_at = now
            self.last = power.collect(self.health)
            self.at = time.monotonic()
            return self.last


def make_server(store, port=0):
    token = secrets.token_urlsafe(24)
    prefix = "/" + token + "/"
    power_cache = PowerCache()
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def authorized(self):
            return self.headers.get("Host") == "127.0.0.1:" + str(self.server.server_port) and self.path.startswith(prefix)
        def reply(self, code, body, kind="application/json"):
            if not isinstance(body, bytes):
                body = json.dumps(body, ensure_ascii=True, allow_nan=False).encode()
            self.send_response(code)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(body)
        def do_GET(self):
            if not self.authorized():
                return self.reply(404, {"error": "Not found"})
            path = self.path[len(prefix):]
            try:
                if path in ("", "viewer.html"):
                    html = SOURCE.read_text(encoding="utf-8").replace("connect-src 'none'", "connect-src 'self'")
                    return self.reply(200, html.encode(), "text/html; charset=utf-8")
                if path == "api/reports":
                    return self.reply(200, {"reports": store.refresh()})
                if path.startswith("api/report/"):
                    return self.reply(200, store.get(path[len("api/report/"):]))
                if path == "api/power":
                    return self.reply(200, power_cache.get())
                return self.reply(404, {"error": "Not found"})
            except (OSError, ValueError, KeyError):
                return self.reply(404, {"error": "Unavailable"})
        def do_POST(self):
            origin = "http://127.0.0.1:" + str(self.server.server_port)
            if not self.authorized() or self.path != prefix+"api/import" or self.headers.get("Origin") != origin:
                return self.reply(403, {"error": "Forbidden"})
            try:
                n = int(self.headers.get("Content-Length", "-1"))
                if not 0 < n <= MAX_REPORT:
                    raise ValueError("Invalid size")
                self.connection.settimeout(15)
                raw = self.rfile.read(n)
                if len(raw) != n:
                    raise ValueError("Incomplete body")
                return self.reply(200, store.save(raw))
            except (OSError, ValueError, UnicodeError):
                return self.reply(400, {"error": "Invalid report"})
    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    return server, prefix


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--report-dir", type=Path, default=DEFAULT_STORE)
    p.add_argument("--no-desktop", action="store_true", help="do not automatically import matching Desktop scan reports")
    p.add_argument("--no-open", action="store_true")
    args = p.parse_args()
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        p.error("Run the dashboard as your normal user, not sudo")
    try:
        store = Store(args.report_dir, None if args.no_desktop else Path.home()/"Desktop")
        server, prefix = make_server(store)
    except (OSError, ValueError) as exc:
        p.error(str(exc))
    url = "http://127.0.0.1:" + str(server.server_port) + prefix
    print("Private local dashboard:", url, flush=True)
    print("Report store:", store.directory, "\nStop with Ctrl+C. Original reports are preserved.", flush=True)
    if not args.no_open:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()

if __name__ == "__main__":
    main()
