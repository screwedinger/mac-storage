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
import file_index, reports, subprocess, sqlite3, cleanup_actions, live_state, snapshot_job, change_index, duplicate_jobs, recordings
from urllib.parse import urlsplit, parse_qs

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



class FolderStore:
    """Use the actual Desktop reports rather than writing a second permanent copy."""
    def __init__(self,directory):
        self.directory=Path(directory); self.index={};self.paths={};self.cache={};self.lock=threading.RLock()
    def refresh(self):
        with self.lock:
            self.index={};self.paths={}
            for p in self.directory.glob("*.json"):
                try:
                    if p.is_symlink(): continue
                    st=p.stat(); stamp=(st.st_ino,st.st_size,st.st_mtime_ns)
                    if p not in self.cache or self.cache[p][0]!=stamp:
                        raw=read_regular(p);d=validate(raw);key=reports.fingerprint(d)
                        self.cache[p]=(stamp,key,{"id":key,"name":p.name,"bytes":len(raw),"timestamp_utc":d["timestamp_utc"],"measurement":snapshot_job.measurement(d)})
                    _,key,item=self.cache[p];self.index[key]=item;self.paths[key]=p
                except (OSError,ValueError,UnicodeError): continue
            return sorted(self.index.values(),key=lambda x:x["timestamp_utc"],reverse=True)
    def get(self,key):
        with self.lock:
            if key not in self.paths: raise KeyError(key)
            raw=read_regular(self.paths[key])
            if reports.fingerprint(validate(raw))!=key: raise ValueError("Report changed")
            return raw
    def save(self,raw):
        d=validate(raw)
        key=reports.fingerprint(d)
        # Existing original is reused; manual imports are saved with a unique name.
        self.refresh()
        if key not in self.index:
            p=self.directory/("import-"+key+".json")
            fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"wb") as f: f.write(raw)
            self.refresh()
        return self.index[key]
    def index_connection(self,key):
        d=validate(self.get(key)); meta=d.get("file_index",{})
        name=meta.get("filename","")
        if not re.fullmatch(r"storage-\d{8}-\d{6}\.sqlite",name): raise ValueError("No file index for this snapshot")
        return file_index.connect(self.directory/name,meta["snapshot_id"]), d["file_analytics"]["reference_unix"]

class PowerCache:
    """Controller reads run separately so a slow system_profiler cannot stall live disk samples."""
    def __init__(self):
        self.lock=threading.Lock();self.health={};self.health_at=-1e9;self.health_timestamp=None
        self.last=None;self.at=-1e9;self.busy=False
    def _sample(self):
        try:
            now=time.monotonic()
            if now-self.health_at>900:
                self.health=power.profiler_health() if power.sys.platform=="darwin" else {}
                self.health_at=now;self.health_timestamp=power.timestamp()
            result=power.collect(self.health)
            result["health_sample_utc"]=self.health_timestamp
        except Exception:
            result={"available":False,"timestamp_utc":power.timestamp(),"reason":"Battery sample unavailable"}
        with self.lock:self.last=result;self.at=time.monotonic();self.busy=False
    def get(self):
        with self.lock:
            if not self.busy and time.monotonic()-self.at>=4:
                self.busy=True;threading.Thread(target=self._sample,daemon=True).start()
            return self.last or {"available":False,"timestamp_utc":None,"reason":"Waiting for controller sample"}


def make_server(store, port=0, allow_trash=False, live_volume=None):
    # Freeze UI and backend together for this process. Pulling a new version must not
    # mix a freshly edited HTML file with an older running API.
    html = SOURCE.read_text(encoding="utf-8").replace("connect-src 'none'", "connect-src 'self'").encode()
    token = secrets.token_urlsafe(24)
    prefix = "/" + token + "/"
    power_cache = PowerCache()
    live = live_state.LiveState(Path.home(),power_cache,volume_path=live_volume,exclude=(store.directory,))
    duplicate_job=duplicate_jobs.DuplicateJobs(store,Path.home())
    job = snapshot_job.SnapshotJob(store.directory)
    telemetry=None;checkpoints=None;diagnostic_error=None
    if isinstance(store,FolderStore):
        try:
            diagnostic_dir=recordings.private_dir(store.directory/"Diagnostics")
            checkpoints=recordings.Checkpoints(diagnostic_dir,live,store.directory)
            telemetry=recordings.Telemetry(diagnostic_dir,live.get)
        except (OSError,ValueError,sqlite3.Error) as e:
            diagnostic_error=str(e)
    can_snapshot = isinstance(store,FolderStore) and os.uname().sysname=="Darwin" and os.geteuid()!=0 and Path(store.directory).resolve()==reports.folder().resolve()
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
            url=urlsplit(path)
            path=url.path
            try:
                if path in ("", "viewer.html"):
                    return self.reply(200, html, "text/html; charset=utf-8")
                if path == "api/capabilities":
                    return self.reply(200,{"api_version":9,"checkpoints":checkpoints is not None,"telemetry":telemetry is not None,"diagnostic_error":diagnostic_error,"trash":bool(allow_trash and os.geteuid()!=0 and os.uname().sysname=="Darwin"),"duplicates":isinstance(store,FolderStore),"snapshot":can_snapshot})
                if path=="api/telemetry" and telemetry:
                    return self.reply(200,telemetry.history(parse_qs(url.query).get("hours",["1"])[-1]))
                if path=="api/telemetry/export" and telemetry:
                    return self.reply(200,telemetry.export(parse_qs(url.query).get("hours",["24"])[-1]))
                if path=="api/checkpoints" and checkpoints:
                    params=parse_qs(url.query)
                    return self.reply(200,checkpoints.list(params.get("offset",["0"])[-1],params.get("limit",["100"])[-1]))
                if path.startswith("api/checkpoints/") and checkpoints:
                    return self.reply(200,checkpoints.get(path.rsplit("/",1)[-1]))
                if path == "api/live" and isinstance(store,FolderStore):
                    params=parse_qs(url.query)
                    return self.reply(200,live.get(params.get("watch",[None])[-1],params.get("reset",["0"])[-1]=="1",params.get("refresh",["0"])[-1]=="1"))
                if path.startswith("api/duplicate-scan/") and isinstance(store,FolderStore):
                    return self.reply(200,duplicate_job.status(path.rsplit("/",1)[-1]))
                if path.startswith("api/file-changes/") and isinstance(store,FolderStore):
                    current=path.rsplit("/",1)[-1];params=parse_qs(url.query);prior=params.get("baseline",[""])[-1]
                    a=validate(store.get(current));b=validate(store.get(prior))
                    def scope(d):
                        x=d["scope"];return (x.get("root"),x.get("profile"),sorted(x.get("includes") or []),bool(x.get("share")))
                    if scope(a)!=scope(b) or a["scope"].get("share") or current==prior:raise ValueError("Incompatible snapshot scopes")
                    old,_=store.index_connection(prior)
                    try:
                        new,_=store.index_connection(current)
                        try: result=change_index.compare(change_index.records(old),change_index.records(new),query=params.get("q",[""])[-1][:500])
                        finally:new.close()
                    finally:old.close()
                    return self.reply(200,result)
                if path == "api/snapshot-status" and can_snapshot:
                    return self.reply(200,job.status())
                if path == "api/reports":
                    return self.reply(200, {"reports": store.refresh()})
                if path.startswith("api/report/"):
                    return self.reply(200, store.get(path[len("api/report/"):]))
                if path == "api/power":
                    return self.reply(200, power_cache.get()) if not isinstance(store,FolderStore) else self.reply(404,{"error":"Snapshot mode"})
                if path.startswith("api/files/") and isinstance(store,FolderStore):
                    db,reference=store.index_connection(path.rsplit("/",1)[-1])
                    try: return self.reply(200,file_index.query(db,{k:v[-1] for k,v in parse_qs(url.query).items()},reference))
                    finally: db.close()
                return self.reply(404, {"error": "Not found"})
            except (OSError, ValueError, KeyError, sqlite3.Error):
                return self.reply(404, {"error": "Unavailable"})
        def do_POST(self):
            origin = "http://127.0.0.1:" + str(self.server.server_port)
            if not self.authorized() or not (self.path == prefix+"api/import" or self.path.startswith(prefix+"api/reveal/") or self.path.startswith(prefix+"api/trash/") or self.path.startswith(prefix+"api/duplicate-scan/") or self.path.startswith(prefix+"api/duplicates/") or self.path==prefix+"api/snapshot" or self.path==prefix+"api/checkpoints" or self.path==prefix+"api/telemetry/settings") or self.headers.get("Origin") != origin:
                return self.reply(403, {"error": "Forbidden"})
            try:
                n = int(self.headers.get("Content-Length", "-1"))
                if not 0 < n <= MAX_REPORT:
                    raise ValueError("Invalid size")
                self.connection.settimeout(15)
                raw = self.rfile.read(n)
                if len(raw) != n:
                    raise ValueError("Incomplete body")
                if self.path==prefix+"api/checkpoints":
                    if not checkpoints:return self.reply(503,{"error":"Checkpoint storage unavailable"})
                    try:return self.reply(200,checkpoints.save(json.loads(raw)))
                    except (OSError,ValueError,sqlite3.Error,TypeError) as e:return self.reply(400,{"error":str(e)})
                if self.path==prefix+"api/telemetry/settings":
                    if not telemetry:return self.reply(503,{"error":"Telemetry storage unavailable"})
                    try:return self.reply(200,telemetry.set_enabled(json.loads(raw).get("enabled")))
                    except (ValueError,sqlite3.Error) as e:return self.reply(400,{"error":str(e)})
                if self.path==prefix+"api/snapshot":
                    if not can_snapshot:return self.reply(403,{"error":"Full snapshot launch unavailable"})
                    if json.loads(raw).get("confirm")!="SAVE SNAPSHOT":raise ValueError("Confirmation required")
                    return self.reply(200,job.start())
                if self.path.startswith(prefix+"api/duplicate-scan/"):
                    if not isinstance(store,FolderStore):raise ValueError("No snapshot index")
                    return self.reply(200,duplicate_job.start(self.path.rsplit("/",1)[-1],json.loads(raw).get("min_bytes",1024**2)))
                if self.path.startswith(prefix+"api/duplicates/"):
                    if not isinstance(store,FolderStore): raise ValueError("No snapshot index")
                    body=json.loads(raw)
                    db,_=store.index_connection(self.path.rsplit("/",1)[-1])
                    try: result=cleanup_actions.duplicates(db,Path.home(),store.directory,body.get("min_bytes",1024**2))
                    finally: db.close()
                    return self.reply(200,result)
                if self.path.startswith(prefix+"api/trash/"):
                    if not allow_trash or os.geteuid()==0 or os.uname().sysname!="Darwin" or not isinstance(store,FolderStore):
                        return self.reply(403,{"error":"Trash is disabled"})
                    body=json.loads(raw)
                    if body.get("confirm")!="MOVE TO TRASH": raise ValueError("Confirmation required")
                    db,_=store.index_connection(self.path.rsplit("/",1)[-1])
                    try: result=cleanup_actions.trash(db,body.get("ids"),Path.home(),store.directory)
                    finally: db.close()
                    return self.reply(200,{"results":result})
                if self.path.startswith(prefix+"api/reveal/"):
                    if not isinstance(store,FolderStore) or os.uname().sysname!="Darwin": raise ValueError("Finder only on macOS")
                    db,_=store.index_connection(self.path.rsplit("/",1)[-1])
                    try:
                        body=json.loads(raw)
                        if body.get("mode")=="open":
                            row=db.execute("SELECT "+cleanup_actions.COLS+" FROM files WHERE id=?",(int(body["id"]),)).fetchone()
                            if row is None: raise ValueError("File not indexed")
                            path,_=cleanup_actions.verified(row,Path.home(),store.directory)
                            subprocess.run(["/usr/bin/open",path],check=True,timeout=10)
                        else:
                            file_index.reveal(db,body["id"],subprocess.run)
                    finally: db.close()
                    return self.reply(200,{"ok":True})
                return self.reply(200, store.save(raw))
            except (OSError, ValueError, TypeError, AttributeError, OverflowError, UnicodeError, KeyError, sqlite3.Error, subprocess.SubprocessError):
                return self.reply(400, {"error": "Invalid report"})
    class Server(http.server.ThreadingHTTPServer):
        def server_close(self):
            if telemetry:telemetry.close()
            live.close()
            super().server_close()
    server = Server(("127.0.0.1", port), Handler)
    return server, prefix


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--report-dir", type=Path, default=reports.folder())
    p.add_argument("--no-desktop", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--no-open", action="store_true")
    p.add_argument("--allow-trash",action="store_true",help="enable confirmed Finder Trash actions for ordinary personal files")
    args = p.parse_args()
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        p.error("Run the dashboard as your normal user, not sudo")
    try:
        directory=args.report_dir
        if directory==reports.folder(): reports.prepare()
        if directory.is_symlink() or not directory.is_dir() or directory.stat().st_uid!=os.getuid() or directory.stat().st_mode&0o077: raise ValueError("Report folder must be private and owned by you")
        store = FolderStore(directory)
        server, prefix = make_server(store,allow_trash=args.allow_trash)
    except (OSError, ValueError) as exc:
        p.error(str(exc))
    url = "http://127.0.0.1:" + str(server.server_port) + prefix
    print("Private local dashboard:", url, flush=True)
    print("Snapshot folder:", store.directory, "\nLightweight telemetry records while the server runs (pause in History). Full and selective saves are manual. Stop with Ctrl+C when finished.", flush=True)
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
