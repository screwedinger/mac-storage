"""Live volume samples plus leased, background, metadata-only inventory comparisons."""
import datetime
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import threading
import time
import change_index

def timestamp():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()

def volume(path):
    st=os.statvfs(path)
    return {"total_bytes":st.f_blocks*st.f_frsize,"available_bytes":st.f_bavail*st.f_frsize,
            "timestamp_utc":timestamp(),"basis":"statvfs usable volume bytes"}

def canonical(path):
    return Path(os.path.realpath(os.path.expanduser(os.fspath(path))))

def watch_path(path,home,volume_path=None):
    if not isinstance(path,str) or not path.strip() or len(path)>4096:raise ValueError("Choose a disk, home or folder path")
    volume_path=Path(volume_path or home)
    if path in ("disk","/","/System/Volumes/Data"):return canonical(volume_path)
    if path in ("home","~"):return canonical(home)
    raw=path.strip()
    if raw.startswith("~/"):raw=str(Path(home)/raw[2:])
    elif not raw.startswith("/"):raw=str(Path(home)/raw)
    p=canonical(raw)
    # Permit directories on the chosen main data volume, including paths outside home.
    # On macOS root has firmlinks; map normal paths to their Data-volume aliases if present.
    if str(volume_path)=="/System/Volumes/Data" and not str(p).startswith(str(volume_path)+"/"):
        alt=volume_path/str(p).lstrip("/")
        if alt.exists():p=canonical(alt)
    if not p.is_dir():
        raise ValueError("Folder not found or not accessible: "+str(p))
    if p.stat().st_dev!=volume_path.stat().st_dev:
        raise ValueError("Choose a folder on the main data volume (external volumes are excluded)")
    return p

def scan_inventory(root,dest,exclude=(),progress=lambda r:None,cancel=lambda:False):
    """Metadata only. One disk-backed ordered inventory; no global per-file Python map."""
    root=Path(root); start=time.monotonic()
    result={"path":str(root),"available":True,"allocated_bytes":0,"logical_bytes":0,"files":0,"entries":0,"errors":0,"skipped_mounts":0,"timestamp_utc":timestamp(),"elapsed_seconds":0,"entries_per_second":0}
    excluded=set()
    for p in exclude:
        r=str(canonical(p));excluded.add(os.fsencode(r))
        if not r.startswith("/System/Volumes/Data/"):excluded.add(os.fsencode("/System/Volumes/Data"+r))
        else:excluded.add(os.fsencode(r[len("/System/Volumes/Data"):]))
    root_device=root.stat().st_dev
    db=sqlite3.connect(str(dest))
    try:
        db.executescript("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA cache_size=-8192; PRAGMA temp_store=FILE; CREATE TABLE files(raw_path BLOB PRIMARY KEY,allocated INTEGER,logical INTEGER,mtime REAL) WITHOUT ROWID;")
        stack=[os.fsencode(root)];seen=set();batch=[];last=start;last_count=0
        def publish():
            nonlocal last,last_count
            now=time.monotonic();result["elapsed_seconds"]=round(now-start,2);result["entries_per_second"]=round((result["entries"]-last_count)/max(.001,now-last),1);last=now;last_count=result["entries"];progress(dict(result))
        publish()
        while stack:
            if cancel():raise InterruptedError("Live scan paused")
            directory=stack.pop()
            if directory in excluded:continue
            try:
                ds=os.lstat(directory)
                if not stat.S_ISDIR(ds.st_mode) or ds.st_dev!=root_device:continue
                with os.scandir(directory) as entries:
                    for entry in entries:
                        result["entries"]+=1
                        if result["entries"]%512==0:
                            if cancel():raise InterruptedError("Live scan paused")
                            if time.monotonic()-last>=.75:publish()
                        try:st=entry.stat(follow_symlinks=False)
                        except OSError:result["errors"]+=1;continue
                        if st.st_dev!=root_device:result["skipped_mounts"]+=1;continue
                        if stat.S_ISDIR(st.st_mode):stack.append(entry.path);continue
                        if not stat.S_ISREG(st.st_mode):continue
                        if st.st_nlink>1:
                            key=(st.st_dev,st.st_ino)
                            if key in seen:continue
                            seen.add(key)
                        a=st.st_blocks*512;l=st.st_size
                        result["allocated_bytes"]+=a;result["logical_bytes"]+=l;result["files"]+=1
                        batch.append((entry.path,a,l,st.st_mtime))
                        if len(batch)>=4096:db.executemany("INSERT OR IGNORE INTO files VALUES (?,?,?,?)",batch);batch.clear()
            except InterruptedError:raise
            except OSError:
                result["errors"]+=1
                if directory==os.fsencode(root):raise
        if batch:db.executemany("INSERT OR IGNORE INTO files VALUES (?,?,?,?)",batch)
        db.commit();result["timestamp_utc"]=timestamp();publish()
        return result
    finally:db.close()

class LiveState:
    def __init__(self,home,power_cache,volume_path=None,exclude=(),interval=30,lease=25):
        self.home=Path(home);self.power_cache=power_cache
        self.volume_path=Path(volume_path or ("/System/Volumes/Data" if Path("/System/Volumes/Data").is_dir() else self.home))
        self.temp=tempfile.TemporaryDirectory(prefix="atlas-live-")
        self.exclude=tuple(exclude)+(self.temp.name,);self.interval=interval;self.lease=lease
        self.lock=threading.RLock();self.path=None;self.generation=0;self.worker=None;self.baseline=None
        self.current=None;self.progress=None;self.error=None;self.at=-1e9;self.last_poll=-1e9;self.closed=False
    def _run(self,path,gen):
        dest=Path(self.temp.name)/("scan-"+str(gen)+"-"+str(time.monotonic_ns())+".sqlite")
        def cancelled():return self.closed or gen!=self.generation or time.monotonic()-self.last_poll>self.lease
        def progress(r):
            with self.lock:
                if not cancelled():self.progress=r
        try:
            r=scan_inventory(path,dest,self.exclude,progress,cancelled)
            with self.lock:base=self.baseline if not cancelled() else None
            comparison=None
            if base:
                before=sqlite3.connect(base[0].absolute().as_uri()+"?mode=ro",uri=True);after=sqlite3.connect(dest.absolute().as_uri()+"?mode=ro",uri=True)
                try:comparison=change_index.compare(change_index.records(before),change_index.records(after),include_modified=True,cancel=cancelled)
                finally:before.close();after.close()
                comparison["baseline_utc"]=base[1]["timestamp_utc"]
                comparison["baseline_errors"]=base[1]["errors"]
            with self.lock:
                if not cancelled():
                    if self.baseline is None:self.baseline=(dest,r);dest=None
                    self.current={**r,"comparison":comparison};self.error=None;self.at=time.monotonic()
        except InterruptedError:pass
        except (OSError,ValueError,sqlite3.Error) as e:
            with self.lock:
                if gen==self.generation:self.error=str(e);self.at=time.monotonic()
        finally:
            if dest is not None:
                try:dest.unlink()
                except OSError:pass
            with self.lock:
                self.worker=None;self.progress=None
    def _reset(self,p):
        self.generation+=1;self.path=p;self.current=None;self.progress=None;self.error=None;self.at=-1e9
        if self.baseline:
            # Open SQLite handles on Unix survive unlink; cancelled worker won't publish.
            try:self.baseline[0].unlink()
            except OSError:pass
        self.baseline=None
    def get(self,watch=None,reset=False,refresh=False):
        try:disk=volume(self.volume_path)
        except OSError:disk={"timestamp_utc":timestamp(),"available_bytes":None,"total_bytes":None}
        observed=None
        if watch:
            try:p=watch_path(watch,self.home,self.volume_path)
            except (ValueError,OSError) as e:observed={"available":False,"path":str(watch),"reason":str(e)}
            else:
                with self.lock:
                    self.last_poll=time.monotonic()
                    if self.path!=p or reset:self._reset(p)
                    if self.worker is None and (refresh or time.monotonic()-self.at>=self.interval) and not self.closed:
                        self.worker=threading.Thread(target=self._run,args=(p,self.generation),daemon=True);self.worker.start()
                    observed={"available":True,"path":str(p),"state":"scanning" if self.worker else "error" if self.error else "ready","progress":self.progress,"result":self.current,"reason":self.error,
                              "next_scan_seconds":max(0,round(self.interval-(time.monotonic()-self.at))) if not self.worker else None}
        else:
            # Lightweight readings from other views must not reset a live session.
            pass
        scratch=0
        try:
            with os.scandir(self.temp.name) as entries:
                for entry in entries:
                    try:scratch+=entry.stat(follow_symlinks=False).st_blocks*512
                    except OSError:pass
        except OSError:pass
        disk["live_index_allocated_bytes"]=scratch
        try:load=list(os.getloadavg())
        except OSError:load=[]
        return {"timestamp_utc":timestamp(),"volume":disk,"watch":observed,"power":self.power_cache.get(),"system":{"load_average":load}}
    def close(self):
        with self.lock:self.closed=True;self.generation+=1;worker=self.worker
        if worker:worker.join(timeout=5)
        if not worker or not worker.is_alive():self.temp.cleanup()
