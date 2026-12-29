"""Private session telemetry and independently saved, selective JSON checkpoints."""
import contextlib
import datetime
import fcntl
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import stat
import tempfile
import threading
import time
import uuid

import live_state
import change_index
import diagnostics

INTERVAL=5
CHECKPOINT_FIELDS={"storage","power","system","processes","folder","live"}
POWER_FIELDS=("charge_percent","cycle_count","maximum_capacity_percent","system_load_watts",
              "system_input_watts","battery_power_watts","adapter_efficiency_loss_watts",
              "adapter_rated_watts","battery_voltage_mv","raw_full_charge_capacity_mah",
              "design_capacity_mah","raw_capacity_ratio_percent","external_power","charging")
COLUMNS=("free_bytes","capacity_bytes","live_index_bytes","load_average_1","load_average_5","load_average_15")+POWER_FIELDS
NAME=re.compile(r"[a-f0-9]{32}")

def private_dir(path):
    path=Path(path)
    path.mkdir(mode=0o700,exist_ok=True)
    st=path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode&0o077:
        raise ValueError("Diagnostic storage must be a private directory owned by you")
    return path

def private_file(path):
    try:
        fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
    except FileExistsError:pass
    st=path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode&0o077:
        raise ValueError("Diagnostic storage must be a private regular file owned by you")
    return path

def utc(ts=None):
    return datetime.datetime.fromtimestamp(time.time() if ts is None else ts,datetime.timezone.utc).isoformat()

def epoch(value):
    try:return datetime.datetime.fromisoformat(value.replace("Z","+00:00")).timestamp()
    except (ValueError,TypeError,AttributeError,OverflowError):return None

def number(x):
    return x if isinstance(x,(int,float)) and math.isfinite(x) else None

class Telemetry:
    """One process-local periodic writer; no full-disk scans or file contents."""
    def __init__(self,directory,sample,interval=INTERVAL,start=True):
        self.directory=private_dir(directory);self.path=private_file(self.directory/"telemetry.sqlite")
        self.sample=sample;self.interval=interval;self.session=uuid.uuid4().hex
        self.lock=threading.RLock();self.stop=threading.Event();self.error=None;self.thread=None
        self.lockfile=None;self.owns_writer=False
        with self.connect() as db:
            db.execute("CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value INTEGER NOT NULL)")
            db.execute("INSERT OR IGNORE INTO settings VALUES ('enabled',1)")
            db.execute("CREATE TABLE IF NOT EXISTS samples(id INTEGER PRIMARY KEY,ts REAL NOT NULL,session TEXT NOT NULL,power_timestamp TEXT,condition TEXT,"+
                       ",".join(c+" REAL" for c in COLUMNS)+")")
            db.execute("CREATE INDEX IF NOT EXISTS samples_time ON samples(ts)")
            self.enabled=bool(db.execute("SELECT value FROM settings WHERE key='enabled'").fetchone()[0])
        if start:
            # Avoid duplicate writers if a second launcher is opened by mistake.
            self.lockfile=private_file(self.directory/"telemetry.lock").open("r+b")
            try:fcntl.flock(self.lockfile.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB);self.owns_writer=True
            except BlockingIOError:self.error="Another Storage Atlas session is already recording."
            if self.owns_writer:
                self.thread=threading.Thread(target=self._loop,daemon=True);self.thread.start()
    @contextlib.contextmanager
    def connect(self):
        db=sqlite3.connect(str(self.path),timeout=5)
        db.row_factory=sqlite3.Row
        try:
            with db:yield db
        finally:db.close()
    def record(self,reading,ts=None):
        ts=time.time() if ts is None else ts
        v=reading.get("volume") or {};p=reading.get("power") or {};loads=(reading.get("system") or {}).get("load_average") or []
        pt=epoch(p.get("timestamp_utc"))
        fresh=bool(p.get("available") and pt is not None and -5<=ts-pt<=25)
        vals=[v.get("available_bytes"),v.get("total_bytes"),v.get("live_index_allocated_bytes")]+list((list(loads)+[None]*3)[:3])
        vals.extend(p.get(k) if fresh else None for k in POWER_FIELDS)
        with self.connect() as db:
            db.execute("INSERT INTO samples(ts,session,power_timestamp,condition,"+",".join(COLUMNS)+") VALUES ("+",".join("?" for _ in range(4+len(COLUMNS)))+")",
                       [ts,self.session,p.get("timestamp_utc") if fresh else None,p.get("condition") if fresh else None]+[number(x) for x in vals])
    def _loop(self):
        while not self.stop.is_set():
            started=time.monotonic()
            try:
                with self.lock:
                    if self.enabled:
                        self.record(self.sample());self.error=None
            except (OSError,ValueError,sqlite3.Error,TypeError) as e:self.error="Recording error: "+type(e).__name__
            self.stop.wait(max(.1,self.interval-(time.monotonic()-started)))
    def set_enabled(self,value):
        if type(value) is not bool:raise ValueError("Enabled must be true or false")
        if not self.owns_writer:raise ValueError("Only the active recording session may change recording settings")
        with self.lock:
            with self.connect() as db:db.execute("UPDATE settings SET value=? WHERE key='enabled'",(int(value),))
            self.enabled=value
        return self.status()
    def status(self):
        with self.connect() as db:
            # MAX uses the timestamp index; do not COUNT the entire long-lived table every poll.
            last=db.execute("SELECT ts FROM samples ORDER BY ts DESC LIMIT 1").fetchone()
        return {"enabled":self.enabled,"recording":self.owns_writer and self.enabled,"can_control":self.owns_writer,
                "interval_seconds":self.interval,"last_sample_utc":utc(last[0]) if last else None,
                "database_bytes":self.path.stat().st_size,"error":self.error}
    def history(self,hours=24,now=None):
        hours=int(hours)
        if hours not in (1,6,24,168,720):raise ValueError("Unsupported history range")
        now=time.time() if now is None else now;since=now-hours*3600
        bucket=max(self.interval,math.ceil(hours*3600/600))
        # Average each time bucket within a session. Missing metrics remain NULL.
        aggregates=",".join("AVG("+c+") AS "+c for c in COLUMNS)
        with self.connect() as db:
            rows=[dict(x) for x in db.execute("SELECT AVG(ts) AS ts,session,COUNT(*) AS samples,"+aggregates+",MIN(system_load_watts) AS minimum_watts,MAX(system_load_watts) AS maximum_watts FROM samples WHERE ts>=? AND ts<=? GROUP BY session,CAST((ts-?)/? AS INTEGER) ORDER BY ts",(since,now,since,bucket))]
        return {"status":self.status(),"hours":hours,"bucket_seconds":bucket,"samples":sum(r["samples"] for r in rows),"points":rows}
    def export(self,hours=24,now=None):
        hours=int(hours)
        if hours not in (1,6,24):raise ValueError("Raw export supports 1, 6 or 24 hours")
        now=time.time() if now is None else now
        with self.connect() as db:
            rows=[dict(x) for x in db.execute("SELECT ts,session,power_timestamp,condition,"+",".join(COLUMNS)+" FROM samples WHERE ts>=? AND ts<=? ORDER BY ts",(now-hours*3600,now))]
        return {"format":"storage-atlas-telemetry","version":1,"from_utc":utc(now-hours*3600),"to_utc":utc(now),"interval_seconds":self.interval,"samples":rows,"note":"Raw stored observations, not interpolated; numeric unavailable fields are null. Power timestamp may differ from recording timestamp."}
    def close(self):
        self.stop.set()
        if self.thread:self.thread.join(timeout=5)
        if self.lockfile:
            self.lockfile.close();self.lockfile=None

class Checkpoints:
    def __init__(self,directory,live,report_dir):
        self.directory=private_dir(directory);self.live=live;self.report_dir=Path(report_dir);self.lock=threading.Lock()
    def _folder(self,path):
        resolved=live_state.watch_path(path,self.live.home,self.live.volume_path)
        # No surprise whole-disk scan from the quick-save path.
        if resolved==live_state.canonical(self.live.volume_path) or resolved==live_state.watch_path("home",self.live.home,self.live.volume_path):
            raise ValueError("Choose a specific folder, or use a full snapshot / completed Live scan")
        excluded=live_state.canonical(self.report_dir)
        normalized=lambda p: str(p)[len("/System/Volumes/Data"):] if str(p).startswith("/System/Volumes/Data/") else str(p)
        clean,blocked=Path(normalized(resolved)),Path(normalized(excluded))
        if clean==Path(normalized(live_state.canonical(self.live.home))):raise ValueError("Choose a specific folder, not your entire home directory")
        if clean==blocked or blocked in clean.parents:raise ValueError("Choose a folder outside Storage Atlas Reports")
        with tempfile.TemporaryDirectory(prefix="atlas-checkpoint-") as tmp:
            index=Path(tmp)/"folder.sqlite";deadline=time.monotonic()+90
            try:r=live_state.scan_inventory(resolved,index,exclude=(*self.live.exclude,tmp,self.report_dir),
                                            cancel=lambda:time.monotonic()>deadline)
            except InterruptedError:raise ValueError("Folder scan exceeded 90 seconds; use Live or a full snapshot") from None
            db=sqlite3.connect(str(index))
            try:
                r["largest_files"]=[{"path":change_index.display(x[0]),"allocated_bytes":x[1],"logical_bytes":x[2]} for x in
                                    db.execute("SELECT raw_path,allocated,logical FROM files ORDER BY allocated DESC,raw_path LIMIT 25")]
            finally:db.close()
        r["basis"]="Metadata of accessible unique regular files; no file-content reads; top 25 paths only"
        return r
    def save(self,body):
        if not isinstance(body,dict):raise ValueError("Invalid checkpoint request")
        selected=body.get("sections")
        if not isinstance(selected,list) or not selected or any(not isinstance(x,str) or x not in CHECKPOINT_FIELDS for x in selected):
            raise ValueError("Select one or more measurements")
        selected=sorted(set(selected));label=body.get("label","")
        if not isinstance(label,str) or len(label)>160:raise ValueError("Checkpoint label must be at most 160 characters")
        if not self.lock.acquire(blocking=False):raise ValueError("Another checkpoint is being saved")
        try:
            fields={}
            if "folder" in selected:fields["folder"]=self._folder(body.get("folder"))
            if "live" in selected:
                with self.live.lock:
                    if self.live.current is None:raise ValueError("No completed Live file scan. Finish a Live baseline first.")
                    fields["live"]=self.live.current.copy()
            if "processes" in selected:fields["processes"]=diagnostics.collect()
            reading=self.live.get()
            if "storage" in selected:fields["storage"]=reading["volume"]
            if "system" in selected:fields["system"]={**reading["system"],"timestamp_utc":reading["timestamp_utc"]}
            if "power" in selected:
                p=reading["power"]
                # Wait briefly for the first controller read; later saves use the most recent timestamped sample.
                for _ in range(15):
                    if p.get("timestamp_utc"):break
                    time.sleep(.2);p=self.live.power_cache.get()
                pt=epoch(p.get("timestamp_utc"));age=time.time()-pt if pt is not None else None
                if p.get("available") and (age is None or not -5<=age<=25):
                    p={**p,"available":False,"reason":"Controller sample stale; try saving again"}
                fields["power"]={**p,"sample_age_seconds":round(age,1) if age is not None else None}
            item={"format":"storage-atlas-checkpoint","version":1,"id":uuid.uuid4().hex,
                  "timestamp_utc":utc(),"label":label.strip(),"sections":selected,"data":fields,
                  "note":"Selective checkpoint; not a complete disk inventory. Measurements have their own observation timestamps."}
            target=self.directory/(item["id"]+".json")
            fd,temp=tempfile.mkstemp(prefix=".checkpoint-",dir=self.directory)
            try:
                with os.fdopen(fd,"w") as stream:
                    json.dump(item,stream,ensure_ascii=True,allow_nan=False,indent=2);stream.flush()
                    if stream.tell()>8*1024**2:raise ValueError("Checkpoint exceeds 8 MiB; use a full snapshot or fewer measurements")
                    os.fsync(stream.fileno())
                os.link(temp,target)
            finally:os.unlink(temp)
            return item
        finally:self.lock.release()
    def get(self,key):
        if not NAME.fullmatch(key):raise ValueError("Invalid checkpoint ID")
        path=self.directory/(key+".json");st=path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_size>8*1024**2:raise ValueError("Checkpoint unavailable")
        fd=os.open(path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
        with os.fdopen(fd) as stream:d=json.load(stream)
        if d.get("format")!="storage-atlas-checkpoint" or d.get("id")!=key:raise ValueError("Invalid checkpoint")
        return d
    def list(self,offset=0,limit=100):
        items=[]
        for p in self.directory.glob("*.json"):
            if NAME.fullmatch(p.stem):
                try:items.append((p.lstat().st_mtime_ns,p.stem))
                except OSError:continue
        items.sort(reverse=True);offset=max(0,int(offset));limit=max(1,min(200,int(limit)))
        result=[]
        for _,key in items[offset:offset+limit]:
            try:
                d=self.get(key);x=d["data"]
                # Summaries keep list queries lightweight; open/export for details.
                result.append({**{k:d[k] for k in ("id","timestamp_utc","label","sections")},
                               "data":{k:{f:v for f,v in value.items() if f not in ("comparison","largest_files","processes","apps")} for k,value in x.items()}})
            except (OSError,ValueError,KeyError,TypeError):continue
        return {"items":result,"total":len(items),"offset":offset,"limit":limit}
