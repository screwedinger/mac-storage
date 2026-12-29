"""On-demand system readings and bounded, user-selected folder observation."""
import datetime
import os
from pathlib import Path
import stat
import threading
import time

def timestamp():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()

def volume(path):
    st=os.statvfs(path)
    return {"total_bytes":st.f_blocks*st.f_frsize,"available_bytes":st.f_bavail*st.f_frsize,
            "timestamp_utc":timestamp(),"basis":"statvfs usable volume bytes"}

def canonical(path):
    p=os.path.abspath(os.path.expanduser(os.fspath(path)))
    if p.startswith("/System/Volumes/Data/"):p=p[len("/System/Volumes/Data"):]
    return Path(p)

def watch_path(path,home):
    if not isinstance(path,str) or not path.strip() or len(path)>4096:raise ValueError("Choose a folder inside your home directory")
    p=canonical(path);h=canonical(home)
    if p==h or h not in p.parents:raise ValueError("Choose a specific folder inside your home directory, not your entire home or disk")
    if canonical(os.path.realpath(p))!=p:raise ValueError("Symlinked watch paths are not supported")
    return p

def folder_state(path,max_entries=50000,max_seconds=3):
    path=Path(path)
    result={"path":str(path),"available":True,"allocated_bytes":0,"logical_bytes":0,"files":0,
            "errors":0,"skipped_mounts":0,"truncated":False,"missing":False,"timestamp_utc":timestamp()}
    items={}
    try:root=path.lstat()
    except FileNotFoundError:
        result["missing"]=True;return result,items
    except OSError:
        result["available"]=False;return result,items
    if not stat.S_ISDIR(root.st_mode):
        result["available"]=False;return result,items
    seen=set();stack=[path];visited=0;start=time.monotonic()
    while stack and not result["truncated"]:
        directory=stack.pop()
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    visited+=1
                    if visited>max_entries or time.monotonic()-start>=max_seconds:
                        result["truncated"]=True;break
                    try:st=entry.stat(follow_symlinks=False)
                    except OSError:result["errors"]+=1;continue
                    if st.st_dev!=root.st_dev:
                        result["skipped_mounts"]+=1;continue
                    if stat.S_ISDIR(st.st_mode):stack.append(Path(entry.path));continue
                    if not stat.S_ISREG(st.st_mode):continue
                    key=(st.st_dev,st.st_ino)
                    if key in seen:continue
                    seen.add(key)
                    allocated=st.st_blocks*512;logical=st.st_size
                    result["allocated_bytes"]+=allocated;result["logical_bytes"]+=logical;result["files"]+=1
                    items[os.path.relpath(entry.path,path)]=(allocated,logical,st.st_mtime_ns)
        except OSError:result["errors"]+=1
    result["timestamp_utc"]=timestamp()
    return result,items

def complete(r):
    return r["available"] and not r["truncated"] and not r["errors"] and not r["skipped_mounts"]

def compare_folder(before,after,old,new):
    if not complete(before) or not complete(after):return None
    counts={"added":0,"removed":0,"modified":0};changes=[]
    for path in old.keys()|new.keys():
        a=old.get(path);b=new.get(path)
        if a==b:continue
        kind="added" if a is None else "removed" if b is None else "modified"
        counts[kind]+=1;changes.append({"path":path,"kind":kind,"allocated_delta":(b[0] if b else 0)-(a[0] if a else 0)})
    changes.sort(key=lambda x:(-abs(x["allocated_delta"]),x["path"]))
    return {"allocated_delta":after["allocated_bytes"]-before["allocated_bytes"],
            "logical_delta":after["logical_bytes"]-before["logical_bytes"],
            "file_delta":after["files"]-before["files"],"counts":counts,"changes":changes[:20],
            "baseline_utc":before["timestamp_utc"]}

class LiveState:
    def __init__(self,home,power_cache,volume_path=None):
        self.home=Path(home);self.power_cache=power_cache
        self.volume_path=Path(volume_path or ("/System/Volumes/Data" if Path("/System/Volumes/Data").is_dir() else self.home))
        self.lock=threading.Lock();self.path=None;self.current=None;self.baseline=None;self.at=-1e9
    def get(self,watch=None,reset=False):
        try:disk=volume(self.volume_path)
        except OSError:disk={"timestamp_utc":timestamp(),"available_bytes":None,"total_bytes":None}
        observed=None
        if watch:
            try:p=watch_path(watch,self.home)
            except (ValueError,OSError) as e:observed={"available":False,"path":str(watch),"reason":str(e)}
            else:
                with self.lock:
                    if self.path!=p or reset:
                        self.path=p;self.current=None;self.baseline=None
                    if self.current is None or time.monotonic()-self.at>=10:
                        r,items=folder_state(p)
                        if self.baseline is None and complete(r):self.baseline=(r,items)
                        r["comparison"]=compare_folder(self.baseline[0],r,self.baseline[1],items) if self.baseline else None
                        self.current=r;self.at=time.monotonic()
                    observed=self.current
        else:
            with self.lock:self.path=None;self.current=None;self.baseline=None
        return {"timestamp_utc":timestamp(),"volume":disk,"watch":observed,"power":self.power_cache.get()}
