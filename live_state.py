"""Lightweight on-demand live metrics; never traverses the whole volume."""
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

def model_store(path, max_entries=50000):
    path=Path(path)
    result={"path":str(path),"available":True,"allocated_bytes":0,"logical_bytes":0,"files":0,
            "models":[],"errors":0,"truncated":False,"timestamp_utc":timestamp()}
    try:
        root=path.lstat()
    except FileNotFoundError:
        # A deleted default model folder really occupies zero bytes.
        return result
    except OSError:
        result["available"]=False;return result
    if not stat.S_ISDIR(root.st_mode):
        result["available"]=False;return result
    seen=set();stack=[path];visited=0
    while stack and not result["truncated"]:
        directory=stack.pop()
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    visited+=1
                    if visited>max_entries:
                        result["truncated"]=True;break
                    try: st=entry.stat(follow_symlinks=False)
                    except OSError: result["errors"]+=1;continue
                    if st.st_dev!=root.st_dev:continue
                    if stat.S_ISDIR(st.st_mode):stack.append(Path(entry.path));continue
                    if not stat.S_ISREG(st.st_mode):continue
                    key=(st.st_dev,st.st_ino)
                    if key in seen:continue
                    seen.add(key)
                    result["allocated_bytes"]+=st.st_blocks*512;result["logical_bytes"]+=st.st_size;result["files"]+=1
                    rel=Path(entry.path).relative_to(path).parts
                    if len(rel)>=5 and rel[0]=="manifests" and len(result["models"])<1000:
                        result["models"].append("/".join(rel[1:-1])+":"+rel[-1])
        except OSError:result["errors"]+=1
    result["models"].sort()
    result["timestamp_utc"]=timestamp()
    return result

class LiveState:
    def __init__(self, home, power_cache, model_path=None, volume_path=None):
        self.home=Path(home);self.power_cache=power_cache
        self.model_path=Path(model_path or os.environ.get("OLLAMA_MODELS",str(self.home/".ollama"/"models"))).expanduser()
        self.volume_path=Path(volume_path or ("/System/Volumes/Data" if Path("/System/Volumes/Data").is_dir() else self.home))
        self.lock=threading.Lock();self.model_result=None;self.model_at=-1e9
    def get(self):
        try: disk=volume(self.volume_path)
        except OSError:disk={"timestamp_utc":timestamp(),"available_bytes":None,"total_bytes":None}
        with self.lock:
            if self.model_result is None or time.monotonic()-self.model_at>=10:
                self.model_result=model_store(self.model_path)
                self.model_at=time.monotonic()
            model=self.model_result
        return {"timestamp_utc":timestamp(),"volume":disk,"ollama":model,"power":self.power_cache.get()}
