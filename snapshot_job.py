"""Launch an explicit full scan in Terminal; the user handles sudo authentication."""
import os
import json
from pathlib import Path
import shlex
import subprocess
import tempfile
import threading

TERMINAL_SCRIPT='''on run argv
tell application "Terminal"
activate
do script (item 1 of argv)
end tell
end run'''

class SnapshotJob:
    def __init__(self,directory,runner=subprocess.run):
        self.directory=Path(directory);self.runner=runner;self.lock=threading.Lock()
        self.marker=None;self.progress=None;self.last={"state":"idle"}
    def _status(self):
        if self.marker is not None:
            try: value=self.marker.read_text().strip()
            except OSError:value=""
            if value:
                try:code=int(value)
                except ValueError:code=1
                self.marker.unlink(missing_ok=True);self.marker=None
                if self.progress:self.progress.unlink(missing_ok=True);self.progress=None
                self.last={"state":"completed" if code==0 else "failed","exit_code":code}
        result=dict(self.last)
        if self.progress:
            try:
                if self.progress.stat().st_size<2*1024**2:
                    with self.progress.open() as stream:result["progress"]=json.load(stream)
            except (OSError,ValueError):pass
        return result
    def status(self):
        with self.lock:return self._status()
    def start(self):
        with self.lock:
            if self._status()["state"]=="running":raise ValueError("A requested snapshot is already running")
            fd,name=tempfile.mkstemp(prefix=".atlas-job-",dir=self.directory);os.close(fd)
            marker=Path(name)
            audit=Path(__file__).resolve().with_name("audit.py")
            progress=marker.with_name(marker.name+".progress.json")
            command=shlex.join(["sudo","/usr/bin/python3",str(audit),"--snapshot","--model-details","--progress-file",str(progress)])
            command+="; atlas_exit=$?; printf '%s\\n' \"$atlas_exit\" > "+shlex.quote(str(marker))
            try:self.runner(["/usr/bin/osascript","-e",TERMINAL_SCRIPT,command],check=True,timeout=30,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            except (OSError,subprocess.SubprocessError):
                marker.unlink(missing_ok=True)
                raise
            self.marker=marker;self.progress=progress;self.last={"state":"running"}
            return self.last

def measurement(d):
    a=d.get("apfs",{});p=d.get("power") or {};s=d.get("scope",{})
    if not isinstance(p,dict):p={}
    return {"timestamp_utc":d.get("timestamp_utc"),"scope":{k:s.get(k) for k in ("root","profile","includes","share")},
            "capacity":a.get("container_capacity_bytes"),"free":a.get("container_free_bytes"),
            "allocated":d.get("summary",{}).get("allocated_bytes"),"cycles":p.get("cycle_count") if p.get("available") else None,
            "health":p.get("maximum_capacity_percent") if p.get("available") else None}
