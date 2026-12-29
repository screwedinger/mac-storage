"""Create one private Desktop folder and migrate known audit reports without overwriting."""
import os, re, json, pwd, hashlib
from pathlib import Path

NAME=re.compile(r"storage-\d{8}-\d{6}\.json")
def home():
    return Path(pwd.getpwuid(int(os.environ["SUDO_UID"])).pw_dir) if os.geteuid()==0 and "SUDO_UID" in os.environ else Path.home()
def folder(): return home()/"Desktop"/"Storage Atlas Reports"
def prepare():
    if os.geteuid()==0: raise ValueError("Run reports.py without sudo")
    p=folder(); p.mkdir(mode=0o700,exist_ok=True)
    if p.is_symlink() or not p.is_dir() or p.stat().st_uid!=os.getuid() or p.stat().st_mode&0o077: raise ValueError("Report directory must be private, owned by you, and not a symlink")
    return p
def parsed(p):
    if p.is_symlink() or not p.is_file() or p.stat().st_size>50*1024**2: raise ValueError("Not a report")
    d=json.loads(p.read_bytes())
    if d.get("schema_version")!=2 or not all(k in d for k in ("summary","scope","tree","timestamp_utc")): raise ValueError("Not audit JSON")
    return d
def migrate(desktop,dest):
    moved=0
    for p in desktop.iterdir():
        if p.suffix.lower()!=".json": continue
        try: parsed(p)
        except (OSError,ValueError,AttributeError): continue
        target=dest/p.name
        try: os.link(p,target,follow_symlinks=False)
        except FileExistsError: print("Kept existing collision:",p.name);continue
        if p.lstat().st_ino!=target.lstat().st_ino:
            print("Source changed; preserved both:",p.name);continue
        p.unlink(); moved+=1
    return moved
def fingerprint(d):
    return hashlib.sha256(json.dumps(d,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()).hexdigest()
def import_legacy(src,dest):
    if not src.is_dir() or src.is_symlink(): return 0
    seen=set()
    for p in dest.glob("*.json"):
        try:seen.add(fingerprint(parsed(p)))
        except (OSError,ValueError,AttributeError):continue
    count=0
    for p in src.glob("*.json"):
        try:
            d=parsed(p);key=fingerprint(d)
            if key in seen:continue
            target=dest/("legacy-"+key+".json")
            fd=os.open(target,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            with os.fdopen(fd,"w") as f:json.dump(d,f,ensure_ascii=True,allow_nan=False)
            seen.add(key);count+=1
        except (OSError,ValueError,AttributeError):continue
    return count
if __name__=="__main__":
    p=prepare(); print("Report folder:",p); print("Moved Desktop reports:",migrate(p.parent,p)); print("Recovered unique V5 history reports:",import_legacy(home()/"Library/Application Support/Storage Atlas/reports",p))
