"""On-demand personal-file duplicate analysis and opt-in Finder Trash actions."""
import hashlib
import itertools
import os
from pathlib import Path
import stat
import subprocess

from file_index import sqlite_identity

TRASH_SCRIPT = '''on run argv
set targetFile to POSIX file (item 1 of argv) as alias
tell application "Finder" to delete targetFile
end run'''
COLS = "id,path,raw_path,dev,ino,logical,allocated,mtime"

def normalized(path):
    path = os.path.normpath(os.path.abspath(path))
    prefix = "/System/Volumes/Data/"
    return "/" + path[len(prefix):] if path.startswith(prefix) else path

def personal_path(path, home, report_dir):
    """Only ordinary personal paths, not system, libraries, bundles or reports."""
    home = normalized(os.path.realpath(home))
    lexical = normalized(path)
    if not lexical.startswith(home + os.sep):
        return False
    resolved = normalized(os.path.realpath(path))
    if lexical != resolved:
        return False
    rel = lexical[len(home)+1:].split(os.sep)
    if not rel or rel[0] in {"Library", "Applications", "Public"}:
        return False
    if any(p.startswith(".") or p.lower().endswith((".app", ".bundle", ".framework", ".photoslibrary", ".photolibrary", ".sparsebundle", ".pkg", ".rtfd")) for p in rel):
        return False
    reports = normalized(os.path.realpath(report_dir))
    return lexical != reports and not lexical.startswith(reports + os.sep)

def verified(row, home, report_dir):
    path = os.fsdecode(row["raw_path"])
    if not personal_path(path, home, report_dir):
        raise ValueError("Outside ordinary personal files or protected location")
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise ValueError("Not a single-link regular file")
    if (sqlite_identity(st.st_dev),sqlite_identity(st.st_ino),st.st_size,st.st_mtime) != (row["dev"],row["ino"],row["logical"],row["mtime"]):
        raise ValueError("File changed since snapshot")
    return path, st

def digest(row, home, report_dir, sample):
    path, before = verified(row, home, report_dir)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    def identity(st):
        return (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns,st.st_mode,st.st_nlink)
    with os.fdopen(fd, "rb") as stream:
        if identity(os.fstat(stream.fileno())) != identity(before):
            raise ValueError("File changed before hashing")
        h = hashlib.sha256()
        if sample:
            for offset in sorted({0,max(0,before.st_size//2-32768),max(0,before.st_size-65536)}):
                stream.seek(offset); h.update(stream.read(65536))
        else:
            while True:
                chunk = stream.read(1024*1024)
                if not chunk: break
                h.update(chunk)
        if identity(os.fstat(stream.fileno())) != identity(before) or identity(os.lstat(path)) != identity(before):
            raise ValueError("File changed during hashing")
    return h.hexdigest()

def duplicates(db, home, report_dir, min_bytes=1024**2, limit=200, progress=None):
    min_bytes=max(1,int(min_bytes)); limit=max(1,min(200,int(limit)))
    # No new filesystem traversal. SQL finds equal-size candidates.
    rows=db.execute("SELECT "+COLS+" FROM files WHERE logical IN (SELECT logical FROM files WHERE logical>=? GROUP BY logical HAVING COUNT(*)>1) ORDER BY logical DESC,id",(min_bytes,))
    groups=[]; shown=0; skipped=0; candidates=0; hashed=0
    def update():
        if progress:progress({"candidates":candidates,"hashed":hashed,"skipped":skipped,"groups_found":len(groups)})
    for size,group in itertools.groupby(rows,key=lambda r:r["logical"]):
        samples={}
        for row in group:
            if not personal_path(os.fsdecode(row["raw_path"]),home,report_dir):continue
            candidates+=1
            update()
            try: key=digest(row,home,report_dir,True)
            except (OSError,ValueError): skipped+=1;continue
            samples.setdefault(key,[]).append(row)
        for sample in samples.values():
            if len(sample)<2:continue
            full={}
            for row in sample:
                try: key=digest(row,home,report_dir,False);hashed+=1;update()
                except (OSError,ValueError): skipped+=1;continue
                full.setdefault(key,[]).append(row)
            for matches in full.values():
                if len(matches)<2:continue
                # Bounded output, no inferred permission to delete a copy.
                if len(groups)>=limit or shown+len(matches)>1000:
                    return {"groups":groups,"candidates":candidates,"hashed":hashed,"skipped":skipped,"truncated":True}
                groups.append({"logical_bytes":size,"files":[{k:r[k] for k in ("id","path","logical","allocated","mtime")} for r in matches]})
                shown+=len(matches)
    return {"groups":groups,"candidates":candidates,"hashed":hashed,"skipped":skipped,"truncated":False}

def trash(db, ids, home, report_dir, runner=subprocess.run):
    if not isinstance(ids,list) or not 1<=len(ids)<=100 or any(type(i) is not int or i<=0 for i in ids) or len(set(ids))!=len(ids):
        raise ValueError("Select 1–100 unique indexed files")
    results=[]
    for row_id in ids:
        row=db.execute("SELECT "+COLS+" FROM files WHERE id=?",(row_id,)).fetchone()
        if row is None:
            results.append({"id":row_id,"ok":False,"message":"Not indexed"});continue
        try:
            path,_=verified(row,home,report_dir)
            # Native Finder Trash, never rm/unlink, no shell interpolation.
            runner(["/usr/bin/osascript","-e",TRASH_SCRIPT,path],check=True,timeout=60,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            results.append({"id":row_id,"ok":True,"message":"Moved to Trash"})
        except (OSError,ValueError,subprocess.SubprocessError) as e:
            results.append({"id":row_id,"ok":False,"message":str(e) if isinstance(e,ValueError) else "Finder action not confirmed; check permission or Trash"})
    return results
