"""Private, immutable, snapshot-specific SQLite file inventory."""
import os, sqlite3, tempfile, time
from pathlib import Path
from file_analytics import extension, file_type

COLS = "id,path,extension,kind,category,owner,allocated,logical,mtime,birthtime"
ORDER = {"allocated":"allocated","logical":"logical","oldest":"mtime","newest":"mtime","name":"path COLLATE NOCASE","extension":"extension","category":"category","kind":"kind"}

def sqlite_identity(value):
    """Represent an unsigned 64-bit filesystem ID losslessly in SQLite INTEGER."""
    return value - (1 << 64) if (1 << 63) <= value < (1 << 64) else value


class IndexWriter:
    def __init__(self, target, snapshot_id):
        self.target=Path(target)
        fd,name=tempfile.mkstemp(prefix=".atlas-index-",dir=self.target.parent)
        self.temp=Path(name); self.identity=(os.fstat(fd).st_dev,os.fstat(fd).st_ino); os.close(fd)
        self.db=sqlite3.connect(str(self.temp))
        self.db.executescript("""PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;
        CREATE TABLE meta(snapshot_id TEXT NOT NULL);
        CREATE TABLE files(id INTEGER PRIMARY KEY,path TEXT,raw_path BLOB,extension TEXT,kind TEXT,category TEXT,owner TEXT,allocated INTEGER,logical INTEGER,mtime REAL,birthtime REAL,dev INTEGER,ino INTEGER);
        """)
        self.db.execute("INSERT INTO meta VALUES (?)",(snapshot_id,))
        self.rows=[]; self.count=0
    def add(self,path,name,category,owner,st,sz):
        if not sz.entries: return
        raw=os.fsencode(path); display=raw.decode("utf-8","backslashreplace")
        ext=extension(name)
        # Audit.owner_for returns (app name, component, attribution confidence).
        # SQLite accepts scalar TEXT, not that tuple. Preserve the app name.
        owner_name = owner[0] if owner else ""
        owner_name = owner_name.encode("utf-8","backslashreplace").decode("utf-8")
        self.rows.append((display,raw,ext,file_type(name,ext,category),category,owner_name,sz.allocated,sz.logical,getattr(st,"st_mtime",None),getattr(st,"st_birthtime",None),sqlite_identity(st.st_dev),sqlite_identity(st.st_ino)))
        self.count+=1
        if len(self.rows)>=4096: self.flush()
    def flush(self):
        self.db.executemany("INSERT INTO files(path,raw_path,extension,kind,category,owner,allocated,logical,mtime,birthtime,dev,ino) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",self.rows)
        self.rows.clear()
    def finish(self):
        self.flush()
        self.db.executescript("CREATE INDEX by_alloc ON files(allocated); CREATE INDEX by_logical ON files(logical); CREATE INDEX by_age ON files(mtime); CREATE INDEX by_ext ON files(extension); CREATE INDEX by_kind ON files(kind); CREATE INDEX by_raw_path ON files(raw_path);")
        self.db.commit(); self.db.close(); self.db=None
        if os.geteuid()==0 and "SUDO_UID" in os.environ:
            os.chown(self.temp,int(os.environ["SUDO_UID"]),int(os.environ["SUDO_GID"]))
        os.link(self.temp,self.target); self.temp.unlink()
    def close(self):
        if self.db is not None: self.db.close(); self.db=None
        if self.temp.exists(): self.temp.unlink()

def connect(path,snapshot_id):
    p=Path(path)
    if p.is_symlink() or not p.is_file(): raise ValueError("Index unavailable")
    db=sqlite3.connect(p.absolute().as_uri()+"?mode=ro&immutable=1",uri=True)
    db.row_factory=sqlite3.Row
    try:
        db.execute("PRAGMA trusted_schema=OFF")
        if db.execute("SELECT snapshot_id FROM meta").fetchone()[0]!=snapshot_id: raise ValueError("Index identity mismatch")
        return db
    except Exception: db.close(); raise

def query(db,params,reference):
    def value(k,default=""): return params.get(k,default)
    where=[]; args=[]
    for k,col in (("ext","extension"),("kind","kind"),("category","category")):
        if value(k): where.append(col+"=?");args.append(value(k))
    if value("q"): where.append("instr(lower(path),lower(?))>0");args.append(str(value("q"))[:500])
    if value("min"): where.append("allocated>=?");args.append(max(0,int(value("min"))))
    if value("max"): where.append("allocated<=?");args.append(max(0,int(value("max"))))
    if value("age"): where.append("mtime>0 AND mtime<=?");args.append(reference-max(0,int(value("age")))*86400)
    if value("maxage"): where.append("mtime>=? AND mtime<=?");args.extend([reference-max(0,int(value("maxage")))*86400,reference])
    order=value("sort","allocated"); column=ORDER.get(order,"allocated"); direction="ASC" if order in ("oldest","name","extension","category") else "DESC"
    if value("direction") in ("asc","desc"): direction=value("direction").upper()
    limit=min(200,max(1,int(value("limit",100)))); offset=max(0,int(value("offset",0)))
    clause=" WHERE "+" AND ".join(where) if where else ""
    count,allocated,logical=db.execute("SELECT COUNT(*),COALESCE(SUM(allocated),0),COALESCE(SUM(logical),0) FROM files"+clause,args).fetchone()
    rows=db.execute("SELECT "+COLS+" FROM files"+clause+" ORDER BY "+("(mtime IS NULL OR mtime<=0), " if column=="mtime" else "")+column+" "+direction+", id ASC LIMIT ? OFFSET ?",args+[limit,offset])
    return {"count":count,"allocated":allocated,"logical":logical,"rows":[dict(r) for r in rows],"offset":offset,"limit":limit}

def reveal(db,row_id,runner):
    r=db.execute("SELECT raw_path,dev,ino FROM files WHERE id=?",(int(row_id),)).fetchone()
    if not r: raise ValueError("File not indexed")
    path=os.fsdecode(r[0]); st=os.lstat(path)
    if (sqlite_identity(st.st_dev),sqlite_identity(st.st_ino))!=(r[1],r[2]): raise ValueError("File changed since snapshot; run a fresh scan")
    import stat
    if not stat.S_ISREG(st.st_mode): raise ValueError("Not a regular file")
    runner(["/usr/bin/open","-R",path],check=True,timeout=10)
