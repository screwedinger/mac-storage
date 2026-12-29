import json, os, tempfile, time, unittest, threading, urllib.request, urllib.error, sqlite3
from types import SimpleNamespace
from pathlib import Path
from unittest.mock import patch
import audit, app, file_index, diagnostics, reports

class V6(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name);self.root=self.base/"disk";self.root.mkdir()
        self.folder=self.base/"reports";self.folder.mkdir(mode=0o700)
        now=time.time()
        for name,size,age in [("movie.mp4",8192,500),("clip.MP4",16384,20),("LICENSE",4096,700),("photo.jpg",8192,40)]:
            p=self.root/name;p.write_bytes(b"x"*size);os.utime(p,(now-age*86400,)*2)
        os.link(self.root/"movie.mp4",self.root/"hardlink.mp4")
        (self.root/"symlink").symlink_to(self.root/"photo.jpg")
        self.name="storage-20261229-120000";self.sid="test-snapshot"
        a=audit.Audit(self.root,progress=0);a.file_index=file_index.IndexWriter(self.folder/(self.name+".sqlite"),self.sid)
        a.scan();a.file_index.finish();self.report=audit.make_report(a,{})
        self.report["file_index"]={"filename":self.name+".sqlite","snapshot_id":self.sid,"entries":a.file_index.count}
        self.json=self.folder/(self.name+".json");self.json.write_text(json.dumps(self.report))
    def test_index_query(self):
        db=file_index.connect(self.folder/(self.name+".sqlite"),self.sid)
        try:
            ref=self.report["file_analytics"]["reference_unix"];r=file_index.query(db,{},ref)
            self.assertEqual(r["count"],4);self.assertEqual(r["allocated"],self.report["file_analytics"]["scopes"]["all"]["total"]["allocated_bytes"])
            self.assertEqual(file_index.query(db,{"kind":"Video","age":"365","min":"4096"},ref)["count"],1)
            self.assertEqual(file_index.query(db,{"ext":"(no extension)"},ref)["rows"][0]["path"].split("/")[-1],"LICENSE")
            self.assertEqual(file_index.query(db,{"sort":"oldest","limit":"1"},ref)["rows"][0]["extension"],"(no extension)")
            self.assertEqual(file_index.query(db,{"q":"%' OR 1=1 --"},ref)["count"],0)
            self.assertEqual(file_index.query(db,{"limit":"1","offset":"1"},ref)["count"],4)
            selected=r["rows"][0];calls=[]
            file_index.reveal(db,selected["id"],lambda args,**kw:calls.append(args))
            self.assertEqual(calls[0][0:2],["/usr/bin/open","-R"])
            Path(selected["path"]).unlink()
            with self.assertRaises(OSError):file_index.reveal(db,selected["id"],lambda *a,**k:None)
        finally:db.close()
        with self.assertRaises(ValueError):file_index.connect(self.folder/(self.name+".sqlite"),"wrong")
    def test_app_owned_files_cross_batch_boundary(self):
        app_path=self.root/"Applications"/"Example.app"/"Contents"
        cache_path=self.root/"Users"/"sample"/"Library"/"Caches"/"com.google.Chrome"
        app_path.mkdir(parents=True);cache_path.mkdir(parents=True)
        for i in range(4096):
            (app_path/f"file-{i}").write_bytes(b"x")
        (cache_path/"owned-cache").write_bytes(b"x")
        dest=self.folder/"owners.sqlite"
        a=audit.Audit(self.root,progress=0)
        a.file_index=file_index.IndexWriter(dest,"owners")
        try:
            a.scan();a.file_index.finish()
        finally:a.file_index.close()
        db=file_index.connect(dest,"owners")
        try:
            rows=db.execute("SELECT owner,COUNT(*) FROM files GROUP BY owner").fetchall()
            self.assertEqual(dict(rows),{"":4,"Example":4096,"Google Chrome":1})
            self.assertEqual(db.execute("SELECT COUNT(*) FROM files").fetchone()[0],4101)
        finally:db.close()
    def test_unsigned_filesystem_id_and_display_name(self):
        dest=self.folder/"unsigned.sqlite"
        writer=file_index.IndexWriter(dest,"unsigned")
        st=SimpleNamespace(st_dev=1,st_ino=(1<<64)-1,st_mtime=0,st_birthtime=0)
        size=SimpleNamespace(entries=1,allocated=4096,logical=1)
        try:
            writer.add("/example","example","Other user files",("Broken"+chr(0xdcff),"data","path"),st,size)
            writer.finish()
        finally:writer.close()
        db=file_index.connect(dest,"unsigned")
        try:
            row=db.execute("SELECT id,owner,ino FROM files").fetchone()
            self.assertEqual(row["ino"],-1)
            self.assertEqual(row["owner"],"Broken"+chr(92)+"udcff")
            calls=[]
            with patch("file_index.os.lstat",return_value=SimpleNamespace(st_dev=1,st_ino=(1<<64)-1,st_mode=0o100644)):
                file_index.reveal(db,row["id"],lambda args,**kw:calls.append(args))
            self.assertEqual(calls,[["/usr/bin/open","-R","/example"]])
        finally:db.close()
    def test_index_error_no_partial_report(self):
        with patch("reports.folder",return_value=self.folder),patch("sys.argv",["audit.py","--root",str(self.root),"--snapshot","--progress","0"]),patch("file_index.IndexWriter.add",side_effect=sqlite3.InterfaceError("test binding failure")):
            with patch("builtins.print"):self.assertEqual(audit.main(),1)
        self.assertEqual(list(self.folder.glob("*.json")),[self.json])
        self.assertFalse(list(self.folder.glob(".atlas-index-*")))
    def test_folder_server(self):
        store=app.FolderStore(self.folder);key=store.refresh()[0]["id"]
        server,prefix=app.make_server(store);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        origin="http://127.0.0.1:"+str(server.server_port);url=origin+prefix
        try:
            with urllib.request.urlopen(url+"api/files/"+key+"?kind=Video&age=365") as r:self.assertEqual(json.load(r)["count"],1)
            with self.assertRaises(urllib.error.HTTPError):urllib.request.urlopen(origin+"/api/files/"+key)
            with self.assertRaises(urllib.error.HTTPError):urllib.request.urlopen(url+"api/power")
            with urllib.request.urlopen(url+"api/capabilities") as r:
                caps=json.load(r);self.assertFalse(caps["trash"]);self.assertEqual(caps["api_version"],9)
            with urllib.request.urlopen(url+"api/live") as r:self.assertIn("volume",json.load(r))
            with urllib.request.urlopen(url+"api/reports") as r:self.assertIn("measurement",json.load(r)["reports"][0])
            post=lambda endpoint,body,headers:urllib.request.Request(url+endpoint+"/"+key,data=json.dumps(body).encode(),headers=headers)
            headers={"Origin":origin,"Content-Type":"application/json"}
            with urllib.request.urlopen(post("api/duplicates",{"min_bytes":1},headers)) as r:self.assertIn("groups",json.load(r))
            with self.assertRaises(urllib.error.HTTPError) as err:urllib.request.urlopen(post("api/trash",{"confirm":"MOVE TO TRASH","ids":[1]},headers))
            self.assertEqual(err.exception.code,403)
            with self.assertRaises(urllib.error.HTTPError) as err:urllib.request.urlopen(post("api/duplicates",{"min_bytes":1},{}))
            self.assertEqual(err.exception.code,403)
            self.assertEqual(len(list(self.folder.glob("*.json"))),1)
        finally:server.shutdown();server.server_close();thread.join()
    def test_migration(self):
        desktop=self.base/"Desktop";desktop.mkdir();dest=desktop/"Storage Atlas Reports";dest.mkdir()
        src=desktop/(self.name+".json");src.write_bytes(self.json.read_bytes())
        (desktop/"unrelated.json").write_text("{}")
        self.assertEqual(reports.migrate(desktop,dest),1);self.assertFalse(src.exists());self.assertTrue((dest/src.name).exists());self.assertTrue((desktop/"unrelated.json").exists())
    def test_diagnostics(self):
        rows=diagnostics.parse_ps(" 123 1 4.2 51200 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome\n")
        self.assertEqual(rows[0]["app"],"Google Chrome");self.assertEqual(rows[0]["rss_bytes"],51200*1024)
        self.assertEqual(diagnostics.parse_top("PID COMMAND CPU POWER\n123 Google Chrome 2.1 3.2\nPID COMMAND CPU POWER\n123 Google Chrome 4.0 5.0\n")[123]["power_score"],5)
        self.assertFalse(diagnostics.collect(True)["available"])
    def test_cli_snapshot(self):
        with patch("reports.folder",return_value=self.folder),patch("sys.argv",["audit.py","--root",str(self.root),"--snapshot","--progress","0"]):
            with patch("builtins.print"):self.assertEqual(audit.main(),0)
        snaps=[p for p in self.folder.glob("*.json") if p!=self.json];self.assertEqual(len(snaps),1)
        d=json.loads(snaps[0].read_text());self.assertEqual(d["file_index"]["entries"],4)
        self.assertTrue((self.folder/d["file_index"]["filename"]).exists())
if __name__=="__main__":unittest.main()
