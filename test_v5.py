import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
import urllib.request
import urllib.error
from unittest.mock import patch
import app
import power
from audit import Audit, make_report


class V5(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        root = self.base/"root"
        folder = root/"Users"/"sample"/"Desktop"
        folder.mkdir(parents=True)
        video = folder/"movie.mp4"
        video.write_bytes(b"x"*8192)
        os.utime(video, (time.time()-400*86400,)*2)
        os.link(video, folder/"same.mp4")
        (folder/"photo.jpg").write_bytes(b"x"*4096)
        (folder/"script.py").write_text("print(1)")
        (folder/"link.jpg").symlink_to(folder/"photo.jpg")
        self.root = root
        a = Audit(root, progress=0)
        a.monitor.start()
        try: a.scan()
        finally: a.monitor.stop()
        self.report = make_report(a,{})
        self.raw = json.dumps(self.report).encode()

    def test_file_analytics(self):
        d=self.report["file_analytics"]["scopes"]["all"]
        self.assertEqual(d["total"]["entries"],3)
        self.assertEqual(next(x["entries"] for x in d["extensions"] if x["label"]=="mp4"),1)
        self.assertEqual(next(x["entries"] for x in d["ages"] if x["label"]=="365+ days"),1)
        for key in ("types","ages","extensions","type_age"):
            for field in ("allocated_bytes","logical_bytes","entries"):
                self.assertEqual(sum(x[field] for x in d[key]), d["total"][field])
        self.assertEqual(len(self.report["file_analytics"]["old_personal_files"]),1)

    def test_power(self):
        x=power.parse_battery({"CycleCount":72,"CurrentCapacity":80,"ExternalConnected":False,"IsCharging":False,
                              "PowerTelemetryData":{"BatteryPower":2**64-18656,"SystemLoad":18656},
                              "AppleRawMaxCapacity":4200,"DesignCapacity":5000,"Serial":"private"},
                              "Now drawing from 'Battery Power'",{"maximum_capacity_percent":91,"condition":"Normal"})
        self.assertEqual(x["cycle_count"],72)
        self.assertEqual(x["battery_power_watts"],-18.656)
        self.assertEqual(x["maximum_capacity_percent"],91)
        self.assertNotIn("Serial",x)
        with patch("power.run",return_value=json.dumps({"SPPowerDataType":[{"sppower_battery_health_info":{"sppower_battery_health_maximum_capacity":"94%","sppower_battery_health_condition":"Normal","sppower_cycle_count":22}}]}).encode()):
            self.assertEqual(power.profiler_health(),{"maximum_capacity_percent":94,"condition":"Normal","cycle_count":22})

    def test_persistence_and_discovery(self):
        desktop=self.base/"Desktop";desktop.mkdir()
        store=app.Store(self.base/"reports",desktop)
        src=desktop/"storage-20261229-120000.json"
        src.write_bytes(b"{")
        self.assertEqual(store.refresh(),[])
        src.write_bytes(self.raw)
        (desktop/"unrelated.json").write_bytes(self.raw)
        (desktop/"storage-20261229-120001.json").symlink_to(src)
        self.assertEqual(len(store.refresh()),1)
        key=store.refresh()[0]["id"]
        self.assertEqual(json.loads(store.get(key)),self.report)
        store.save(json.dumps(self.report,indent=2).encode())
        self.assertEqual(len(store.refresh()),1)
        new=app.Store(store.directory,desktop)
        self.assertEqual(len(new.refresh()),1)
        self.assertEqual(src.read_bytes(),self.raw)
        self.assertEqual(store.directory.stat().st_mode&0o777,0o700)

    def test_http(self):
        store=app.Store(self.base/"reports")
        server,prefix=app.make_server(store)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        origin="http://127.0.0.1:"+str(server.server_port);url=origin+prefix
        try:
            with urllib.request.urlopen(url) as r:
                self.assertIn(b"connect-src 'self'",r.read())
            with self.assertRaises(urllib.error.HTTPError):
                urllib.request.urlopen(origin+"/api/reports")
            req=urllib.request.Request(url+"api/import",data=self.raw,headers={"Origin":origin,"Content-Type":"application/json"})
            with urllib.request.urlopen(req) as r: result=json.load(r)
            with urllib.request.urlopen(url+"api/reports") as r: self.assertEqual(len(json.load(r)["reports"]),1)
            with urllib.request.urlopen(url+"api/report/"+result["id"]) as r: self.assertEqual(json.load(r),self.report)
            with self.assertRaises(urllib.error.HTTPError):
                urllib.request.urlopen(urllib.request.Request(url+"api/import",data=self.raw,headers={"Origin":"https://other.example"}))
        finally:
            server.shutdown();server.server_close();thread.join()


if __name__=="__main__":
    unittest.main()
