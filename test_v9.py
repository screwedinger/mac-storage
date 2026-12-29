"""Synthetic tests for selective saves and persistent recorder; no personal filesystem scans."""
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import urllib.request
import urllib.error

import app
import live_state
import recordings

class V9(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.root=Path(t.name)/"home";self.root.mkdir()
        self.reports=Path(t.name)/"reports";self.reports.mkdir(mode=0o700)
        self.directory=self.reports/"Diagnostics"
        self.target=self.root/"models";self.target.mkdir()
        self.file=self.target/"model.bin";self.file.write_bytes(b"x"*8192)
        self.clock=time.time()
    def reading(self,ts=None):
        ts=self.clock if ts is None else ts
        return {"timestamp_utc":recordings.utc(ts),"volume":{"available_bytes":1000000,"total_bytes":2000000,"timestamp_utc":recordings.utc(ts)},"power":{"available":True,"timestamp_utc":recordings.utc(ts),"cycle_count":80,"system_load_watts":4.5,"battery_power_watts":-4.5,"maximum_capacity_percent":97,"charging":False},"system":{"load_average":[1,2,3]}}
    def test_persist_and_export(self):
        a=recordings.Telemetry(self.directory,self.reading,start=False)
        a.record(self.reading(),self.clock);a.record(self.reading(self.clock+1),self.clock+1)
        a.record(self.reading(self.clock-60),self.clock+2)
        a.close()
        b=recordings.Telemetry(self.directory,self.reading,start=False)
        self.addCleanup(b.close)
        h=b.history(1,self.clock+10);self.assertEqual(h["samples"],3)
        self.assertEqual(h["points"][0]["system_load_watts"],4.5)
        raw=b.export(1,self.clock+10)["samples"]
        self.assertEqual(raw[0]["battery_power_watts"],-4.5);self.assertIsNone(raw[-1]["system_load_watts"])
        self.assertEqual(b.path.stat().st_mode&0o077,0)
    def test_pause_persists_and_exclusive_writer(self):
        a=recordings.Telemetry(self.directory,lambda:self.reading(time.time()),interval=.02)
        self.addCleanup(a.close)
        for _ in range(100):
            if a.status()["last_sample_utc"]:break
            time.sleep(.01)
        self.assertTrue(a.status()["last_sample_utc"])
        second=recordings.Telemetry(self.directory,self.reading,interval=.02)
        self.assertFalse(second.status()["can_control"]);second.close()
        a.set_enabled(False)
        count=a.history(1)["samples"];time.sleep(.15);self.assertEqual(a.history(1)["samples"],count)
        a.close()
        b=recordings.Telemetry(self.directory,lambda:self.reading(time.time()),interval=.02)
        self.addCleanup(b.close);self.assertFalse(b.status()["enabled"])
        b.set_enabled(True)
        for _ in range(100):
            if b.history(1)["samples"]>count:break
            time.sleep(.02)
        self.assertGreater(b.history(1)["samples"],count)
    def test_checkpoints(self):
        class Cache:
            def get(inner):return self.reading(time.time())["power"]
        live=live_state.LiveState(self.root,Cache(),volume_path=self.root,exclude=(self.reports,));self.addCleanup(live.close)
        store=recordings.Checkpoints(self.directory,live,self.reports)
        with patch("recordings.live_state.scan_inventory") as scan:
            before=store.save({"label":"Storage only","sections":["storage"]})
            self.assertEqual(set(before["data"]),{"storage"});scan.assert_not_called()
        before=store.save({"label":"Before","sections":["storage","folder"],"folder":"~/models"})
        self.assertEqual(before["data"]["folder"]["logical_bytes"],8192)
        self.file.unlink()
        after=store.save({"label":"After","sections":["folder"],"folder":"~/models"})
        self.assertEqual(after["data"]["folder"]["logical_bytes"],0)
        reopened=recordings.Checkpoints(self.directory,live,self.reports)
        self.assertEqual(reopened.list()["total"],3)
        self.assertEqual(reopened.get(before["id"])["data"]["folder"]["files"],1)
        self.assertEqual((self.directory/(before["id"]+".json")).stat().st_mode&0o077,0)
        with self.assertRaises(ValueError):store.save({"sections":["folder"],"folder":"home"})
        with self.assertRaises(ValueError):store.save({"sections":["live"]})
        with patch("recordings.diagnostics.collect",return_value={"available":True,"timestamp_utc":recordings.utc(),"processes":[{"pid":42}],"apps":[]}) as mocked:
            result=store.save({"sections":["processes"]})
            self.assertEqual(result["data"]["processes"]["processes"][0]["pid"],42)
            mocked.assert_called_once()
        self.assertEqual(list(self.reports.glob("*.json")),[])
    def test_http(self):
        store=app.FolderStore(self.reports)
        with patch("app.Path.home",return_value=self.root):server,prefix=app.make_server(store,live_volume=self.root)
        t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
        origin="http://127.0.0.1:"+str(server.server_port);url=origin+prefix
        def get(p):
            with urllib.request.urlopen(url+p,timeout=10) as r:return json.load(r)
        def post(p,v,allowed=True):
            req=urllib.request.Request(url+p,data=json.dumps(v).encode(),headers={"Origin":origin if allowed else "http://example.invalid","Content-Type":"application/json"})
            with urllib.request.urlopen(req,timeout=10) as r:return json.load(r)
        try:
            c=get("api/capabilities");self.assertEqual(c["api_version"],9);self.assertTrue(c["telemetry"] and c["checkpoints"])
            with self.assertRaises(urllib.error.HTTPError) as denied:post("api/checkpoints",{"sections":["storage"]},False)
            self.assertEqual(denied.exception.code,403)
            saved=post("api/checkpoints",{"sections":["storage","folder"],"folder":str(self.target)})
            self.assertEqual(get("api/checkpoints")["total"],1)
            self.assertEqual(get("api/checkpoints/"+saved["id"])["data"]["folder"]["logical_bytes"],8192)
            post("api/telemetry/settings",{"enabled":False})
            self.assertFalse(get("api/telemetry?hours=1")["status"]["enabled"])
            self.assertIn("samples",get("api/telemetry/export?hours=1"))
            self.assertEqual(list(self.reports.glob("*.json")),[])
        finally:server.shutdown();server.server_close();t.join()

if __name__=="__main__":unittest.main()
