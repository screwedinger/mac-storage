"""Synthetic integration tests: actual SQLite files, local HTTP, no user files."""
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import urllib.request

import app
import audit
import file_index
import live_state
import reports

class V8(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)/"home";self.root.mkdir()
        self.report=Path(self.tmp.name)/"reports";self.report.mkdir(mode=0o700)
        self.a=self.root/"one.bin";self.a.write_bytes(b"a"*8192)
        self.b=self.root/"two.bin";self.b.write_bytes(b"a"*8192)
        self.c=self.root/"different.bin";self.c.write_bytes(b"b"*4096)
    def snapshot(self,when):
        name="storage-20261229-"+when
        scan=audit.Audit(self.root,progress=0)
        scan.file_index=file_index.IndexWriter(self.report/(name+".sqlite"),when)
        scan.scan();scan.file_index.finish()
        d=audit.make_report(scan,{})
        d["timestamp_utc"]="2026-12-29T"+when[:2]+":"+when[2:4]+":"+when[4:]+ "+00:00"
        d["file_index"]={"filename":name+".sqlite","snapshot_id":when,"entries":scan.file_index.count}
        (self.report/(name+".json")).write_text(json.dumps(d))
        return reports.fingerprint(d)
    def test_http_workflows(self):
        previous=self.snapshot("120000")
        self.c.unlink();(self.root/"new.bin").write_bytes(b"x"*2048)
        self.a.write_bytes(b"a"*16384);self.b.write_bytes(b"a"*16384)
        current=self.snapshot("120001")
        store=app.FolderStore(self.report);store.refresh()
        with patch("app.Path.home",return_value=self.root):
            server,prefix=app.make_server(store,live_volume=self.root)
        t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
        origin="http://127.0.0.1:"+str(server.server_port);url=origin+prefix
        def get(p):
            with urllib.request.urlopen(url+p,timeout=10) as r:return json.load(r)
        def post(p,v):
            req=urllib.request.Request(url+p,data=json.dumps(v).encode(),headers={"Origin":origin,"Content-Type":"application/json"})
            with urllib.request.urlopen(req,timeout=10) as r:return json.load(r)
        try:
            changes=get("api/file-changes/"+current+"?baseline="+previous)
            self.assertEqual(changes["counts"],{"only_after":1,"only_before":1,"changed":2})
            self.assertEqual(changes["logical_delta"],14336)
            only=get("api/file-changes/"+current+"?baseline="+previous+"&q=one.bin")
            self.assertEqual(only["total"],1)
            self.assertEqual(only["logical_delta"],8192)
            started=post("api/duplicate-scan/"+current,{"min_bytes":1})
            self.assertIn(started["state"],("running","completed"))
            for _ in range(200):
                state=get("api/duplicate-scan/"+current)
                if state["state"]=="completed":break
                self.assertNotEqual(state["state"],"failed",state);time.sleep(.01)
            else:self.fail("duplicate job did not finish")
            self.assertEqual(state["result"]["redundant_logical_bytes"],16384)
            self.assertEqual(len(state["result"]["groups"]),1)
            self.assertTrue(self.a.exists() and self.b.exists())
            result=get("api/live?watch=disk")
            self.assertTrue(result["watch"]["available"])
            for _ in range(200):
                result=get("api/live?watch=disk")["watch"]
                if result["state"]=="ready":break
                self.assertNotEqual(result["state"],"error",result);time.sleep(.01)
            else:self.fail("live baseline did not finish")
            self.assertEqual(result["result"]["files"],3)
            self.a.unlink()
            get("api/live?watch=disk&refresh=1")
            for _ in range(200):
                r=get("api/live?watch=disk")["watch"]
                if r["state"]=="ready":break
                self.assertNotEqual(r["state"],"error",r);time.sleep(.01)
            else:self.fail("live comparison did not finish")
            self.assertEqual(r["result"]["comparison"]["counts"]["only_before"],1)
            self.assertEqual(r["result"]["comparison"]["logical_delta"],-16384)
            self.assertEqual(len(list(self.report.glob("*.json"))),2)
        finally:server.shutdown();server.server_close();t.join()
    def test_progress_sidecar(self):
        target=self.report/".atlas-job-test.progress.json"
        a=audit.Audit(self.root,progress=0)
        a.monitor.progress_path=target
        a.monitor.start();a.scan();a.monitor.stop()
        data=json.loads(target.read_text());self.assertGreaterEqual(len(data["samples"]),2)
        self.assertEqual(data["samples"][-1]["regular_files"],3)
        self.assertEqual(target.stat().st_mode&0o077,0)
    def test_exclusion_and_cancellation(self):
        (self.root/"reports").mkdir();(self.root/"reports"/"private").write_bytes(b"z"*500)
        path=self.report/"temporary.sqlite"
        data=live_state.scan_inventory(self.root,path,exclude=[self.root/"reports"])
        self.assertEqual(data["files"],3)
        with self.assertRaises(InterruptedError):live_state.scan_inventory(self.root,self.report/"cancel.sqlite",cancel=lambda:True)

if __name__=="__main__":unittest.main()
