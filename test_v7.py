import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
import live_state, snapshot_job, install_launcher

class V7(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name)
    def test_folder_change(self):
        import sqlite3,change_index
        folder=self.base/"chosen";folder.mkdir()
        blob=folder/"big";blob.write_bytes(b"x"*8192)
        os.link(blob,folder/"link")
        (folder/"symlink").symlink_to(self.base)
        first=live_state.scan_inventory(folder,self.base/"first.sqlite")
        self.assertEqual(first["files"],1);self.assertEqual(first["logical_bytes"],8192)
        blob.unlink();(folder/"link").unlink();(folder/"new").write_bytes(b"x"*1024)
        second=live_state.scan_inventory(folder,self.base/"second.sqlite")
        old=sqlite3.connect(self.base/"first.sqlite");new=sqlite3.connect(self.base/"second.sqlite")
        try:change=change_index.compare(change_index.records(old),change_index.records(new))
        finally:old.close();new.close()
        self.assertEqual(change["logical_delta"],-7168)
        self.assertEqual(change["counts"],{"only_after":1,"only_before":1,"changed":0})
    def test_live_cache(self):
        import time
        power=Mock();power.get.return_value={"cycle_count":10}
        folder=self.base/"watched";folder.mkdir();(folder/"x").write_bytes(b"x"*4096)
        live=live_state.LiveState(self.base,power,volume_path=self.base,interval=600);self.addCleanup(live.close)
        self.assertIsNone(live.get()["watch"])
        result=live.get("disk");self.assertGreater(result["volume"]["total_bytes"],0)
        def finished():
            for _ in range(200):
                r=live.get(str(self.base))["watch"]
                if r["state"]!="scanning":return r
                time.sleep(.01)
            self.fail("scan did not finish")
        first=finished();self.assertEqual(first["result"]["files"],1);self.assertIsNone(first["result"]["comparison"])
        (folder/"x").unlink();(folder/"y").write_bytes(b"y"*1024)
        live.get("disk",refresh=True);second=finished()
        self.assertEqual(second["result"]["comparison"]["logical_delta"],-3072)
        live.get("disk",reset=True);self.assertIsNone(finished()["result"]["comparison"])
    def test_watch_validation(self):
        folder=self.base/"safe";folder.mkdir()
        self.assertEqual(live_state.watch_path("disk",self.base,self.base),self.base)
        self.assertEqual(live_state.watch_path("home",self.base,self.base),self.base)
        self.assertEqual(live_state.watch_path("safe",self.base,self.base),folder)
        self.assertEqual(live_state.watch_path("~/safe",self.base,self.base),folder)
        with self.assertRaises(ValueError):live_state.watch_path("missing",self.base,self.base)
    def test_snapshot_status_and_terminal(self):
        runner=Mock()
        job=snapshot_job.SnapshotJob(self.base,runner)
        self.assertEqual(job.start()["state"],"running")
        argv=runner.call_args.args[0]
        self.assertEqual(argv[:2],["/usr/bin/osascript","-e"])
        self.assertIn("sudo /usr/bin/python3",argv[-1])
        self.assertIn("--snapshot --model-details --progress-file",argv[-1])
        job.progress.write_text('{"samples":[{"entries":123}]}')
        self.assertEqual(job.status()["progress"]["samples"][0]["entries"],123)
        with self.assertRaises(ValueError):job.start()
        marker=job.marker;marker.write_text("0\n")
        self.assertEqual(job.status()["state"],"completed");self.assertFalse(marker.exists())
        job.start();job.marker.write_text("1\n")
        self.assertEqual(job.status(),{"state":"failed","exit_code":1})
    def test_snapshot_launch_failure(self):
        job=snapshot_job.SnapshotJob(self.base,Mock(side_effect=subprocess.CalledProcessError(1,"osascript")))
        with self.assertRaises(subprocess.CalledProcessError):job.start()
        self.assertFalse(list(self.base.glob(".atlas-job-*")))
    def test_launcher_safe(self):
        path=self.base/"Atlas.command";repo=self.base/"space ' repo"
        install_launcher.install(path,repo,True)
        self.assertTrue(path.stat().st_mode&stat.S_IXUSR)
        self.assertIn("--allow-trash",path.read_text())
        self.assertIn("exec /usr/bin/python3",path.read_text())
        with self.assertRaises(FileExistsError):install_launcher.install(path,repo)
    def test_measurements(self):
        ret=snapshot_job.measurement({"timestamp_utc":"2026-12-01","power":{"available":True,"cycle_count":20,"maximum_capacity_percent":98},"apfs":{"container_capacity_bytes":100,"container_free_bytes":25},"scope":{"profile":"full"},"summary":{"allocated_bytes":75}})
        self.assertEqual((ret["cycles"],ret["free"],ret["health"]),(20,25,98))
        self.assertIsNone(snapshot_job.measurement({"power":None})["cycles"])
if __name__=="__main__":unittest.main()
