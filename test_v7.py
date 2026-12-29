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
    def test_model_store_change(self):
        models=self.base/"models";blobs=models/"blobs";blobs.mkdir(parents=True)
        manifests=models/"manifests"/"registry.ollama.ai"/"library"/"model";manifests.mkdir(parents=True)
        tag=manifests/"latest";tag.write_text("{}")
        blob=blobs/"sha256-abc";blob.write_bytes(b"x"*8192)
        os.link(blob,blobs/"hardlink")
        (blobs/"symlink").symlink_to(self.base)
        first=live_state.model_store(models)
        self.assertEqual(first["files"],2);self.assertEqual(first["logical_bytes"],8194)
        self.assertEqual(first["models"],["registry.ollama.ai/library/model:latest"])
        blob.unlink();(blobs/"hardlink").unlink();tag.unlink()
        second=live_state.model_store(models)
        self.assertEqual(second["logical_bytes"],0);self.assertEqual(second["models"],[])
        self.assertEqual(live_state.model_store(self.base/"missing")["allocated_bytes"],0)
    def test_live_cache(self):
        power=Mock();power.get.return_value={"cycle_count":10}
        with patch("live_state.model_store",return_value={"available":True}) as scan:
            live=live_state.LiveState(self.base,power,model_path=self.base/"model")
            a=live.get();b=live.get()
            self.assertEqual(scan.call_count,1)
            self.assertGreater(a["volume"]["total_bytes"],0)
            self.assertEqual(b["power"]["cycle_count"],10)
            live.model_at-=11;live.get()
            self.assertEqual(scan.call_count,2)
    def test_snapshot_status_and_terminal(self):
        runner=Mock()
        job=snapshot_job.SnapshotJob(self.base,runner)
        self.assertEqual(job.start()["state"],"running")
        argv=runner.call_args.args[0]
        self.assertEqual(argv[:2],["/usr/bin/osascript","-e"])
        self.assertIn("sudo /usr/bin/python3",argv[-1])
        self.assertIn("--snapshot --model-details",argv[-1])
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
