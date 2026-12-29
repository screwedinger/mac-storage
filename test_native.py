"""Cross-platform native parity tests. Build native reader explicitly before tests."""
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from audit import Audit, make_report
from benchmark import compare_accounting
from native_scan import LIBRARY, NativeBackend


class NativeParity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not LIBRARY.is_file():
            raise unittest.SkipTest("Run python3 build_native.py to enable native tests")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        folder = self.root / "Users" / "synthetic" / "Desktop"
        folder.mkdir(parents=True)
        self.folder = folder
        file = folder / "file.bin"
        file.write_bytes(b"x" * 16384)
        os.link(file, folder / "linked.bin")
        (folder / "symlink").symlink_to(file)
        (folder / "dangling").symlink_to(folder / "missing")
        (folder / "link_to_root").symlink_to(self.root, target_is_directory=True)
        (folder / "empty").mkdir()
        with open(folder / "sparse", "wb") as f:
            f.seek(2**20)
            f.write(b"x")
        (folder / "日本語📦").write_bytes(b"test")
        for i in range(150):
            (folder / f"small-{i:03}").touch()
        (self.root / "private").mkdir()
        (self.root / "private" / "excluded").write_bytes(b"data")

    def report(self, engine, profile="full", includes=()):
        a = Audit(self.root, progress=0, tree_min=0, engine=engine, profile=profile, includes=includes)
        a.monitor.start()
        try:
            a.scan()
        finally:
            a.monitor.stop()
        report = make_report(a, {})
        self.assertEqual(report["performance"]["engine"], engine)
        return report

    def test_full_accounting(self):
        a, b = self.report("python"), self.report("native")
        self.assertEqual(compare_accounting(a, b), [])
        self.assertEqual(b["summary"]["duplicate_hardlinks"], 1)
        self.assertEqual(b["summary"]["symlinks"], 3)
        self.assertGreater(b["performance"]["native_batches"], 2)

    def test_filtered_accounting(self):
        a, b = (self.report(engine, "custom", (("Users", "synthetic", "Desktop"),))
                for engine in ("python", "native"))
        self.assertEqual(compare_accounting(a,b), [])
        self.assertEqual(b["performance"]["metadata_strategy"], "readdir_batched_lstat_filtered")
        self.assertGreater(b["scope"]["excluded_entries"], 0)

    def test_individual_metadata_and_batch_lifetime(self):
        class Monitor:
            def call(self, op, path, fn, *args, **kwargs):
                return fn(*args, **kwargs)
        reader = NativeBackend()
        it = reader.open(str(self.folder), os.lstat(self.folder), Monitor(), eager=True)
        try:
            entries = list(it)
        finally:
            it.close()
        self.assertEqual(len(entries), len(list(self.folder.iterdir())))
        for entry in entries:
            native, reference = entry.stat(), os.lstat(entry.path)
            for k in ("st_dev", "st_ino", "st_nlink", "st_size", "st_blocks", "st_mode"):
                self.assertEqual(getattr(native,k), getattr(reference,k), k)
        with self.assertRaises(OSError):
            reader.open(str(self.folder / "link_to_root"), os.lstat(self.root), Monitor(), eager=True)
        with self.assertRaises(OSError):
            reader.open(str(self.folder), os.lstat(self.root), Monitor(), eager=True)

    def test_missing_root_fails(self):
        with self.assertRaises(OSError):
            Audit(self.root / "missing", engine="native").scan()


if __name__ == "__main__":
    unittest.main()
