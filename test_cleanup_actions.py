import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import cleanup_actions as actions
import file_index

class CleanupActions(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.home=Path(self.tmp.name)/"home";self.home.mkdir()
        self.report=self.home/"Desktop"/"Storage Atlas Reports";self.report.mkdir(parents=True)
        self.data=self.home/"Downloads";self.data.mkdir()
        self.a=self.data/"a";self.a.write_bytes(b"a"*100)
        self.b=self.data/"b";self.b.write_bytes(b"a"*100)
        self.c=self.data/"c";self.c.write_bytes(b"b"*100)
        self.d=self.data/"changed";self.d.write_bytes(b"a"*100)
        self.lib=self.home/"Library";self.lib.mkdir();self.protected=self.lib/"private";self.protected.write_bytes(b"a"*100)
        self.own=self.report/"snapshot-data";self.own.write_bytes(b"a"*100)
        self.index=self.report/"storage-20261229-120000.sqlite"
        writer=file_index.IndexWriter(self.index,"cleanup-test")
        for path in (self.a,self.b,self.c,self.d,self.protected,self.own):
            st=path.stat();writer.add(str(path),path.name,"Other user files",None,st,SimpleNamespace(entries=1,allocated=st.st_blocks*512,logical=st.st_size))
        writer.finish()
        self.db=file_index.connect(self.index,"cleanup-test");self.addCleanup(self.db.close)
        self.d.write_bytes(b"x"*101)
    def test_duplicate_detection(self):
        result=actions.duplicates(self.db,self.home,self.report,1)
        self.assertEqual(len(result["groups"]),1)
        self.assertEqual([r["path"] for r in result["groups"][0]["files"]],[str(self.a),str(self.b)])
        self.assertEqual(result["skipped"],1)
        self.assertFalse(result["truncated"])
        self.assertEqual(actions.duplicates(self.db,self.home,self.report,101)["groups"],[])
    def test_trash_validation(self):
        runner=Mock()
        out=actions.trash(self.db,[1,4,5,6,999],self.home,self.report,runner)
        self.assertEqual([r["ok"] for r in out],[True,False,False,False,False])
        self.assertEqual(runner.call_count,1)
        argv=runner.call_args.args[0]
        self.assertEqual(argv[:2],["/usr/bin/osascript","-e"])
        self.assertEqual(argv[-1],str(self.a))
        self.assertNotIn("empty trash",argv[2].lower())
        self.assertTrue(self.a.exists())  # No real Finder action in tests.
        for ids in ([],[1,1],[True],[0],[str(1)],list(range(1,102))):
            with self.assertRaises(ValueError):actions.trash(self.db,ids,self.home,self.report,runner)
    def test_symlink_and_bundle_denied(self):
        outside=Path(self.tmp.name)/"outside";outside.mkdir()
        link=self.data/"link";link.symlink_to(outside)
        self.assertFalse(actions.personal_path(link/"x",self.home,self.report))
        self.assertFalse(actions.personal_path(self.data/"Test.app"/"binary",self.home,self.report))
        self.assertFalse(actions.personal_path(self.data/".git"/"config",self.home,self.report))
        self.assertFalse(actions.personal_path(self.report/"report.json",self.home,self.report))
        self.assertTrue(actions.personal_path(self.a,self.home,self.report))
    def test_stale_same_size(self):
        st=self.b.stat();self.b.write_bytes(b"z"*100);os.utime(self.b,ns=(st.st_atime_ns,st.st_mtime_ns+1000000000))
        runner=Mock()
        self.assertFalse(actions.trash(self.db,[2],self.home,self.report,runner)[0]["ok"])
        runner.assert_not_called()
    def test_same_sample_different_middle(self):
        # Equal lengths and matching sampled regions, but one different byte in an un-sampled range.
        x=self.data/"large1";y=self.data/"large2";payload=bytes(500000)
        x.write_bytes(payload);y.write_bytes(payload[:100000]+b"x"+payload[100001:])
        dest=self.report/"extra.sqlite";writer=file_index.IndexWriter(dest,"extra")
        for p in (x,y):
            st=p.stat();writer.add(str(p),p.name,"Other user files",None,st,SimpleNamespace(entries=1,allocated=st.st_blocks*512,logical=st.st_size))
        writer.finish();db=file_index.connect(dest,"extra")
        try:
            result=actions.duplicates(db,self.home,self.report,1)
            self.assertEqual(result["hashed"],2);self.assertEqual(result["groups"],[])
        finally:db.close()

if __name__=="__main__":unittest.main()
