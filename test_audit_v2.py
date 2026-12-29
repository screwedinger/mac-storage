"""Synthetic tests; never scan a real user directory."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import mac_storage_audit_v2 as m

class AuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
    def tearDown(self): self.tmp.cleanup()
    def file(self,name,n=8192,data=None):
        p=self.root/name; p.parent.mkdir(parents=True,exist_ok=True)
        p.write_bytes(b"x"*n if data is None else data)
        return p
    def run_audit(self,**kw):
        a=m.Audit(str(self.root),progress=kw.pop("progress",0),**kw)
        a.monitor.start()
        try: a.scan()
        finally: a.monitor.stop()
        return a,m.make_report(a,m.collect_allocation(a.root,a))
    def fixture(self):
        p=self.file("Users/test-person/Desktop/Screen Recording A.mov")
        self.file("Users/test-person/Desktop/project/node_modules/a/node_modules/b.js")
        self.file("Users/test-person/Desktop/project/.git/objects/keep")
        self.file("Users/test-person/Library/Caches/Google/Chrome/cache.bin")
        self.file("Users/test-person/Library/Application Support/Google/Chrome/Default/Cache/cache")
        self.file("Users/test-person/Library/Application Support/Google/Chrome/OptGuideOnDeviceModel/weights.bin")
        self.file("Users/test-person/Library/Application Support/Google/GoogleUpdater/crx_cache/update")
        self.file("Applications/Google Chrome.app/Contents/Info.plist")
        self.file("Library/Application Support/Logi/LGHUB/cache/download")
        self.file("Users/test-person/.npm/_cacache/pkg")
        self.file("Users/test-person/.ollama/models/blobs/sha256-"+"a"*64)
        self.file("Users/test-person/.ollama/models/manifests/registry.ollama.ai/library/example/latest",
                  data=json.dumps({"layers":[{"digest":"sha256:"+"a"*64}]}).encode())
        self.file("private/var/large-system-file")
        os.link(p,p.with_name("duplicate.mov"))
        os.symlink(self.root,p.with_name("cycle"))
    def test_disjoint_accounting(self):
        self.fixture(); a,r=self.run_audit()
        expected={}
        for p in list(self.root.rglob("*"))+[self.root]:
            s=p.lstat(); expected[(s.st_dev,s.st_ino)]=s
        for kind,attr in [("allocated_bytes","st_blocks"),("logical_bytes","st_size")]:
            n=sum(getattr(s,attr) for s in expected.values())*(512 if attr=="st_blocks" else 1)
            self.assertEqual(r["summary"][kind],n)
            self.assertEqual(sum(x[kind] for x in r["categories"]),n)
            self.assertEqual(sum(x[kind] for x in r["cleanup"]["summary"]),n)
            self.assertEqual(sum(x[kind] for x in r["root_groups"]),n)
        self.assertEqual(a.duplicate_links,1)
        self.assertEqual(a.symlinks,1)
    def test_app_and_cleanup(self):
        self.fixture(); a,r=self.run_audit()
        apps={x["name"]:x for x in r["applications"]}
        chrome=apps["Google Chrome"]
        self.assertEqual(set(x["component"] for x in chrome["components"]),{"binary","cache","data","on-device AI model"})
        self.assertIn("Google (shared)",apps)
        self.assertIn("Logitech G HUB",apps)
        self.assertEqual(sum(x["allocated_bytes"] for x in chrome["components"]),chrome["allocated_bytes"])
        self.assertTrue(any("node_modules" in x["path"] for x in r["cleanup"]["candidates"]))
        self.assertFalse(any("/.git" in x["path"] for x in r["cleanup"]["candidates"]))
        self.assertEqual(len([x for x in r["cleanup"]["candidates"] if "node_modules" in x["path"]]),1)
        self.assertLessEqual(sum(x["allocated_bytes"] for x in r["cleanup"]["candidates"]),
                             sum(x["allocated_bytes"] for x in r["cleanup"]["summary"] if x["category"]!="not flagged"))
    def test_tree(self):
        self.fixture(); a,r=self.run_audit(tree_nodes=12,tree_min=1,tree_depth=12)
        def verify(n):
            for key in ("allocated_bytes","logical_bytes","entries"):
                self.assertEqual(n[key],n["other"][key]+sum(c[key] for c in n["children"]))
                self.assertGreaterEqual(n["other"][key],0)
            return 1+sum(verify(c) for c in n["children"])
        self.assertLessEqual(verify(r["tree"]),13)
        self.assertEqual(r["tree"]["allocated_bytes"],r["summary"]["allocated_bytes"])
    def test_profiles(self):
        self.fixture(); _,full=self.run_audit()
        _,clean=self.run_audit(profile="cleanup")
        self.assertLess(clean["summary"]["allocated_bytes"],full["summary"]["allocated_bytes"])
        self.assertGreater(clean["scope"]["excluded_entries"],0)
        self.assertTrue(clean["scope"]["partial"])
        self.assertIsNone(clean["apfs"]["data_residual_bytes"])
        _,custom=self.run_audit(profile="custom",includes=(("Users","test-person","Desktop"),))
        self.assertFalse(custom["applications"])
        self.assertLess(custom["summary"]["allocated_bytes"],clean["summary"]["allocated_bytes"])
    def test_model_details(self):
        self.fixture(); _,a=self.run_audit(model_details=False); _,b=self.run_audit(model_details=True)
        self.assertIn("example:latest",a["ollama"]["models"][0]["name"])
        self.assertIsNone(a["ollama"]["models"][0]["allocated_bytes"])
        self.assertGreater(b["ollama"]["models"][0]["allocated_bytes"],0)
    def test_sparse(self):
        p=self.file("Users/a/sparse",1)
        with p.open("ab") as f: f.truncate(128*1024*1024)
        _,r=self.run_audit()
        self.assertGreater(r["rankings"]["files_logical"][0]["logical_bytes"],r["rankings"]["files_logical"][0]["allocated_bytes"])
    def test_privacy(self):
        self.fixture(); _,r=self.run_audit(share=True,model_details=True,tree_min=1)
        s=json.dumps(r)
        for name in ("test-person","Screen Recording A.mov","weights.bin","registry.ollama.ai",str(self.root)):
            self.assertNotIn(name,s)
        self.assertIn("path#",s)
    def test_permission_error_and_slow_watchdog(self):
        self.file("Users/a/blocked/x")
        self.file("Users/a/slow/x")
        real=os.scandir
        def fake(path):
            if str(path).endswith("/blocked"): raise PermissionError(13,"denied")
            if str(path).endswith("/slow"): time.sleep(.12)
            return real(path)
        log=io.StringIO()
        with patch.object(m.os,"scandir",side_effect=fake),contextlib.redirect_stderr(log):
            a,r=self.run_audit(progress=.03,slow=.04)
        self.assertEqual(r["errors"]["counts"]["EACCES"],1)
        self.assertGreaterEqual(r["performance"]["slow_operation_count"],1)
        self.assertTrue(any(x["operation"]=="scandir_open" for x in r["performance"]["slow_operations"]))
        self.assertTrue(any(x["operation_age_seconds"]>=.04 for x in r["performance"]["progress_samples"]))
        self.assertIn("waiting",log.getvalue())
    def test_apfs_fixture_full_vs_filtered(self):
        info={"DeviceIdentifier":"disk3s5"}
        apfs={"Containers":[{"ContainerReference":"disk1","Volumes":[{"DeviceIdentifier":"disk1s1"}]},
                            {"ContainerReference":"disk3","CapacityCeiling":100000000,
                             "CapacityFree":20000000,"Volumes":[{"DeviceIdentifier":"disk3s5","Roles":["Data"],"CapacityInUse":70000000},
                             {"DeviceIdentifier":"disk3s1","Roles":["System"],"CapacityInUse":10000000}]}]}
        c,v=m.apfs_summary(info,apfs)
        self.assertEqual(v["CapacityInUse"],70000000)
        a,_=self.run_audit()
        def fake(*args):
            if args[0]=="info": return info,None
            if args[:2]==("apfs","list"):return apfs,None
            if args[0]=="list":return {"AllDisksAndPartitions":[]},None
            return {"Snapshots":[]},None
        with patch.object(m.sys,"platform","darwin"),patch.object(m,"DEFAULT_ROOT",a.root),patch.object(m,"diskutil_plist",side_effect=fake):
            full=m.collect_allocation(a.root,a)
            self.assertEqual(full["data_residual_bytes"],70000000-a.total.allocated)
            a.profile="cleanup"
            self.assertIsNone(m.collect_allocation(a.root,a)["data_residual_bytes"])
    def test_json_cli_and_comparison(self):
        self.file("Users/a/file")
        cmd=[sys.executable,m.__file__,"--root",str(self.root),"--progress","0","--json","-"]
        x=subprocess.run(cmd,capture_output=True,text=True,check=True)
        r=json.loads(x.stdout)
        self.assertEqual(r["schema_version"],2)
        p=self.root/"report.json"
        m.write_json_new(p,r)
        with self.assertRaises(FileExistsError): m.write_json_new(p,r)
        y=subprocess.run(cmd+["--compare",str(p)],capture_output=True,text=True,check=True)
        self.assertTrue(json.loads(y.stdout)["comparison"]["comparable"])
        _,anon=self.run_audit(share=True)
        self.assertFalse(m.compare_reports(anon,r)["comparable"])
    def test_default_no_manifest_reads(self):
        self.fixture()
        with patch.object(m.os,"open",side_effect=AssertionError("unexpected open")):
            _,r=self.run_audit()
        self.assertTrue(r["ollama"]["models"])

if __name__=="__main__": unittest.main(verbosity=2)
