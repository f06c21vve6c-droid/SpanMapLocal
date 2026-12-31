import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT=Path(__file__).resolve().parents[1]/"scripts"/"knowledge.py"
sys.path.insert(0,str(SCRIPT.parent))
import knowledge as km

class IsolationTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.base=Path(self.temp.name).resolve()
        self.left=self.project("alpha")
        self.right=self.project("beta")
    def tearDown(self):
        self.temp.cleanup()
    def project(self,name):
        root=self.base/name
        (root/"src"/"inner").mkdir(parents=True)
        (root/"src"/"inner"/"work.py").write_text("def same():\n    return 17\n",encoding="utf-8")
        (root/"main.py").write_text("from src.inner.work import same\n",encoding="utf-8")
        return root
    def init(self,root):
        return km.init(root,["src"],["main.py"],[])
    def cli(self,root,*args):
        return subprocess.run([sys.executable,"-B",str(SCRIPT),"--root",str(root),*args],capture_output=True)
    def test_explicit_project_init_no_ambient_scan(self):
        self.assertEqual(self.cli(self.left,"build").returncode,2)
        self.assertFalse((self.left/km.CONTROL).exists())
        self.init(self.left)
        self.assertFalse((self.right/km.CONTROL).exists())
        self.assertEqual(km.create(self.left)["files"],2)
        self.assertEqual(self.cli(self.right,"query","same").returncode,2)
    def test_identical_source_separate_candidate_and_fingerprint(self):
        self.init(self.left); self.init(self.right)
        a=km.create(self.left); b=km.create(self.right)
        self.assertNotEqual(a["fingerprint"],b["fingerprint"])
        qa=km.project_result(km.query(km.fresh(self.left),"same"))
        qb=km.project_result(km.query(km.fresh(self.right),"same"))
        self.assertNotEqual(qa["matches"][0]["id"],qb["matches"][0]["id"])
        with self.assertRaisesRegex(km.MapError,"fingerprint"):
            km.expand(km.fresh(self.right),qa["matches"][0]["id"],qa["fingerprint"])
        with self.assertRaisesRegex(km.MapError,"unknown"):
            km.expand(km.fresh(self.right),qa["matches"][0]["id"],qb["fingerprint"])
    def test_copied_profile_and_foreign_graph_rejected(self):
        self.init(self.left); km.create(self.left)
        shutil.copytree(self.left/km.CONTROL,self.right/km.CONTROL)
        with self.assertRaisesRegex(km.MapError,"another project"): km.fresh(self.right)
        third=self.project("gamma"); self.init(third); km.create(third)
        shutil.copyfile(self.left/km.CONTROL/"graph.json",third/km.CONTROL/"graph.json")
        with self.assertRaisesRegex(km.MapError,"another project"): km.fresh(third)
        with self.assertRaisesRegex(km.MapError,"another project"): km.create(third,True)
    def test_decisions_separate_and_stale(self):
        self.init(self.left); self.init(self.right)
        a=km.create(self.left); b=km.create(self.right)
        km.decision_add(self.left,"alpha-only decision","uniquealpha","v1","accepted_candidate","Synthetic approved decision.")
        with self.assertRaisesRegex(km.MapError,"stale"): km.fresh(self.left)
        c=km.create(self.left,True)
        self.assertEqual((c["parsed"],c["reused"]),(0,2))
        self.assertNotEqual(c["fingerprint"],a["fingerprint"])
        self.assertEqual(km.fresh(self.right)["source_fingerprint"],b["fingerprint"])
        self.assertEqual(km.query(km.fresh(self.left),"uniquealpha")["decisions"][0]["id"],"D01")
        self.assertEqual(km.query(km.fresh(self.right),"uniquealpha")["decisions"],[])
        with self.assertRaisesRegex(km.MapError,"unknown"):
            km.expand(km.fresh(self.right),"D01",b["fingerprint"])
    def test_recursive_scope_and_explicit_docs_only(self):
        root=self.left
        for rel in ("data/bad.py","documents/bad.py","src/data/bad.py","src/private/bad.py","src/.venv/x.py","src/cache/x.py","src/client.pdf","src/secret.py","src/normal.md","src/inner/extra.json","elsewhere.py"):
            p=root/rel; p.parent.mkdir(parents=True,exist_ok=True); p.write_text("NOTALLOWED")
        (root/"README.md").write_text("# Technical\nSynthetic docs only")
        km.init(root,["src"],["main.py"],["README.md"])
        self.assertEqual(km.create(root)["files"],3)
        idx=(root/km.CONTROL/"graph.json").read_text()
        self.assertNotIn("NOTALLOWED",idx)
        self.assertEqual(km.query(km.fresh(root),"NOTALLOWED")["matches"],[])
        self.assertEqual((root/km.CONTROL/".gitignore").read_text(),"*\n!.gitignore\n")
    def test_scope_and_windows_paths_rejected(self):
        for bad in (".","..","/etc","C:/Example/Project","src/../main.py","src//inner","src\\inner","src/data","src/secret.py","src/CON.py","src/name.py.","src/name.py:stream","src/*","src/credentials"):
            with self.subTest(path=bad), self.assertRaises(km.MapError): km.safe_rel(bad)
        with self.assertRaises(km.MapError): km.init(self.left,[],[],[])
        with self.assertRaises(km.MapError): km.init(self.left,["."],[],[])
        self.assertFalse((self.left/km.CONTROL).exists())
        with self.assertRaises(km.MapError): km.safe_root(Path.home())
        with self.assertRaises(km.MapError): km.safe_root(Path(self.left.anchor))
        with self.assertRaises(km.MapError): km.safe_root("relative/project")
        with self.assertRaises(km.MapError): km.safe_root(str(self.left.parent)+"/./alpha")
    def test_control_links_and_source_alias_rejected(self):
        target=self.base/"profile-outside"; target.mkdir()
        try:
            (self.left/km.CONTROL).symlink_to(target,target_is_directory=True)
            alias=self.base/"alias"; alias.symlink_to(self.right,target_is_directory=True)
        except OSError as e: self.skipTest("symlink unavailable: "+str(e))
        with self.assertRaisesRegex(km.MapError,"symlink"): self.init(self.left)
        with self.assertRaisesRegex(km.MapError,"symlink"): self.init(alias)
        self.assertEqual(list(target.iterdir()),[])
    def test_lexical_other_languages_no_inferred_ast_edges(self):
        p=self.left/"src"/"inner"/"logic.ts"; p.write_text("export function lexicalOnly() { return 73; }\n")
        self.init(self.left); km.create(self.left)
        data=km.fresh(self.left); node=data["files"]["src/inner/logic.ts"]["nodes"][0]
        self.assertEqual(node["kind"],"source_text")
        self.assertFalse(any(e["src"]==node["id"] or e["target"]==node["id"] for e in data["edges"]))
        r=km.project_result(km.query(data,"lexicalOnly",10,"lexical","lexicalOnly"))
        first=r["matches"][0]; self.assertEqual(first["path"],"src/inner/logic.ts")
        self.assertEqual(km.expand(data,first["id"],r["fingerprint"])["source_lines"][0]["text"],p.read_text().strip())
    def test_cli_init_build_query_expand_update(self):
        r=self.cli(self.left,"init","--include-dir","src","--include-file","main.py")
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertEqual(json.loads(r.stdout)["status"],"initialized")
        build=self.cli(self.left,"build"); self.assertEqual(build.returncode,0,build.stderr)
        q=self.cli(self.left,"--format","tsv","query","same","--terms","same")
        self.assertEqual(q.returncode,0,q.stderr)
        rows=[l.split("\t") for l in q.stdout.decode().splitlines()]
        self.assertEqual(rows[0][0],"KM20")
        p=next(x for x in rows if x[0]=="P")
        x=self.cli(self.left,"expand","--id",p[2],"--fingerprint",rows[0][1])
        self.assertEqual(x.returncode,0,x.stderr)
        self.assertEqual(json.loads(x.stdout)["status"],"ok")
        (self.left/"src/inner/work.py").write_text("def same():\n    return 19\n")
        self.assertEqual(self.cli(self.left,"query","same").returncode,2)
        self.assertEqual(json.loads(self.cli(self.left,"update").stdout)["parsed"],1)
