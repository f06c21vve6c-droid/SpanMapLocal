import json
from pathlib import Path
import tempfile
import unittest
import sys
import subprocess

HERE = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(HERE))
import knowledge as km

class KnowledgeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name).resolve()
        self.root = self.base / "source"
        self.scripts = self.root / "demo-package/scripts"
        self.scripts.mkdir(parents=True)
        self.index = self.root / km.CONTROL / "graph.json"
        self.docs = self.root / "README-CLOUD.md"
        (self.root / "tests").mkdir()
        self.profile=False
        self.put("demo-package/scripts/a.py", b"from b import work as w\ndef run():\n    return w()\n")
        self.put("demo-package/scripts/b.py", b"def work():\n    return 7\n")
    def tearDown(self):
        self.temp.cleanup()
    def put(self, rel, raw):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(raw)
        return p
    def initialize(self):
        if not self.profile:
            docs=["README-CLOUD.md"] if self.docs.exists() else []
            km.init(self.root,["demo-package/scripts","tests"],[],docs)
            self.profile=True
    def build(self):
        self.initialize()
        return km.create(self.root)
    def data(self):
        return km.fresh(self.root)
    def test_hash_exact_stale_and_incremental(self):
        first = self.build()
        self.assertEqual((first["parsed"],first["reused"]), (2,0))
        unchanged = km.create(self.root, True)
        self.assertEqual((unchanged["parsed"],unchanged["reused"]), (0,2))
        old = first["fingerprint"]
        b = self.scripts / "b.py"
        before = b.stat()
        b.write_bytes(b"def work():\n    return 9\n")
        # Same length/mtime must still invalidate.
        import os
        os.utime(b, ns=(before.st_atime_ns,before.st_mtime_ns))
        with self.assertRaisesRegex(km.MapError, "stale"):
            self.data()
        change = km.create(self.root, True)
        self.assertEqual((change["parsed"],change["reused"]), (1,1))
        self.assertNotEqual(change["fingerprint"], old)
    def test_new_and_deleted_nodes(self):
        self.build()
        (self.scripts/"b.py").unlink()
        self.put("demo-package/scripts/c.py", b"def new(): pass\n")
        with self.assertRaisesRegex(km.MapError, "stale"):
            self.data()
        r=km.create(self.root,True)
        self.assertEqual((r["deleted"],r["parsed"],r["reused"]),(1,1,1))
        names=[n["name"] for f in self.data()["files"].values() for n in f["nodes"]]
        self.assertNotIn("work",names); self.assertIn("new",names)
    def test_inferred_import_and_call_with_source(self):
        self.build()
        d=self.data()
        e=[e for e in d["edges"] if e["kind"]=="call" and e["spelling"]=="w"]
        self.assertEqual(len(e),1); self.assertEqual(e[0]["confidence"],"inferred")
        self.assertTrue(e[0]["target"].endswith(":work"))
        n=km.explain(d,"work")
        self.assertEqual(n["matches"][0]["line"],1)
        self.assertEqual(n["matches"][0]["sha256"],km.digest((self.scripts/"b.py").read_bytes()))
    def test_ambiguous_import_never_guesses(self):
        self.put("tests/b.py",b"def work(): return 4\n")
        self.build()
        e=[e for e in self.data()["edges"] if e["kind"]=="call" and e["spelling"]=="w"]
        self.assertEqual(e[0]["confidence"],"ambiguous"); self.assertIsNone(e[0]["target"])
        self.assertEqual(e[0]["candidate_count"],2)
    def test_shadow_bindings_never_guessed(self):
        self.put("demo-package/scripts/a.py", b"from b import work as w\ndef run(w):\n    return w()\n")
        self.build()
        e=[e for e in self.data()["edges"] if e["kind"]=="call" and e["spelling"]=="w"]
        self.assertEqual(e[0]["confidence"],"ambiguous"); self.assertIsNone(e[0]["target"])
    def test_bom_and_markdown_heading(self):
        self.put("demo-package/scripts/bom.py",b"\xef\xbb\xbfdef bom(): pass\n")
        self.put("README-CLOUD.md",b"# Main\n## Local\ntext\n```\n# fake\n```\n## Last\n")
        self.build()
        d=self.data()
        self.assertEqual([x["name"] for x in d["files"]["README-CLOUD.md"]["nodes"]],["README-CLOUD.md","Main","Local","Last"])
        self.assertEqual(d["files"]["demo-package/scripts/bom.py"]["nodes"][1]["name"],"bom")
    def test_denied_documents_and_sensitive_files(self):
        for rel in ("data/b.py","demo-package/scripts/client.pdf","demo-package/scripts/data.xlsx",
                    "demo-package/scripts/.env","demo-package/scripts/secret.py","demo-package/scripts/credentials.py",
                    "demo-package/scripts/cache/b.py","demo-package/scripts/__pycache__/x.py",
                    "tools/glmocr-public/real.png","tools/glmocr-public/cache.pyc","private/contracts.docx"):
            self.put(rel,b"PRIVATE_SENTINEL_NOT_VALID_CODE")
        self.build()
        d=self.data()
        self.assertEqual(len(d["files"]),2)
        self.assertNotIn("PRIVATE_SENTINEL",self.index.read_text())
    def test_symlink_and_hardlink_rejected(self):
        target=self.base/"outside.py"
        target.write_text("def private(): pass\n")
        p=self.scripts/"foreign.py"
        try: p.symlink_to(target)
        except OSError as e: self.skipTest("symlink unavailable: "+str(e))
        with self.assertRaisesRegex(km.MapError,"symlink"):
            self.build()
        p.unlink()
        import os
        try: os.link(target,p)
        except OSError as e: self.skipTest("hardlink unavailable: "+str(e))
        with self.assertRaisesRegex(km.MapError,"hard-linked"):
            self.build()
    def test_symlink_ancestor_rejected(self):
        other=self.base/"outside"
        other.mkdir()
        (self.root/"tests").rmdir()
        try: (self.root/"tests").symlink_to(other,target_is_directory=True)
        except OSError as e: self.skipTest("symlink unavailable: "+str(e))
        with self.assertRaisesRegex(km.MapError,"symlink"):
            self.build()
    def test_corrupt_index_rejected(self):
        self.build()
        d=json.loads(self.index.read_text())
        d["files"]["demo-package/scripts/a.py"]["sha256"]="0"*64
        self.index.write_text(json.dumps(d))
        with self.assertRaisesRegex(km.MapError,"checksum"):
            self.data()
    def test_no_write_to_source(self):
        with self.assertRaisesRegex(km.MapError,"missing"):
            km.create(self.root)
        self.build()
        with self.assertRaisesRegex(km.MapError,"exists"):
            self.build()
        self.assertEqual(len(list(self.scripts.glob("*.py"))),2)
    def test_bounds_and_noise(self):
        for i in range(24):
            self.put(f"demo-package/scripts/extra{i}.py",("def work"+str(i)+"(): pass\n").encode())
        self.build(); d=self.data()
        r=km.query(d,"work",20)
        raw=km.bounded(r,512)
        self.assertLessEqual(len(raw),512); self.assertTrue(json.loads(raw)["truncated"])
        self.assertEqual(km.query(d,"qzxvzzplm")["matches"],[])
        with self.assertRaises(km.MapError): km.query(d,"x"*501)
    def test_exact_cli_flag_body_hit(self):
        self.put("demo-package/scripts/cli.py", b"def handler(parser):\n    parser.add_argument('--max-items')\n    return parser\n")
        self.build()
        r=km.query(self.data(),"--max-items")
        top=r["matches"][0]
        self.assertEqual(top["name"],"handler")
        self.assertEqual(top["hit_line"],2)
        self.assertEqual(top["read_window"],[1,3])

    def test_lexical_source_not_persisted(self):
        self.put("demo-package/scripts/a.py", b"def routed():\n    return 'synthetic_only_marker'\n")
        self.build()
        self.assertNotIn("synthetic_only_marker",self.index.read_text())
        r=km.query(self.data(),"synthetic_only_marker")
        self.assertEqual(r["matches"][0]["name"],"routed")
        self.assertEqual(r["matches"][0]["hit_line"],2)
        self.assertNotIn("synthetic_only_marker",km.compact(r).decode())

    def test_graph_caller_and_no_match(self):
        self.build()
        r=km.query(self.data(),"work caller")
        self.assertIn("run",[n["name"] for n in r["matches"][:4]])
        self.assertEqual(km.query(self.data(),"qzunknownsentinel")["status"],"no_match")

    def test_compact_projection_and_bounds(self):
        self.build(); q=km.project_result(km.query(self.data(),"work"))
        self.assertEqual(set(q["sources"]),{m["path"] for m in q["matches"]})
        self.assertTrue(all("sha256" not in m for m in q["matches"]))
        raw=km.bounded(q,650); d=json.loads(raw)
        self.assertLessEqual(len(raw),650)
        self.assertEqual(set(d["sources"]),{m["path"] for m in d["matches"]})

    def test_expand_exact_and_reject_bad_inputs(self):
        p=self.put("demo-package/scripts/a.py",("def worker():\n"+"    x = " + repr("x"*85)+"\n") .encode())
        self.build(); d=self.data();q=km.project_result(km.query(d,"worker"));n=q["matches"][0]
        r=km.expand(d,n["id"],q["fingerprint"],2,12)
        self.assertEqual(r["sha256"],km.digest(p.read_bytes()))
        self.assertEqual(r["source_lines"][0]["text"],p.read_text().splitlines()[1])
        for bad,fp,at in [("../private",q["fingerprint"],None),(n["id"],"0"*64,None),(n["id"],q["fingerprint"],9999)]:
            with self.assertRaises(km.MapError):km.expand(d,bad,fp,at)
        with self.assertRaises(km.MapError):km.expand(d,n["id"],q["fingerprint"],None,25)
        self.put("demo-package/scripts/b.py",b"def work(): return 10\n")
        with self.assertRaisesRegex(km.MapError,"stale"):self.data()
        km.create(self.root,True)
        with self.assertRaisesRegex(km.MapError,"fingerprint"):km.expand(self.data(),n["id"],q["fingerprint"])

    def test_literal_window_and_relation_mode(self):
        self.put("demo-package/scripts/a.py",b"from b import work as w\ndef run():\n    extra=1\n    extra=2\n    return w() # synthetic guard\n")
        self.build();d=self.data()
        q=km.project_result(km.query(d,"guard",10,"hybrid","synthetic guard,work"))
        self.assertEqual(q["mode"],"lexical")
        self.assertTrue(all(m["kind"]=="source_window" and m["line"]<=m["hit_line"]<=m["end"] and m["end"]-m["line"]<=5 for m in q["matches"]))
        match=next(m for m in q["matches"] if m["path"].endswith("/a.py") and m["hit_line"]==5)
        r=km.expand(d,match["id"],q["fingerprint"])
        self.assertIn({"line":5,"text":"    return w() # synthetic guard"},r["source_lines"])
        self.assertIn("run",[n["name"] for n in km.query(d,"work",10,"relations")["matches"]])
        self.assertEqual(km.query(d,"unknownsentinel",10,"lexical")["status"],"no_match")
        with self.assertRaises(km.MapError):km.query(d,"guard",10,"relations","guard")
        with self.assertRaises(km.MapError):km.query(d,"guard",10,"lexical","a")

    def test_cli_expand_full_and_history(self):
        self.initialize()
        km.decision_add(self.root,"Fixture work","work","test","archived","Synthetic decision only")
        self.build()
        c=[sys.executable,"-B",str(HERE/"knowledge.py"),"--root",str(self.root)]
        q=json.loads(subprocess.run(c+["query","work"],capture_output=True,check=True).stdout);n=q["matches"][0]
        d=json.loads(subprocess.run(c+["expand","--id",n["id"],"--fingerprint",q["fingerprint"]],capture_output=True,check=True).stdout)
        self.assertEqual(d["source_lines"][0]["text"],"def work():")
        full=json.loads(subprocess.run(c+["--full","query","work"],capture_output=True,check=True).stdout)
        self.assertIn("sha256",full["matches"][0])
        decision=json.loads(subprocess.run(c+["expand","--id","D01","--fingerprint",q["fingerprint"]],capture_output=True,check=True).stdout)
        self.assertEqual(decision["status"],"historical_decision")

    def _parse_tsv(self, raw):
        lines=raw.decode("utf-8").split("\n")
        self.assertEqual(lines[-1],"")
        head=lines[0].split("\t")
        self.assertEqual(head[0],"KM20")
        self.assertEqual(len(head),9)
        files={};rows=[];decisions=[]
        for line in lines[1:-1]:
            f=line.split("\t")
            if f[0]=="F":
                self.assertEqual(len(f),3)
                self.assertNotIn(f[1],files)
                files[f[1]]=json.loads('"'+f[2]+'"')
            elif f[0]=="P":
                self.assertEqual(len(f),8)
                rows.append({"path":files[f[1]],"id":f[2],"line":int(f[3]),"end":int(f[4]),
                             "hit_line":None if f[5]=="-" else int(f[5]),"kind":json.loads('"'+f[6]+'"'),"name":json.loads('"'+f[7]+'"')})
            elif f[0]=="D":
                self.assertEqual(len(f),2);decisions.append(f[1])
            else:self.fail("unexpected TSV row")
        self.assertEqual(len(rows),int(head[4]))
        self.assertEqual(int(head[5])-len(rows),int(head[6]))
        self.assertEqual(len(decisions),int(head[7]))
        self.assertEqual(set(files.values()),{r["path"] for r in rows})
        return head,rows

    def test_tsv_cli_parity_and_expand(self):
        self.build()
        c=[sys.executable,"-B",str(HERE/"knowledge.py"),"--root",str(self.root),"--max-bytes","8192"]
        for query_args in (["query","work","--limit","10"],["query","work","--mode","relations"],["query","work","--terms","work,return"]):
            full=json.loads(subprocess.run(c+query_args,capture_output=True,check=True).stdout)
            result=subprocess.run(c+["--format","tsv"]+query_args,capture_output=True,check=True)
            head,rows=self._parse_tsv(result.stdout)
            self.assertEqual(head[1],full["fingerprint"])
            expected=[{k:n.get(k) for k in ("path","id","line","end","hit_line","kind","name")} for n in full["matches"]]
            self.assertEqual(rows,expected)
            first=rows[0];args=["expand","--id",first["id"],"--fingerprint",head[1]]
            if first["hit_line"] is not None:args+=["--at",str(first["hit_line"])]
            expanded=json.loads(subprocess.run(c+args,capture_output=True,check=True).stdout)
            self.assertEqual(expanded["sha256"],full["sources"][first["path"]])
        invalid=subprocess.run(c+["--format","tsv","--full","query","work"],capture_output=True)
        self.assertEqual(invalid.returncode,2)

    def test_tsv_budget_prefix_and_unicode_escape(self):
        for i in range(12):
            self.put(f"demo-package/scripts/extra{i}.py",b"def work(): pass\n")
        self.put("README-CLOUD.md",("# work\tстрока \"цитата\" \\ slash\u2028перенос\u202eнеобычный\n").encode())
        self.build(); data=self.data();q=km.query(data,"work",20)
        full=km.compact_tsv(q,8192);head,rows=self._parse_tsv(full)
        small=km.compact_tsv(q,512);h2,r2=self._parse_tsv(small)
        self.assertLessEqual(len(small),512)
        self.assertEqual(r2,rows[:len(r2)])
        self.assertGreater(int(h2[6]),0)
        value="таб\tстр\n\"цитата\"\\slash\u2028\u202e"
        encoded=km.tsv_escape(value)
        self.assertNotIn("\t",encoded);self.assertNotIn("\n",encoded);self.assertNotIn("\u2028",encoded)
        self.assertEqual(json.loads('"'+encoded+'"'),value)

    def test_cli_build_query_update(self):
        base=[sys.executable,"-B",str(HERE/"knowledge.py"),"--root",str(self.root)]
        self.initialize()
        build=subprocess.run(base+["build"],capture_output=True,check=True)
        self.assertEqual(json.loads(build.stdout)["files"],2)
        query=subprocess.run(base+["--max-bytes","1024","query","work"],capture_output=True,check=True)
        self.assertLessEqual(len(query.stdout),1024)
        self.assertEqual(json.loads(query.stdout)["matches"][0]["name"],"work")
        self.put("demo-package/scripts/c.py",b"def added(): pass\n")
        stale=subprocess.run(base+["query","work"],capture_output=True)
        self.assertEqual(stale.returncode,2); self.assertIn(b"stale",stale.stderr)
        update=subprocess.run(base+["update"],capture_output=True,check=True)
        self.assertEqual(json.loads(update.stdout)["parsed"],1)

if __name__=="__main__":
    unittest.main()
