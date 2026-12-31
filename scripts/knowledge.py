#!/usr/bin/env python3
"""Project-local knowledge map: explicit source scope, Python AST and lexical navigation."""
from __future__ import annotations

import argparse
import ast
from collections import Counter, defaultdict
import hashlib
import math
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tempfile
import tokenize
import unicodedata
import uuid
from io import BytesIO

SCHEMA = 2
VERSION = "2.0.0"
MAX_FILE = 1_000_000
MAX_FILES = 400
MAX_INPUT = 15_000_000
MAX_INDEX = 24_000_000
MAX_NODES = 30_000
MAX_EDGES = 100_000
MAX_OUTPUT = 8192
PROFILE_SCHEMA = 1
CONTROL = ".knowledge-map"
CODE_SUFFIXES = {".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".cs", ".go", ".rs", ".c", ".cpp", ".h", ".hpp", ".sql", ".sh", ".ps1"}
DOC_SUFFIXES = {".md", ".rst"}
SHA = re.compile(r"[0-9a-f]{64}\Z")
DENY_DIR = {"data","datasets","documents","document","reports","report","artifacts","artifact","assets","attachments","private","secrets","credentials","venv","env","node_modules","vendor","__pycache__","cache","tmp","temp","dist","build","out","logs","backups","backup","uploads","downloads","exports"}
SENSITIVE = re.compile(r"(?:^|[_. -])(?:passwords?|secrets?|credentials?|tokens?|keys?|private|localdata|authdata|customerdata|clientdata|wallet|certificates?|env)(?:[_. -]|$)", re.I)
MAX_VISITS = 20_000
MAX_DEPTH = 20
MAX_DECISIONS = 99
TOPICS = []  # no project-specific aliases or archived decisions in the global tool

class MapError(ValueError):
    pass

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def compact(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")

def safe_rel(rel):
    if not isinstance(rel, str) or not rel or len(rel)>500 or chr(92) in rel or ":" in rel or rel.startswith("/") or rel.endswith("/"):
        raise MapError("use a literal project-relative POSIX path")
    components=rel.split("/")
    if len(components)>MAX_DEPTH or any(not v or v in (".","..") or v.startswith(".") or
            v.endswith((".", " ")) or any(ord(c)<32 or unicodedata.category(c) in ("Cf","Cs","Zl","Zp") or c in '<>"|?*' for c in v) or
            v.casefold() in DENY_DIR or v.casefold().startswith(("tmp", "__pycache__", "backup")) or
            SENSITIVE.search(v) or re.fullmatch(r"(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?",v,re.I) for v in components):
        raise MapError("excluded, reserved or unsafe relative path")
    return rel

def allowed(rel):
    try:
        safe_rel(rel)
        return PurePosixPath(rel).suffix.casefold() in CODE_SUFFIXES | DOC_SUFFIXES
    except MapError:
        return False

def not_link(path, *, missing=False):
    """Reject symlinks/junctions at every path segment. No hostile-race guarantee."""
    path = Path(os.path.abspath(path))
    for part in reversed((path, *path.parents)):
        try:
            st = part.lstat()
        except FileNotFoundError:
            if missing and part == path:
                return
            raise MapError("missing path: " + part.name)
        if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400:
            raise MapError("symlink/reparse point rejected: " + part.name)

def safe_root(path):
    raw=os.fspath(path)
    path=Path(raw)
    if not path.is_absolute() or ".." in path.parts or raw.startswith(("//",chr(92)*2)) or os.path.normcase(os.path.normpath(raw))!=os.path.normcase(raw):
        raise MapError("use an explicit absolute local project directory")
    not_link(path)
    if not path.is_dir() or path.parent==path:
        raise MapError("root must be a non-drive project directory")
    real=Path(os.path.realpath(path))
    if os.path.normcase(os.fspath(path))!=os.path.normcase(os.fspath(real)):
        raise MapError("project alias rejected; use its canonical path")
    home=Path(os.path.realpath(Path.home()))
    if real==home or real in home.parents or real.name.casefold() in DENY_DIR or real.name.startswith(".") or real.name.casefold() in ("users","home","workspace","scratch"):
        raise MapError("home, broad parent or excluded directory cannot be a project root")
    if os.name=="nt":
        import ctypes
        drive_type=ctypes.windll.kernel32.GetDriveTypeW
        drive_type.argtypes=[ctypes.c_wchar_p]; drive_type.restype=ctypes.c_uint
        if drive_type(str(real.anchor)) not in (2,3):
            raise MapError("remote, nonlocal or unknown drive is not supported")
    return real

def root_identity(root):
    st=root.stat()
    return digest(compact([os.name,os.path.normcase(os.fspath(root)),st.st_dev,st.st_ino]))

def read_regular(path, limit, *, hardlinks=False):
    not_link(path)
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or (not hardlinks and before.st_nlink != 1):
        raise MapError("nonregular or hard-linked file rejected: " + path.name)
    if before.st_size > limit:
        raise MapError("file size limit: " + path.name)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as f:
        opened = os.fstat(f.fileno())
        if not stat.S_ISREG(opened.st_mode) or (not hardlinks and opened.st_nlink != 1) or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise MapError("file changed while opening")
        raw = f.read(limit + 1)
        after = os.fstat(f.fileno())
        if (opened.st_size, opened.st_mtime_ns) != (after.st_size, after.st_mtime_ns) or len(raw) != after.st_size or len(raw) > limit:
            raise MapError("file changed or exceeded size limit")
    not_link(path)
    final=path.lstat()
    if (final.st_dev,final.st_ino,final.st_size,final.st_mtime_ns)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns):
        raise MapError("file changed while reading")
    return raw

def control_path(root, filename=None, *, missing=False):
    d=root/CONTROL
    not_link(d,missing=missing and filename is None)
    if d.exists() and not d.is_dir():
        raise MapError("control path is not a directory")
    if filename is None:
        return d
    if filename not in ("profile.json","graph.json"):
        raise MapError("unknown control file")
    p=d/filename
    not_link(p,missing=missing)
    return p

def atomic_json(path, data, existing=False, limit=MAX_INDEX):
    raw=compact(dict(data,integrity=digest(compact(data))))+b"\n"
    if len(raw)>limit: raise MapError("control file byte limit")
    not_link(path, missing=not existing)
    if not existing:
        with path.open("xb") as f: f.write(raw)
    else:
        # Keep writes in the dedicated directory and reject symlinks/hardlinks.
        read_regular(path,limit)
        fd,tmpname=tempfile.mkstemp(prefix=".knowledge-",dir=path.parent)
        try:
            with os.fdopen(fd,"wb") as f: f.write(raw)
            read_regular(path,limit)
            os.replace(tmpname,path)
        finally:
            if os.path.exists(tmpname): os.unlink(tmpname)
    return len(raw)

def read_checked(path,limit):
    data=json.loads(read_regular(path,limit))
    if not isinstance(data,dict): raise MapError("control file must be a JSON object")
    body_sha=data.pop("integrity",None)
    if body_sha!=digest(compact(data)): raise MapError("control file content checksum failed")
    return data

def checked_profile(root, profile):
    if set(profile)!={"profile_schema","project_id","root_identity","dirs","files","docs","decisions"} or profile["profile_schema"]!=PROFILE_SCHEMA:
        raise MapError("profile schema mismatch")
    if not re.fullmatch(r"[a-f0-9]{32}",str(profile["project_id"])) or profile["root_identity"]!=root_identity(root):
        raise MapError("profile belongs to another project or moved root")
    scopes=[]
    for key in ("dirs","files","docs"):
        values=profile[key]
        if not isinstance(values,list) or len(values)>MAX_FILES: raise MapError("invalid scope")
        for val in values:
            safe_rel(val)
            suffix=PurePosixPath(val).suffix.casefold()
            if key=="files" and suffix not in CODE_SUFFIXES: raise MapError("include-file accepts supported code only")
            if key=="docs" and suffix not in DOC_SUFFIXES: raise MapError("include-doc accepts explicit MD/RST only")
            scopes.append(val)
    if not scopes or len(scopes)!=len(set(v.casefold() for v in scopes)):
        raise MapError("profile needs a nonempty distinct allowlist")
    if not isinstance(profile["decisions"],list) or len(profile["decisions"])>MAX_DECISIONS:
        raise MapError("invalid decision log")
    for pos,d in enumerate(profile["decisions"],1):
        if not isinstance(d,dict) or set(d)!={"id","topic","tags","recorded_version","status","basis"} or d["id"]!=f"D{pos:02d}":
            raise MapError("invalid decision record")
        for k,cap in (("topic",160),("tags",300),("recorded_version",120),("status",80),("basis",1200)):
            if not isinstance(d[k],str) or not 1<=len(d[k])<=cap or any(ord(c)<32 for c in d[k]):
                raise MapError("invalid decision field")
    return profile

def load_profile(root):
    return checked_profile(root,read_checked(control_path(root,"profile.json"),128_000))

def init(root, dirs, files, docs):
    root=safe_root(root)
    profile=checked_profile(root,{"profile_schema":PROFILE_SCHEMA,"project_id":uuid.uuid4().hex,
       "root_identity":root_identity(root),"dirs":list(dirs),"files":list(files),"docs":list(docs),"decisions":[]})
    # Explicit selection validation before creating any project state.
    for key in ("dirs","files","docs"):
        for rel in profile[key]:
            p=root/rel
            not_link(p)
            if key=="dirs":
                if not p.is_dir(): raise MapError("selected directory is not a directory")
            elif not stat.S_ISREG(p.lstat().st_mode) or p.lstat().st_nlink!=1:
                raise MapError("selected file is not a regular unique file")
    d=control_path(root,missing=True)
    if d.exists(): raise MapError("profile directory already exists; do not overwrite it")
    d.mkdir(mode=0o700)
    # Generated project state is local and must not enter Git by default.
    with (d/".gitignore").open("xb") as f: f.write(b"*\n!.gitignore\n")
    atomic_json(control_path(root,"profile.json",missing=True),profile,limit=128_000)
    return {"status":"initialized","project_id":profile["project_id"],"dirs":profile["dirs"],"files":profile["files"],"docs":profile["docs"],"next":"build"}

def decision_add(root,topic,tags,version,status,basis):
    root=safe_root(root); profile=load_profile(root)
    pid=f"D{len(profile['decisions'])+1:02d}"
    profile["decisions"].append({"id":pid,"topic":topic,"tags":tags,"recorded_version":version,"status":status,"basis":basis})
    checked_profile(root,profile)
    atomic_json(control_path(root,"profile.json"),profile,existing=True,limit=128_000)
    return {"status":"decision_added","id":pid,"next":"update before querying"}

def scan(root,profile=None):
    root=safe_root(root)
    profile=load_profile(root) if profile is None else checked_profile(root,profile)
    names=set()
    visits=0
    def add(rel):
        names.add(rel)
        if len(names)>MAX_FILES: raise MapError("source file count limit")
    for rel in (*profile["docs"],*profile["files"]):
        p=root/rel
        if p.exists() or p.is_symlink(): add(rel)
    def walk(d, depth):
        nonlocal visits
        if depth>MAX_DEPTH: raise MapError("source tree depth limit")
        not_link(d)
        if not d.is_dir(): raise MapError("source directory is not a directory")
        for p in d.iterdir():
            visits+=1
            if visits>MAX_VISITS: raise MapError("source directory visit limit")
            rel=p.relative_to(root).as_posix()
            try: safe_rel(rel)
            except MapError: continue
            st=p.lstat()
            # Even a directory symlink named as a file is never followed.
            if stat.S_ISLNK(st.st_mode) or getattr(st,"st_file_attributes",0)&0x400:
                raise MapError("symlink/reparse point in selected source scope")
            if stat.S_ISDIR(st.st_mode): walk(p,depth+1)
            elif p.suffix.casefold() in CODE_SUFFIXES: add(rel)
    for dirname in profile["dirs"]:
        d=root/dirname
        if d.exists() or d.is_symlink(): walk(d,len(PurePosixPath(dirname).parts))
    if len({n.casefold() for n in names})!=len(names):
        raise MapError("case-colliding source paths")
    out={}; total=0
    for rel in sorted(names):
        raw=read_regular(root/rel,MAX_FILE)
        total+=len(raw)
        if total>MAX_INPUT: raise MapError("source byte limit")
        out[rel]=(digest(raw),raw)
    return root,out,profile

def dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = dotted(node.value)
        return prefix + "." + node.attr if prefix else None
    return None

def node_record(path, name, kind, start, end, parents=(), scope=None):
    if not 1 <= start <= end:
        raise MapError("invalid source interval")
    return {"id": path + ":" + str(start) + ":" + kind + ":" + name, "name": name,
            "kind": kind, "line": start, "end": end, "parents": list(parents),
            "scope": scope, "path": path}

class Collector(ast.NodeVisitor):
    def __init__(self, path, lines):
        self.path = path
        self.module = node_record(path, Path(path).stem, "module", 1, max(lines, 1))
        self.nodes = [self.module]
        self.stack = [self.module]
        self.events = []
        self.bindings = defaultdict(set)

    def visit_Name(self, node):
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self.bindings[self.stack[-1]["id"]].add(node.id)

    def visit_arg(self, node):
        self.bindings[self.stack[-1]["id"]].add(node.arg)
        self.generic_visit(node)

    def visit_function(self, node, kind):
        parent = self.stack[-1]
        record = node_record(self.path, node.name, kind, node.lineno, node.end_lineno,
                             [n["name"] for n in self.stack[1:]], parent["id"])
        self.nodes.append(record)
        # Decorators/defaults/base clauses execute outside the body. Keep V1
        # conservative: not traversing them as body calls.
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
                self.bindings[record["id"]].add(arg.arg)
            for arg in (node.args.vararg, node.args.kwarg):
                if arg:
                    self.bindings[record["id"]].add(arg.arg)
        self.stack.append(record)
        for part in node.body:
            self.visit(part)
        self.stack.pop()

    def visit_FunctionDef(self, node):
        self.visit_function(node, "function" if self.stack[-1]["kind"] != "class" else "method")

    def visit_AsyncFunctionDef(self, node):
        self.visit_FunctionDef(node)

    def visit_ClassDef(self, node):
        self.visit_function(node, "class")

    def visit_Import(self, node):
        for alias in node.names:
            self.events.append({"kind": "import", "scope": self.stack[-1]["id"],
                                "line": node.lineno, "module": alias.name,
                                "name": None, "level": 0, "alias": alias.asname or alias.name.split(".")[0],
                                "dotted_default_binding": alias.asname is None and "." in alias.name})

    def visit_ImportFrom(self, node):
        for alias in node.names:
            self.events.append({"kind": "import", "scope": self.stack[-1]["id"],
                                "line": node.lineno, "module": node.module or "",
                                "name": alias.name, "level": node.level,
                                "alias": alias.asname or alias.name})

    def visit_Global(self, node):
        self.bindings[self.stack[-1]["id"]].update(node.names)

    def visit_Nonlocal(self, node):
        self.bindings[self.stack[-1]["id"]].update(node.names)

    def visit_ExceptHandler(self, node):
        if node.name:
            self.bindings[self.stack[-1]["id"]].add(node.name)
        self.generic_visit(node)

    def visit_MatchAs(self, node):
        if node.name:
            self.bindings[self.stack[-1]["id"]].add(node.name)
        self.generic_visit(node)

    def visit_MatchStar(self, node):
        if node.name:
            self.bindings[self.stack[-1]["id"]].add(node.name)
        self.generic_visit(node)

    def visit_MatchMapping(self, node):
        if node.rest:
            self.bindings[self.stack[-1]["id"]].add(node.rest)
        self.generic_visit(node)

    def visit_Call(self, node):
        name = dotted(node.func)
        if name:
            self.events.append({"kind": "call", "scope": self.stack[-1]["id"],
                                "line": node.lineno, "name": name})
        self.generic_visit(node)

    # Comprehensions/lambdas have separate, implicit scopes; skip instead of
    # incorrectly claiming visibility/resolution. Other dynamic calls omitted.
    def visit_Lambda(self, node): pass
    def visit_ListComp(self, node): pass
    def visit_SetComp(self, node): pass
    def visit_DictComp(self, node): pass
    def visit_GeneratorExp(self, node): pass

def physical_lines(text):
    text=text.replace("\r\n","\n").replace("\r","\n")
    lines=text.split("\n")
    if len(lines)>1 and lines[-1]=="":
        lines.pop()
    return lines

def parse_file(path, sha, raw):
    if path.casefold().endswith(".py"):
        encoding, _ = tokenize.detect_encoding(BytesIO(raw).readline)
        text = raw.decode(encoding)
        tree = ast.parse(raw, filename=path)
        col = Collector(path, len(physical_lines(text)))
        col.visit(tree)
        return {"sha256": sha, "bytes": len(raw), "nodes": col.nodes, "events": col.events,
                "bindings": {k: sorted(v) for k, v in col.bindings.items()}}
    text = raw.decode("utf-8-sig")
    lines = physical_lines(text)
    if PurePosixPath(path).suffix.casefold() in CODE_SUFFIXES:
        node=node_record(path,Path(path).name,"source_text",1,max(len(lines),1))
        return {"sha256":sha,"bytes":len(raw),"nodes":[node],"events":[],"bindings":{}}
    module = node_record(path, Path(path).name, "document", 1, max(len(lines), 1))
    headings = []
    fenced = False
    for i, line in enumerate(lines, 1):
        if line.startswith(("```", "~~~")):
            fenced = not fenced
            continue
        m = re.match(r"^(#{1,6})\s+([^#].*)$", line) if not fenced else None
        if m:
            headings.append((i, len(m[1]), m[2][:160]))
    nodes = [module]
    for i, (start, level, title) in enumerate(headings):
        end = next((p - 1 for p, l, _ in headings[i+1:] if l <= level), len(lines))
        nodes.append(node_record(path, title, "section", start, end, (), module["id"]))
    return {"sha256": sha, "bytes": len(raw), "nodes": nodes, "events": [], "bindings": {}}

def link_files(files):
    nodes = {}
    for path, data in files.items():
        for node in data["nodes"]:
            if node["id"] in nodes:
                raise MapError("duplicate node ID")
            nodes[node["id"]] = node
    if len(nodes) > MAX_NODES:
        raise MapError("node limit")
    children = defaultdict(list)
    modules = defaultdict(list)
    modules_by_path = {}
    allimports = defaultdict(list)
    for node in nodes.values():
        children[(node["scope"], node["name"])].append(node["id"])
        if node["kind"] == "module":
            p = PurePosixPath(node["path"])
            modules[p.stem].append(node["id"])
            modules_by_path[node["path"]] = node["id"]

    edges = []
    def add(src, kind, line, spelling, target=None, confidence="direct", candidates=(), reason="AST"):
        if len(edges) >= MAX_EDGES:
            raise MapError("edge limit")
        edges.append({"src": src, "kind": kind, "line": line, "spelling": spelling,
                      "target": target, "confidence": confidence, "candidates": list(candidates)[:8],
                      "candidate_count": len(candidates), "reason": reason})

    def module_ids(source, module, level):
        parent = PurePosixPath(source).parent
        if level:
            if level > len(parent.parts):
                return []
            p = PurePosixPath(*parent.parts[:len(parent.parts)-level+1])
            base = p.joinpath(*module.split(".")) if module else p
            targets = (str(base) + ".py", str(base / "__init__.py"))
            return [modules_by_path[x] for x in targets if x in modules_by_path]
        if "." in module:
            base = module.replace(".", "/")
            targets = (base + ".py", base + "/__init__.py")
            return [modules_by_path[x] for x in targets if x in modules_by_path]
        # Python path can be altered at runtime. Even one local candidate is
        # inferred, not proof; do not guess among duplicate bare modules.
        return modules.get(module, [])

    def resolve_import(path, event):
        module = event["module"]
        name = event["name"]
        found = module_ids(path, module, event["level"])
        if name is None:
            return [] if event.get("dotted_default_binding") else found
        candidates = [child for mod in found for child in children[(mod, name)]]
        if not module and event["level"] and not candidates and name != "*":
            candidates = module_ids(path, name, event["level"])
        return candidates

    for path, data in files.items():
        for node in data["nodes"]:
            if node["scope"]:
                add(node["scope"], "contains", node["line"], node["name"], node["id"])
        for event in data["events"]:
            if event["kind"] != "import":
                continue
            spelling = "." * event["level"] + event["module"]
            if event["name"] is not None:
                spelling += ":" + event["name"]
            ids = resolve_import(path, event)
            add(event["scope"], "import", event["line"], spelling,
                ids[0] if len(ids) == 1 else None,
                "inferred" if len(ids) == 1 else "ambiguous" if len(ids) > 1 else "direct",
                ids if len(ids) > 1 else (),
                "AST import; local binding inferred" if ids else "AST import; target not resolved")
            if event["name"] != "*":
                allimports[(event["scope"], event["alias"])].append(ids)

    def visible(scope, name):
        here = scope
        while here:
            file = files[nodes[here]["path"]]
            bound = name in file["bindings"].get(here, [])
            definitions = children[(here, name)]
            imports = allimports.get((here, name), [])
            if bound or (definitions and imports) or len(imports) > 1:
                return [], "ambiguous", "local shadowing or multiple bindings"
            if definitions:
                return definitions, "inferred", "lexical definition candidate"
            if imports:
                return imports[0], "inferred", "import alias candidate"
            parent = nodes[here]["scope"]
            # Python function bodies don't inherit a class namespace.
            if parent and nodes[parent]["kind"] == "class" and nodes[here]["kind"] in ("function", "method"):
                parent = nodes[parent]["scope"]
            here = parent
        return [], "direct", "AST call; dynamic/external/unresolved target"

    def resolve_call(scope, name):
        base, *attrs = name.split(".")
        ids, confidence, reason = visible(scope, base)
        if len(ids) > 1:
            return ids, "ambiguous", "several lexical candidates"
        if attrs:
            if len(ids) != 1 or len(attrs) != 1 or nodes[ids[0]]["kind"] != "module":
                return [], "ambiguous" if ids or confidence == "ambiguous" else "direct", "attribute dispatch not resolved"
            ids = children[(ids[0], attrs[0])]
            reason = "module attribute candidate"
        if len(ids) > 1:
            return ids, "ambiguous", reason
        if len(ids) == 1:
            return ids, "inferred", reason
        return [], "ambiguous" if confidence == "ambiguous" else "direct", reason

    for path, data in files.items():
        for event in data["events"]:
            if event["kind"] != "call":
                continue
            ids, confidence, reason = resolve_call(event["scope"], event["name"])
            add(event["scope"], "call", event["line"], event["name"],
                ids[0] if len(ids) == 1 and confidence == "inferred" else None,
                confidence, ids if len(ids) > 1 else (), reason)
    return nodes, edges

def source_fingerprint(scanned,profile):
    # Profile's canonical root identity and its separate decision log bind IDs.
    return digest(compact([profile,{p:sha for p,(sha,_) in scanned.items()}]))

def decision_entries(data):
    return data["_profile"]["decisions"]

def load_index(root, profile):
    data=read_checked(control_path(root,"graph.json"),MAX_INDEX)
    if data.get("schema")!=SCHEMA or data.get("version")!=VERSION:
        raise MapError("index schema/version mismatch; build a new index")
    if data.get("project_id")!=profile["project_id"] or data.get("root_identity")!=root_identity(root):
        raise MapError("index belongs to another project")
    files=data.get("files")
    if not isinstance(files,dict) or len(files)>MAX_FILES or any(not allowed(k) for k in files):
        raise MapError("index paths outside allowed set")
    return data

def create(root,update=False):
    root,scanned,profile=scan(root)
    path=control_path(root,"graph.json",missing=True)
    old=load_index(root,profile) if update else None
    if old is None and path.exists(): raise MapError("index exists; use update")
    old_files=old["files"] if old else {}
    new={}; changed=[]; reused=[]
    for rel,(sha,raw) in scanned.items():
        if rel in old_files and old_files[rel].get("sha256")==sha:
            new[rel]=old_files[rel]; reused.append(rel)
        else:
            new[rel]=parse_file(rel,sha,raw); changed.append(rel)
    removed=sorted(old_files.keys()-new.keys())
    nodes,edges=link_files(new)
    data={"schema":SCHEMA,"version":VERSION,"project_id":profile["project_id"],
          "root_identity":root_identity(root),"source_fingerprint":source_fingerprint(scanned,profile),
          "files":new,"edges":edges}
    length=atomic_json(path,data,existing=update)
    return {"status":"ok","files":len(new),"nodes":len(nodes),"edges":len(edges),
            "parsed":len(changed),"reused":len(reused),"deleted":len(removed),
            "source_bytes":sum(v["bytes"] for v in new.values()),"index_bytes":length,
            "fingerprint":data["source_fingerprint"]}

def fresh(root):
    root=safe_root(root); profile=load_profile(root)
    data=load_index(root,profile)
    root,scanned,profile=scan(root,profile)
    if source_fingerprint(scanned,profile)!=data["source_fingerprint"] or set(scanned)!=set(data["files"]):
        raise MapError("stale index: run update before querying")
    if any(v["sha256"]!=scanned[k][0] for k,v in data["files"].items()):
        raise MapError("stale index: run update before querying")
    data["_sources"]={p:raw for p,(_,raw) in scanned.items()}
    data["_profile"]=profile
    return data

def terms(text):
    text = text.casefold().replace("ё", "е")
    return re.findall(r"[\w]+(?:[.-][\w]+)*", text, re.U)[:48]

STOP = {"где", "как", "что", "кто", "какой", "какая", "какие", "для", "это", "который",
        "можно", "нужно", "the", "of", "a", "an", "to", "how", "what", "is", "does", "in",
        "where","which","when","why","from","and","or","with","that","show","покажи","найди",
        "есть","если","при","чтобы","ли","этот","этого","and","функция","файл","код"}

# Small general-purpose bridging dictionary; no task-specific answers and
# no model-generated semantic expansion. Prefixes are navigation heuristics.
BRIDGE = {
    "ошиб":"error mismatch exception failure", "провер":"check validate verify test",
    "запрет":"reject guard deny", "защит":"guard security",
    "огранич":"limit maximum budget bounded", "размер":"size bytes",
    "токен":"token budget", "контекст":"context", "кэш":"cache lookup storage",
    "кеш":"cache lookup storage", "повтор":"retry reuse refresh",
    "хеш":"sha sha256 hash digest fingerprint", "срок":"date timeout",
    "актуаль":"refresh stale", "источник":"source origin provenance",
    "подтверж":"confirmed verify", "ручн":"manual",
    "выдач":"output result response", "сводк":"summary overview",
    "параметр":"option args argument", "маршрут":"route endpoint",
    "команд":"cli argv options command", "запуск":"launch cli run main",
    "режим":"mode options", "флаг":"flag argument",
    "формул":"formula calculation", "арифметик":"arithmetic calculate decimal",
    "округл":"round rounded rounding", "сумм":"sum total",
    "сравн":"compare difference", "индекс":"index search",
    "безопас":"safe security guard", "тест":"test unittest regression",
    "пут":"path", "сохран":"save persist storage", "очист":"clear cache",
    "пуст":"blank empty missing", "загруз":"load import upload download",
    "выгруз":"export", "вызыва":"call caller invoke", "зависим":"dependency import",
    "интерфейс":"interface ui window", "баз":"database storage db",
    "запрос":"query request", "ответ":"response reply",
    "функц":"function method", "класс":"class", "хранен":"storage database",
    "пользоват":"user account", "настрой":"settings config",
    "обработ":"process parse handle", "созда":"create initialize",
}

def lex_terms(value):
    # Identifiers, flags, and normal words. Exclude long opaque tokens and pure numbers.
    value=re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", value)
    value=value.casefold().replace("ё","е")
    result=set()
    for word in re.findall(r"--[^\W\d_][\w-]*|[^\W\d][\w]*(?:[-.][\w]+)*", value, re.U):
        if 2 <= len(word) <= 64:
            result.add(word)
            if word.startswith("--"): result.add(word[2:])
            for piece in re.split(r"[_\-.]+", word):
                if 2<=len(piece)<=32 and not piece.isdigit(): result.add(piece)
    return result-STOP

GENERIC = {"pdf","ocr","sha","hash","source","data","report","check","main","run","mode",
           "index","test","table","tables","script","file","files","строка","строки","файла","файлов",
           "проверка","проверить","проверяется","работа","работает","делает","получает",
           "исправить","функцию","символы","размер","порядок","получить","использует"}

def expand_query(question):
    primary=lex_terms(question)
    weights={q:0.22 if q in GENERIC else 1.0 for q in primary}
    for t in primary:
        for stem, translations in BRIDGE.items():
            stem=stem.replace("ё","е")
            if t==stem or (len(stem)>=4 and t.startswith(stem)):
                for translation in lex_terms(translations):
                    if translation not in weights:
                        weights[translation]=0.46
    hints={}
    named_hints={}
    topic_candidates=[]
    for keys, values in TOPICS:
        keytokens=lex_terms(keys)
        matches=sum(any(t==k or (len(k)>=4 and t.startswith(k)) or
                        (len(t)>=4 and k.startswith(t)) for k in keytokens) for t in primary)
        if matches:
            vals=values.split()
            paths=[v.casefold() for v in vals if v.endswith(".py")]
            names=[v.casefold() for v in vals if not v.endswith(".py")]
            specific=sum(any(t==k or (len(k)>=4 and t.startswith(k)) or
                             (len(t)>=4 and k.startswith(t)) for k in keytokens)
                         for t in primary if t not in GENERIC and t not in {"проверка","проверить","проверяется","провер","страница"})
            strength=min(3, specific+0.25*(matches-specific))
            topic_candidates.append((strength,paths,names))
    maximum=max((v[0] for v in topic_candidates),default=0)
    for strength,paths,names in topic_candidates:
        if strength<max(0.7,maximum*0.50): continue
        for filename in paths:
            hints[filename]=max(hints.get(filename,0),strength)
            for name in names:
                named_hints[(filename,name)]=max(named_hints.get((filename,name),0),strength)
        for name in names:
            for term in lex_terms(name):
                weights.setdefault(term,0.24)
    return primary,weights,hints,named_hints

def rank(query, data, mode="hybrid"):
    primary,weights,hints,named_hints=expand_query(query)
    if mode=="lexical":
        weights={q:0.22 if q in GENERIC else 1.0 for q in primary}
        hints={}; named_hints={}
    if mode not in ("hybrid","lexical","relations"):
        raise MapError("unknown search mode")
    if not primary: return []
    qfold=query.casefold().replace("ё","е").strip()
    qnorm="".join(re.findall(r"\w+",qfold)).replace("_","")
    # SHA validation already read these exact source bytes. Lexical matching is
    # a local scan, not an LLM context dump; no lexical strings persisted in graph.
    postings={}
    df=Counter()
    for path,raw in data.get("_sources",{}).items():
        text=raw.decode("utf-8-sig",errors="replace")
        found=defaultdict(list)
        for i,line in enumerate(physical_lines(text),1):
            lt=lex_terms(line)
            for term in weights.keys() & lt:
                found[term].append(i)
        postings[path]=found
        df.update(found.keys())
    nfiles=max(1,len(data["files"]))
    idf={t:1+math.log((nfiles+1)/(df[t]+1)) for t in weights}
    scored=[]
    seeds={n["id"] for f in data["files"].values() for n in f["nodes"]
           if n["name"].casefold() in primary and n["name"].casefold() not in GENERIC}
    relation_bonus=defaultdict(float)
    relation_lines=defaultdict(list)
    wants_call=any(x.startswith(("вызыва","call","зависим","связ")) for x in primary)
    for e in data["edges"]:
        if mode!="lexical" and e["confidence"]=="inferred" and e["target"] in seeds and e["kind"] in ("call","import"):
            relation_bonus[e["src"]]=max(relation_bonus[e["src"]],24 if wants_call and e["kind"]=="call" else 10)
            relation_lines[e["src"]].append(e["line"])
    if mode=="relations" and not seeds:
        return []
    for file in data["files"].values():
        for original in file["nodes"]:
            n=dict(original)
            name=n["name"].casefold().replace("ё","е")
            path=n["path"].casefold()
            base=PurePosixPath(path).name
            name_terms=lex_terms(name)
            path_terms=lex_terms(path.replace("/"," "))
            norm="".join(re.findall(r"\w+",name)).replace("_","")
            exact=(qfold in (n["id"].casefold(),name,path,base) or
                   (norm==qnorm and len(norm)>=3))
            score=100 if exact else 0
            direct_name=primary & name_terms
            direct_path=primary & path_terms
            score+=sum(10*idf[t]*weights[t] for t in direct_name)
            if n["kind"] in ("module","document"): score+=sum(4*idf[t]*weights[t] for t in direct_path)
            else: score+=sum(1.2*idf[t]*weights[t] for t in direct_path)
            for t in primary:
                if t==name: score+=24*weights[t]
                elif len(t)>=5 and name.startswith(t): score+=9*weights[t]
            # A normalized identifier inside a sentence remains a strong search signal.
            for t in primary:
                if len(t)>=3 and t.replace("_","")==norm:
                    score+=20*weights[t]
            score+=sum(4*weights[t]*idf[t] for t in (name_terms & weights.keys())-primary)
            if base in hints:
                score+=min(20,hints[base]*7)
            score+=min(24,named_hints.get((base,name),0)*8)
            score+=relation_bonus[n["id"]]
            if relation_bonus[n["id"]]: n["inferred_relation_candidate"]=True
            for t in primary:
                if ("_" in t or "-" in t) and t in name_terms: score+=12*weights[t]
            if mode=="relations" and n["id"] not in seeds and not relation_bonus[n["id"]]:
                continue
            found=postings.get(n["path"],{})
            hit_terms=defaultdict(set)
            coverage=set()
            for t in weights:
                hits=[l for l in found.get(t,[]) if n["line"]<=l<=n["end"]]
                if not hits: continue
                coverage.add(t)
                for line in hits:
                    hit_terms[line].add(t)
            # Narrow 9-line context chunks, weighted term coverage and capped
            # repetition. Source lines are authoritative; broad parent nodes
            # do not win simply because they contain many unrelated hits.
            if hit_terms:
                best=None
                for center, center_terms in hit_terms.items():
                    window=Counter()
                    lo=max(n["line"],center-4); hi=min(n["end"],center+4)
                    for line in range(lo,hi+1):
                        window.update(hit_terms.get(line,()))
                    value=sum(weights[t]*idf[t]*(1+0.22*min(2,count-1)) for t,count in window.items())
                    value+=sum(weights[t]*idf[t]*0.4 for t in center_terms)
                    val=(value,-center)
                    if best is None or val>best:
                        best=val
                n["hit_line"]=-best[1]
                n["match_reason"]="lexical"
                score+=best[0]*1.45
                score+=sum(weights[t]*idf[t]*1.35 for t in coverage)
            if relation_bonus[n["id"]]:
                n["match_reason"]="relation+lexical" if hit_terms else "relation"
                if not hit_terms and relation_lines[n["id"]]:
                    n["hit_line"]=min(relation_lines[n["id"]])
            elif exact or direct_name:
                n["match_reason"]="name+lexical" if hit_terms else "name"
            elif not hit_terms:
                n["match_reason"]="navigation_hint"
            score+=min(9,2*sum(weights[t] for t in coverage & primary))
            if n["kind"] in ("module","document") and not exact:
                score*=0.22
            elif n["kind"]=="class" and n["end"]-n["line"]>100 and not exact:
                score*=0.85
            elif n["kind"]=="section" and n["end"]-n["line"]>100:
                score*=0.78
            if path.startswith("tests/") and not any("test" in t or "тест" in t for t in primary) and not exact:
                score*=0.57
            if path.startswith("tools/") and not exact and not any("bench" in t or "тест" in t for t in primary):
                score*=0.55
            if n["kind"]=="section" and not exact:
                score*=0.95
            if n["kind"] in ("module","document") and not exact and not direct_name:
                continue
            if score>0 and (exact or coverage or direct_name or direct_path
                             or name_terms & weights.keys() or base in hints or relation_bonus[n["id"]]):
                scored.append((score,n["path"],n["line"],n))
    # Diversify the returned slice instead of filling the context with siblings.
    # Exact-name hits get priority, but repeated files and nested ranges decay.
    picked=[]; file_count=Counter()
    pool=sorted(scored,key=lambda x:(-x[0],x[1],x[2],x[3]["id"]))
    while pool and len(picked)<min(40,len(scored)):
        def adjusted(item):
            score,path,line,n=item
            value=score/(1+0.50*file_count[path])
            for _,p,_,prev in picked:
                if path==p and n["line"]<=prev["end"] and prev["line"]<=n["end"]:
                    value*=0.63
            return (-value,path,line,n["id"])
        chosen=min(pool,key=adjusted)
        pool.remove(chosen)
        picked.append(chosen)
        file_count[chosen[1]]+=1
    # The unreturned tail is preserved for total_matches, not emitted.
    return [(-score,path,line,node) for score,path,line,node in picked+pool]

def rank_source_windows(question,data,literal_terms=None):
    """Actual source lines, not broad AST intervals; literal OR terms optional."""
    if literal_terms is not None:
        if len(literal_terms)>600:
            raise MapError("terms too long")
        needles=list(dict.fromkeys(t.strip().casefold().replace("ё","е") for t in literal_terms.split(",") if t.strip()))
        if not 1<=len(needles)<=12 or any(not 2<=len(t)<=80 or any(ord(c)<32 for c in t) for t in needles):
            raise MapError("terms needs 1..12 comma-separated literal strings (2..80 chars)")
    else:
        needles=sorted(lex_terms(question)-GENERIC)
        if not needles:
            needles=sorted(lex_terms(question))
        needles=needles[:30]
    if not needles: return []
    found={}; df=Counter()
    for path,raw in data.get("_sources",{}).items():
        encoding=tokenize.detect_encoding(BytesIO(raw).readline)[0] if path.casefold().endswith(".py") else "utf-8-sig"
        lines=physical_lines(raw.decode(encoding))
        hits={}
        for i,line in enumerate(lines,1):
            fold=line.casefold().replace("ё","е")
            if literal_terms is not None:
                terms_here={t for t in needles if t in fold}
            else:
                terms_here=set(needles)&lex_terms(line)
            if terms_here: hits[i]=terms_here
        found[path]=hits
        df.update(set().union(*hits.values()) if hits else set())
    count=max(1,len(data["files"]))
    idf={t:1+math.log((count+1)/(df[t]+1)) for t in needles}
    pool=[]
    for path,hits in found.items():
        nodes=data["files"][path]["nodes"]
        for line,own in hits.items():
            parents=[n for n in nodes if n["line"]<=line<=n["end"]]
            if not parents: continue
            n=min(parents,key=lambda n:(n["end"]-n["line"],n["kind"] in ("module","document"),n["id"]))
            low=max(n["line"],line-2); high=min(n["end"],line+3)
            covered=set().union(*(hits.get(i,set()) for i in range(low,high+1)))
            score=2*sum(idf[t] for t in own)+sum(idf[t] for t in covered)
            if path.startswith("tests/") and not any("test" in t or "тест" in t for t in needles):
                score*=0.85
            window=dict(n,line=low,end=high,kind="source_window",hit_line=line,
                        match_reason="literal" if literal_terms is not None else "lexical_point")
            pool.append((score,path,line,window,covered,own))
    picked=[]; file_count=Counter(); covered_all=set()
    # Diverse exact source points; repeat of the same term and overlapping
    # windows receive a diminishing score rather than inflating coverage.
    while pool and len(picked)<40:
        def score(item):
            value,path,line,n,terms_here,own=item
            value=(value+sum(idf[t] for t in terms_here-covered_all)*2)/(1+0.38*file_count[path])
            for _,p,point,prior,_,_ in picked:
                if path==p and n["line"]<=prior["end"] and prior["line"]<=n["end"]:
                    value*=0.15
            return (-value,path,line,n["id"])
        chosen=min(pool,key=score); pool.remove(chosen)
        picked.append(chosen);file_count[chosen[1]]+=1;covered_all.update(chosen[4])
    return [(-v,path,point,n) for v,path,point,n,_,_ in picked+pool]

def pointer(n, data):
    result={k: n[k] for k in ("id", "kind", "name", "path", "line", "end", "hit_line", "inferred_relation_candidate","match_reason") if k in n} | {
        "sha256": data["files"][n["path"]]["sha256"], "confidence": "direct"}
    if "hit_line" in n:
        result["read_window"]=[max(n["line"],n["hit_line"]-3),min(n["end"],n["hit_line"]+5)]
    return result

def neighborhood(node, data, max_neighbors=6):
    nodes = {n["id"]: n for v in data["files"].values() for n in v["nodes"]}
    src = node["id"]
    edges = []
    for e in data["edges"]:
        if e["src"] != src and e["target"] != src:
            continue
        if e["kind"] == "contains":
            continue
        other = e["target"] if e["src"] == src else e["src"]
        record = {"kind": e["kind"], "direction": "out" if e["src"] == src else "in",
                  "line": e["line"], "confidence": e["confidence"], "spelling": e["spelling"][:100]}
        if other in nodes:
            n = nodes[other]
            record["related"] = {"path": n["path"], "line": n["line"], "name": n["name"],
                                 "sha256": data["files"][n["path"]]["sha256"]}
        elif e["candidate_count"]:
            record["candidate_count"] = e["candidate_count"]
        if e["confidence"] != "direct" or other in nodes:
            edges.append(record)
    ranked = sorted(edges, key=lambda e: (not ("related" in e), e["direction"] != "in",
                                           e["confidence"] == "ambiguous", e["line"], e["spelling"]))
    return ranked[:max_neighbors], len(edges)

def short_id(node_id, fingerprint):
    return digest(compact([fingerprint,node_id]))[:20]

def project_result(obj):
    """Deduplicate source hashes and disclose historical details only on demand."""
    obj=dict(obj)
    fp=obj["fingerprint"]
    sources={}
    if "matches" in obj:
        matches=[]
        for n in obj["matches"]:
            sources[n["path"]]=n["sha256"]
            slim={k:n[k] for k in ("path","line","end","name","kind","hit_line") if k in n}
            slim["id"]=short_id(n["id"],fp)+("."+str(n["hit_line"]) if n["kind"]=="source_window" else "")
            if "match_reason" in n: slim["why"]={"name+lexical":"name+lex","relation+lexical":"relation+lex","lexical":"lex","navigation_hint":"hint"}.get(n["match_reason"],n["match_reason"])
            if n.get("inferred_relation_candidate"): slim["relation"]="inferred"
            matches.append(slim)
        obj["matches"]=matches
    if "related" in obj:
        edges=[]
        for e in obj["related"]:
            edge=dict(e)
            if "related" in edge:
                r=dict(edge["related"])
                sources[r["path"]]=r.pop("sha256")
                edge["related"]=r
            edges.append(edge)
        obj["related"]=edges
    if "decisions" in obj:
        obj["decisions"]=[{k:d[k] for k in ("id","topic","recorded_version","status")} for d in obj["decisions"]]
    obj["sources"]=sources
    obj["projection"]="compact-v2.0"
    obj["note"]="source hashes in sources; expand ID+fingerprint at hit_line; weak/absent match: targeted grep"
    return obj

def trim_sources(obj):
    if "sources" in obj:
        used={n["path"] for n in obj.get("matches",[])}
        used.update(e["related"]["path"] for e in obj.get("related",[]) if "related" in e)
        obj["sources"]={p:sha for p,sha in obj["sources"].items() if p in used}

def expand(data, candidate_id, fingerprint, at=None, lines=12):
    if fingerprint!=data["source_fingerprint"] or not SHA.fullmatch(fingerprint):
        raise MapError("candidate fingerprint mismatch; query current source again")
    if not 1<=lines<=24:
        raise MapError("expand lines must be 1..24")
    if re.fullmatch(r"D[0-9]{2}", candidate_id):
        if at is not None:
            raise MapError("decision expansion does not take --at")
        history=[d for d in decision_entries(data) if d["id"]==candidate_id]
        if len(history)!=1:
            raise MapError("unknown/ambiguous decision ID")
        return {"status":"historical_decision","fingerprint":fingerprint,"decision":history[0],
                "note":"archived decision, not a current-test assertion"}
    match=re.fullmatch(r"([a-f0-9]{20})(?:\.([1-9][0-9]{0,6}))?",candidate_id)
    if not match:
        raise MapError("invalid candidate ID")
    prefix,point=match.groups()
    found=[n for f in data["files"].values() for n in f["nodes"]
           if short_id(n["id"],fingerprint)==prefix]
    if len(found)!=1:
        raise MapError("unknown/ambiguous candidate ID; rerun query")
    n=found[0]; path=n["path"]
    if not allowed(path):
        raise MapError("source outside allowed scope")
    raw=data.get("_sources",{}).get(path)
    sha=data["files"][path]["sha256"]
    if raw is None or digest(raw)!=sha:
        raise MapError("source SHA verification failed")
    encoding=tokenize.detect_encoding(BytesIO(raw).readline)[0] if path.casefold().endswith(".py") else "utf-8-sig"
    source=physical_lines(raw.decode(encoding))
    if point is not None and not n["line"]<=int(point)<=n["end"]:
        raise MapError("candidate point outside source symbol")
    start=(max(n["line"],int(point)-2) if point is not None else n["line"]) if at is None else at
    if not 1<=n["line"]<=start<=n["end"]<=len(source):
        raise MapError("requested line outside candidate")
    end=min(n["end"],start+lines-1,len(source))
    return {"status":"ok","fingerprint":fingerprint,"id":candidate_id,
            "path":path,"sha256":sha,"name":n["name"],"line":start,"end":end,
            "source_lines":[{"line":i,"text":source[i-1]} for i in range(start,end+1)],
            "truncated":end<n["end"],"candidate_end":n["end"],
            "next_line":end+1 if end<n["end"] else None,
            "note":"decoded source lines at verified file SHA; newline separators omitted"}

def tsv_escape(value):
    # JSON-string escaping without enclosing quotes; preserve ordinary
    # Cyrillic/Unicode, but escape line separators and control/format chars.
    value=str(value)
    escaped=json.dumps(value,ensure_ascii=False)[1:-1]
    return "".join(json.dumps(c,ensure_ascii=True)[1:-1]
                   if unicodedata.category(c) in ("Cc","Cf","Zl","Zp","Cs") else c
                   for c in escaped)

def compact_tsv(result,maximum):
    """Query-only presentation; identical selected candidates and stable IDs."""
    if not 512<=maximum<=MAX_OUTPUT:
        raise MapError("max-bytes must be 512..8192")
    projected=project_result(result)
    rows=list(projected["matches"])
    decisions=list(projected.get("decisions",()))
    total=projected["total_matches"]
    historical_total=projected.get("decision_matches",len(decisions))

    def render():
        file_ids={}
        for n in rows:
            if n["path"] not in file_ids:
                file_ids[n["path"]]=str(len(file_ids)+1)
        header=["KM20",projected["fingerprint"],projected["status"],projected["mode"],
                str(len(rows)),str(total),str(total-len(rows)),
                str(len(decisions)),str(historical_total-len(decisions))]
        lines=["\t".join(header)]
        for path,idx in file_ids.items():
            lines.append("\t".join(("F",idx,tsv_escape(path))))
        for n in rows:
            # Preserve path via F, exact candidate interval, and hit line.
            # Name and path use JSON-string escaping; IDs/ranges are controlled.
            lines.append("\t".join(("P",file_ids[n["path"]],n["id"],
                                    str(n["line"]),str(n["end"]),str(n.get("hit_line","-")),
                                    tsv_escape(n["kind"]),tsv_escape(n["name"]))))
        for d in decisions:
            lines.append("\t".join(("D",d["id"])))
        return ("\n".join(lines)+"\n").encode("utf-8")
    raw=render()
    while len(raw)>maximum and decisions:
        decisions.pop();raw=render()
    while len(raw)>maximum and rows:
        rows.pop();raw=render()
    if len(raw)>maximum:
        raise MapError("output budget too small for TSV metadata")
    return raw


def bounded(obj, maximum):
    maximum = max(0, min(MAX_OUTPUT, maximum))
    if not 512 <= maximum <= MAX_OUTPUT:
        raise MapError("max-bytes must be 512..8192")
    trim_sources(obj)
    raw = compact(obj) + b"\n"
    if len(raw) <= maximum:
        return raw
    # Fit whole authoritative pointers, never truncate inside JSON/lines.
    if "decisions" in obj:
        while obj["decisions"] and len(raw) > maximum:
            obj["decisions"].pop()
            obj["truncated"] = True
            trim_sources(obj)
            raw = compact(obj) + b"\n"
    if "areas" in obj:
        while obj["areas"] and len(raw) > maximum:
            obj["areas"].pop()
            obj["truncated"] = True
            trim_sources(obj)
            raw = compact(obj) + b"\n"
    if "matches" in obj:
        while obj["matches"] and len(raw) > maximum:
            obj["matches"].pop()
            obj["truncated"] = True
            trim_sources(obj)
            raw = compact(obj) + b"\n"
    if "related" in obj:
        while obj["related"] and len(raw) > maximum:
            obj["related"].pop()
            obj["truncated"] = True
            trim_sources(obj)
            raw = compact(obj) + b"\n"
    if "decisions" in obj:
        while obj["decisions"] and len(raw) > maximum:
            obj["decisions"].pop()
            obj["truncated"] = True
            trim_sources(obj)
            raw = compact(obj) + b"\n"
    if "source_lines" in obj:
        while obj["source_lines"] and len(raw)>maximum:
            row=obj["source_lines"].pop()
            obj["next_line"]=row["line"]
            obj["end"]=row["line"]-1
            obj["truncated"]=True
            raw=compact(obj)+b"\n"
        if not obj["source_lines"]:
            raise MapError("output budget too small for one complete source line")
    if len(raw) > maximum:
        raise MapError("output budget too small for metadata")
    return raw

def query(data, question, limit=10, mode="hybrid", literal_terms=None):
    if not 1 <= limit <= 20 or not 1 <= len(question) <= 500:
        raise MapError("query length 1..500 chars; limit 1..20")
    if literal_terms is not None and mode=="relations":
        raise MapError("--terms cannot be used with relations mode")
    if mode=="lexical" or literal_terms is not None:
        mode="lexical"
        matches=rank_source_windows(question,data,literal_terms)
    else:
        matches = rank(question, data, mode)
    selected = [pointer(n, data) for _, _, _, n in matches[:limit]]
    # Design-history relevance is deliberately distinct from source matches.
    q = set(terms(question))
    history = []
    for d in decision_entries(data):
        dt = terms(d["topic"] + " " + d["tags"])
        score = sum(any(t == u or (len(t)>=4 and u.startswith(t)) or (len(u)>=4 and t.startswith(u)) for u in dt) for t in q)
        if score:
            history.append((score, d["id"], d))
    decisions = [dict(d) for _, _, d in sorted(history, key=lambda x:(-x[0], x[1]))[:2]]
    return {"status": "ok" if selected else "no_match", "fingerprint": data["source_fingerprint"], "matches": selected,
            "total_matches": len(matches), "truncated": len(matches) > limit, "mode":mode,
            "decision_matches": len(history), "decisions": decisions,
            "note": "ranked local lexical/structural pointers; verify source; use ordinary targeted search if weak or missing"}

def explain(data, symbol):
    result = query(data, symbol, 8)
    exact = [n for v in data["files"].values() for n in v["nodes"] if
             (symbol in (n["id"], n["name"], n["path"], short_id(n["id"],data["source_fingerprint"])) or (re.fullmatch(r"[a-f0-9]{20}\.[1-9][0-9]{0,6}",symbol) is not None and symbol.split(".")[0]==short_id(n["id"],data["source_fingerprint"]))) and (symbol != n["path"] or n["kind"] in ("module", "document", "source_text"))]
    if len(exact) != 1:
        result["status"] = "ambiguous" if len(exact)>1 else "no_exact_symbol"
        return result
    node = exact[0]
    edges, total = neighborhood(node, data)
    return {"status":"ok", "fingerprint":data["source_fingerprint"], "matches":[pointer(node, data)],
            "related":edges, "related_count":total,"truncated":len(edges)<total,
            "note":"inferred edges are candidates; inspect original source; unlisted edges not proof of no dependency"}

def overview(data):
    allnodes = [n for x in data["files"].values() for n in x["nodes"]]
    groups=defaultdict(list)
    for path in sorted(data["files"]):
        parts=PurePosixPath(path).parts
        groups[parts[0] if len(parts)>1 else "(root)"].append(path)
    areas=[{"area":group,"files":len(paths),"entries":paths[:4]} for group,paths in
           sorted(groups.items(),key=lambda x:(-len(x[1]),x[0]))[:12]]
    return {"status":"ok","fingerprint":data["source_fingerprint"],"files":len(data["files"]),
            "nodes":dict(Counter(n["kind"] for n in allnodes)),
            "edges":dict(Counter(e["confidence"] for e in data["edges"])),
            "areas":areas, "note":"directory groups; Python AST only; other supported code lexical only; historical decisions are not current test claims"}

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root", required=True, help="exact absolute local project root")
    p.add_argument("--max-bytes", type=int, default=4096, help="maximum JSON stdout bytes (512..8192)")
    p.add_argument("--full", action="store_true",help="verbose V1.1-style query/explain pointers")
    p.add_argument("--format",choices=("json","tsv"),default="json",help="query-only compact TSV pointer preview")
    sub = p.add_subparsers(dest="action", required=True)
    ip=sub.add_parser("init")
    ip.add_argument("--include-dir",action="append",default=[])
    ip.add_argument("--include-file",action="append",default=[])
    ip.add_argument("--include-doc",action="append",default=[])
    dp=sub.add_parser("decision-add")
    dp.add_argument("--topic",required=True); dp.add_argument("--tags",required=True)
    dp.add_argument("--version",required=True); dp.add_argument("--status",required=True)
    dp.add_argument("--basis",required=True)
    for action in ("build","update","overview","status"):
        sub.add_parser(action)
    q = sub.add_parser("query")
    q.add_argument("question")
    q.add_argument("--limit", type=int, default=10)
    q.add_argument("--mode",choices=("hybrid","lexical","relations"),default="hybrid")
    q.add_argument("--terms",help="1..12 comma-separated literal OR strings; switches to source-window lexical mode")
    ex = sub.add_parser("explain")
    ex.add_argument("symbol")
    xp=sub.add_parser("expand")
    xp.add_argument("--id",required=True)
    xp.add_argument("--fingerprint",required=True)
    xp.add_argument("--at",type=int)
    xp.add_argument("--lines",type=int,default=12)
    args = p.parse_args(argv)
    try:
        if not 512 <= args.max_bytes <= MAX_OUTPUT:
            raise MapError("max-bytes must be 512..8192")
        if args.format=="tsv" and (args.action!="query" or args.full):
            raise MapError("TSV is query-only and incompatible with --full")
        if args.action=="init":
            result=init(args.root,args.include_dir,args.include_file,args.include_doc)
        elif args.action=="decision-add":
            result=decision_add(args.root,args.topic,args.tags,args.version,args.status,args.basis)
        elif args.action=="status":
            root=safe_root(args.root); profile=load_profile(root)
            result={"status":"initialized","project_id":profile["project_id"],
                    "dirs":profile["dirs"],"files":profile["files"],"docs":profile["docs"],
                    "decisions":len(profile["decisions"]),"index_exists":control_path(root,"graph.json",missing=True).exists(),
                    "note":"scope only; overview/query checks current source hashes"}
        elif args.action in ("build","update"):
            result=create(args.root,args.action=="update")
        else:
            data=fresh(args.root)
            if args.action == "overview":
                result = overview(data)
            elif args.action == "query":
                result = query(data, args.question, args.limit,args.mode,args.terms)
            elif args.action=="expand":
                result=expand(data,args.id,args.fingerprint,args.at,args.lines)
            else:
                result = explain(data, args.symbol)
            if args.format=="tsv":
                sys.stdout.buffer.write(compact_tsv(result,args.max_bytes))
                return 0
            if args.action in ("query","explain") and not args.full:
                result=project_result(result)
        sys.stdout.buffer.write(bounded(result, args.max_bytes))
        return 0
    except (MapError, OSError, ValueError, SyntaxError, UnicodeError, KeyError, TypeError, RecursionError) as e:
        # Do not dump source snippets, traceback, or full absolute paths.
        msg = str(e).splitlines()[0][:200] if isinstance(e, MapError) else type(e).__name__
        print("knowledge-map: " + msg, file=sys.stderr)
        return 2

if __name__ == "__main__":
    sys.exit(main())
