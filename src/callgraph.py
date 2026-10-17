"""
callgraph.py - who calls the code that contains a crypto finding (Day 13).

Real projects rarely call a crypto API in many places; they wrap it once
(utils/crypto.js, a Python helper class) and call the wrapper everywhere. A
finding inside a wrapper is therefore exposed to every caller of that wrapper.
attach_callers() adds three fields to every finding of a scan:

    wrapper       name of the function / method that contains the finding
                  (None for code at module level)
    callers       [{"file", "line", "kind", "depth"}]
    caller_count  number of distinct caller FILES (this feeds the exposure score)

depth 1 is a direct caller of the function holding the finding; depth 2 calls a
function that calls it, and so on up to MAX_DEPTH (a wrapper of a wrapper is
just as exposed). Cycles are followed once.

kind says how the call was matched:
    import        the caller imports the defining module and calls the name
    same-file     another function in the same file calls it
    class-ref     (Java) the caller file refers to the defining class
    method-name   a method call on an object, matched by name in a file that
                  imports the defining module (weaker: the receiver is not typed)
    module-import (finding at module level) the caller file imports this module

Only callers inside the scanned files are listed. Calls through
dynamic dispatch, reflection, eval or callbacks passed around as values are not
followed. Nothing is executed; every file is parsed as text.
"""
import ast
import os
import re

MAX_CALLERS = 100
MAX_DEPTH = 3
PY_EXT = (".py",)
JS_EXT = (".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx")
JAVA_EXT = (".java",)
_KEYWORDS = {"if", "for", "while", "switch", "catch", "function", "return", "else", "do", "try",
             "synchronized", "new", "typeof", "await", "super", "constructor"}


def _read(path):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            return fh.read()
    except OSError:
        return ""


def _add(store, key, caller):
    bucket = store.setdefault(key, {})
    bucket[(caller["file"], caller["line"], caller["kind"])] = caller


# =============================== Python ========================================

def _dotted(rel):
    parts = rel[:-3].split("/")
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return parts


def _py_module_matches(def_rel, module, level, caller_rel):
    """Does `from <.>module import x` in caller_rel refer to the file def_rel?"""
    target = _dotted(def_rel)
    mod = [p for p in (module or "").split(".") if p]
    if level:
        base = _dotted(caller_rel)
        if not caller_rel.endswith("__init__.py"):
            base = base[:-1]                     # the caller's package
        base = base[:len(base) - (level - 1)] if level > 1 else base
        want = base + mod
        return target == want
    return bool(mod) and len(target) >= len(mod) and target[-len(mod):] == mod


class _PyFile:
    """One Python file. The syntax tree is only built when something needs it."""

    def __init__(self, rel, text):
        self.rel = rel
        self.text = text
        self._ready = False
        self._tree = None
        self.defs = []                           # {"name","qual","cls","start","end"}
        self.from_names = {}                     # local name -> (module, level, original)
        self.module_aliases = {}                 # local name -> (module, level)

    @property
    def tree(self):
        self._prepare()
        return self._tree

    def _prepare(self):
        if self._ready:
            return
        self._ready = True
        try:
            self._tree = ast.parse(self.text)
        except (SyntaxError, ValueError, RecursionError):
            self._tree = None
            return
        self._collect(self._tree, None)
        for node in ast.walk(self._tree):
            if isinstance(node, ast.ImportFrom):
                for a in node.names:
                    if a.name != "*":
                        self.from_names[a.asname or a.name] = (node.module or "", node.level, a.name)
            elif isinstance(node, ast.Import):
                for a in node.names:
                    if a.asname:
                        self.module_aliases[a.asname] = (a.name, 0)
                    else:
                        root = a.name.split(".")[0]
                        self.module_aliases[root] = (root, 0)

    def _collect(self, node, cls):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                self._collect(child, child.name)
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qual = (cls + "." if cls else "") + child.name
                self.defs.append({"name": child.name, "qual": qual, "cls": cls,
                                  "start": child.lineno, "end": child.end_lineno or child.lineno})
                self._collect(child, cls)
            else:
                self._collect(child, cls)

    def enclosing(self, line):
        self._prepare()
        best = None
        for d in self.defs:
            if d["start"] <= line <= d["end"] and (best is None or d["end"] - d["start"] < best["end"] - best["start"]):
                best = d
        return best


def _attr_chain(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return list(reversed(parts))
    return None


class _ModuleIndex:
    """Dotted-path lookups for module_files(): O(1) instead of a scan of every file."""

    def __init__(self, rels):
        self.exact, self.suffix = {}, {}
        for rel in rels:
            parts = tuple(_dotted(rel))
            self.exact.setdefault(parts, set()).add(rel)
            for i in range(len(parts)):
                self.suffix.setdefault(parts[i:], set()).add(rel)

    def find(self, module, level, caller_rel):
        mod = tuple(p for p in (module or "").split(".") if p)
        if level:
            base = _dotted(caller_rel)
            if not caller_rel.endswith("__init__.py"):
                base = base[:-1]
            base = base[:len(base) - (level - 1)] if level > 1 else base
            return self.exact.get(tuple(base) + mod, set())
        return self.suffix.get(mod, set()) if mod else set()


def _name_regex(names):
    names = sorted({n for n in names if n})
    return re.compile(r"\b(?:" + "|".join(re.escape(n) for n in names) + r")\b") if names else None


def _py_callers(pyfiles, wanted):
    """{(def_rel, qual): {caller...}} for every (def_rel, qual) in `wanted`."""
    found = {}
    defs_by_name = {}
    for (rel, qual) in wanted:
        defs_by_name.setdefault(qual.split(".")[-1], []).append((rel, qual))
    index = _ModuleIndex(pyfiles)
    # a caller must mention the wrapper's name, or an alias it was imported under
    mentions = _name_regex(defs_by_name)

    def module_files(module, level, caller):
        return index.find(module, level, caller.rel)

    for pf in pyfiles.values():
        if mentions is None or not mentions.search(pf.text):
            continue          # "import f as g" still names f on the import line
        if pf.tree is None:
            continue
        # which scanned files does this file import? (for the weaker method-name match)
        imported_modules = set()
        for local, (mod, lvl, orig) in pf.from_names.items():
            imported_modules.update(module_files(mod, lvl, pf))
            imported_modules.update(module_files((mod + "." if mod else "") + orig, lvl, pf))
        for local, (mod, lvl) in pf.module_aliases.items():
            imported_modules.update(module_files(mod, lvl, pf))

        for node in ast.walk(pf.tree):
            if not isinstance(node, ast.Call):
                continue
            chain = _attr_chain(node.func)
            if not chain:
                continue
            name = chain[-1]
            if len(chain) == 1 and chain[0] in pf.from_names:
                name = pf.from_names[chain[0]][2]            # `import f as g`: g() calls f
            for (def_rel, qual) in defs_by_name.get(name, []):
                d_cls = qual.split(".")[0] if "." in qual else None
                kind = None
                if len(chain) == 1:
                    local = chain[0]
                    if local in pf.from_names:
                        mod, lvl, orig = pf.from_names[local]
                        if orig == name and d_cls is None and _py_module_matches(def_rel, mod, lvl, pf.rel):
                            kind = "import"
                    elif pf.rel == def_rel and d_cls is None:
                        kind = "same-file"
                    elif pf.rel == def_rel and d_cls and any(x["name"] == name and x["cls"] == d_cls for x in pf.defs):
                        kind = None                       # a bare name never reaches a method
                else:
                    head, middle = chain[0], chain[1:-1]
                    if head in pf.module_aliases and d_cls is None:
                        mod, lvl = pf.module_aliases[head]
                        full = ".".join([mod] + middle)
                        if _py_module_matches(def_rel, full, lvl, pf.rel):
                            kind = "import"
                    elif head in pf.from_names:
                        mod, lvl, orig = pf.from_names[head]
                        if d_cls is None and not middle and _py_module_matches(
                                def_rel, (mod + "." if mod else "") + orig, lvl, pf.rel):
                            kind = "import"                 # from pkg import module; module.func()
                        elif d_cls and orig == d_cls and not middle and _py_module_matches(def_rel, mod, lvl, pf.rel):
                            kind = "import"                 # from m import Class; Class.method()
                    if kind is None and d_cls:
                        if pf.rel == def_rel and head in ("self", "cls"):
                            kind = "same-file"
                        elif def_rel in imported_modules and head not in ("self", "cls"):
                            kind = "method-name"
                if kind is None:
                    continue
                inside = pf.rel == def_rel and any(
                    x["qual"] == qual and x["start"] <= node.lineno <= x["end"] for x in pf.defs)
                if inside:
                    continue                                 # recursion is not exposure
                _add(found, (def_rel, qual), {"file": pf.rel, "line": node.lineno, "kind": kind})
    return found


def _py_importers(pyfiles, module_rel):
    """Files that import the module module_rel (for module-level findings)."""
    out = {}
    stem = _dotted(module_rel)[-1] if _dotted(module_rel) else ""
    for pf in pyfiles.values():
        if pf.rel == module_rel or (stem and stem not in pf.text):
            continue                                       # cannot import it without naming it
        if pf.tree is None:
            continue
        for node in ast.walk(pf.tree):
            hit = False
            if isinstance(node, ast.ImportFrom):
                hit = _py_module_matches(module_rel, node.module or "", node.level, pf.rel) or any(
                    _py_module_matches(module_rel, ((node.module + ".") if node.module else "") + a.name,
                                       node.level, pf.rel) for a in node.names)
            elif isinstance(node, ast.Import):
                hit = any(_py_module_matches(module_rel, a.name, 0, pf.rel) for a in node.names)
            if hit:
                out[(pf.rel, node.lineno, "module-import")] = {"file": pf.rel, "line": node.lineno,
                                                               "kind": "module-import"}
    return out


# ============================== JavaScript ======================================

def _in_string(spans, pos):
    try:
        from java_detector import _inside
    except ImportError:
        from src.java_detector import _inside
    return _inside(spans, pos)


def _js_blocks_and_code(text):
    try:
        from js_detector import mask_js
        from java_detector import _brace_blocks
    except ImportError:
        from src.js_detector import mask_js
        from src.java_detector import _brace_blocks
    code, spans = mask_js(text)
    return code, spans, _brace_blocks(code, spans)


_JS_FUNC_HEADERS = (
    re.compile(r"\bfunction\s*\*?\s*([A-Za-z_$][\w$]*)\s*\("),
    re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*(?::\s*[\w<>\[\]]+\s*)?=>|[A-Za-z_$][\w$]*\s*=>)"),
    re.compile(r"\b([A-Za-z_$][\w$]*)\s*:\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*=>)"),
    re.compile(r"\b(?:module\.)?exports\.([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*=>)"),
    re.compile(r"(?:^|[\s;{}])(?:async\s+|static\s+|get\s+|set\s+)*([A-Za-z_$][\w$]*)\s*\([^()]*\)\s*(?::\s*[\w<>\[\]|]+\s*)?$"),
)


def _js_function_name(header):
    for rx in _JS_FUNC_HEADERS:
        m = rx.search(header)
        if m and m.group(1) not in _KEYWORDS:
            return m.group(1)
    return None


class _Lazy:
    """Build the heavy per-file structures (masking, brace blocks) on first use."""
    _LAZY = ()

    def __getattr__(self, name):
        if name in self._LAZY and "_prepared" not in self.__dict__:
            self.__dict__["_prepared"] = True
            self._prepare()
            return self.__dict__[name]
        raise AttributeError(name)


class _JsFile(_Lazy):
    _LAZY = ("code", "spans", "blocks", "funcs", "imports", "_starts")

    def __init__(self, rel, text):
        self.rel = rel
        self.text = text

    def _prepare(self):
        text = self.text
        self.code, self.spans, self.blocks = _js_blocks_and_code(text)
        self.funcs = []                           # {"name","start","end"} (line numbers)
        starts = [0] + [m.end() for m in re.finditer("\n", self.code)]
        self._starts = starts
        for (o, c) in self.blocks:
            head_start = max(self.code.rfind(ch, 0, o) for ch in ";{}") + 1
            name = _js_function_name(self.code[head_start:o])
            if name:
                self.funcs.append({"name": name, "start": self.line_of(o), "end": self.line_of(c)})
        for m in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>(?!\s*\{)", self.code):
            end = self.code.find(";", m.end())
            self.funcs.append({"name": m.group(1), "start": self.line_of(m.start()),
                               "end": self.line_of(end if end != -1 else m.end())})
        self.imports = self._imports()

    def line_of(self, pos):
        lo, hi = 0, len(self._starts)
        while lo < hi:
            mid = (lo + hi) // 2
            if self._starts[mid] <= pos:
                lo = mid + 1
            else:
                hi = mid
        return lo

    def finditer(self, pattern):
        """Regex matches that do not start inside a string literal."""
        return [m for m in re.finditer(pattern, self.code) if not _in_string(self.spans, m.start())]

    def enclosing(self, line):
        best = None
        for f in self.funcs:
            if f["start"] <= line <= f["end"] and (best is None or f["end"] - f["start"] < best["end"] - best["start"]):
                best = f
        return best

    def _imports(self):
        """[(spec, line, kind, names)] kind: 'named' {local: original}, 'namespace' local, 'default'."""
        out = []
        t = self.code
        for m in re.finditer(r"\b(?:const|let|var)\s+(\{[^}]*\}|[A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?require\(\s*(['\"])([^'\"]+)\2\s*\)(?!\s*\.)", t):
            lhs, spec = m.group(1), m.group(3)
            if lhs.startswith("{"):
                names = {}
                for part in lhs.strip("{} \n").split(","):
                    part = part.strip()
                    if not part:
                        continue
                    orig, _, local = part.partition(":")
                    names[(local or orig).strip()] = orig.strip()
                out.append((spec, self.line_of(m.start()), "named", names))
            else:
                out.append((spec, self.line_of(m.start()), "namespace", lhs))
        for m in re.finditer(r"\brequire\(\s*(['\"])([^'\"]+)\1\s*\)\s*\.\s*([A-Za-z_$][\w$]*)\s*\(", t):
            out.append((m.group(2), self.line_of(m.start()), "inline", m.group(3)))
        for m in re.finditer(r"\bimport\s+([^;'\"]+?)\s+from\s+(['\"])([^'\"]+)\2", t):
            clause, spec, line = m.group(1).strip(), m.group(3), self.line_of(m.start())
            ns = re.search(r"\*\s+as\s+([A-Za-z_$][\w$]*)", clause)
            if ns:
                out.append((spec, line, "namespace", ns.group(1)))
            nm = re.search(r"\{([^}]*)\}", clause)
            if nm:
                names = {}
                for part in nm.group(1).split(","):
                    part = part.strip()
                    if part:
                        orig, _, local = re.split(r"\s+as\s+", part)[0], "", (re.split(r"\s+as\s+", part) + [""])[1]
                        names[(local or orig).strip()] = orig.strip()
                out.append((spec, line, "named", names))
            default = clause.split(",")[0].strip()
            if default and not default.startswith(("{", "*")):
                out.append((spec, line, "default", default))
        out.append(("", 0, "named", {}))
        return [i for i in out if i[0]]


def _js_resolve(spec, caller_rel, scanned):
    """The scanned file that `spec` (a relative import) points to, or None."""
    if not spec.startswith("."):
        return None
    base = os.path.normpath(os.path.join(os.path.dirname(caller_rel), spec)).replace(os.sep, "/")
    for cand in [base] + [base + e for e in JS_EXT] + [base + "/index" + e for e in JS_EXT]:
        if cand in scanned:
            return cand
    stem = re.sub(r"\.(js|mjs|cjs|jsx|ts|tsx)$", "", base)
    for e in JS_EXT:
        if stem + e in scanned:
            return stem + e
    return None


def _js_callers(jsfiles, wanted):
    found = {}
    by_name = {}
    for (rel, name) in wanted:
        by_name.setdefault(name, []).append(rel)
    scanned = set(jsfiles)
    mentions = _name_regex(by_name)
    for jf in jsfiles.values():
        if mentions is None or not mentions.search(jf.text):
            continue                                          # cannot call what it never names
        local_hits = []                                       # (local name, def_rel, original)
        ns_hits = []                                          # (namespace, def_rel)
        for spec, line, kind, payload in jf.imports:
            target = _js_resolve(spec, jf.rel, scanned)
            if target is None:
                continue
            if kind == "named":
                local_hits += [(loc, target, orig) for loc, orig in payload.items()]
            elif kind in ("namespace", "default"):
                ns_hits.append((payload, target))
            elif kind == "inline" and payload in by_name and target in by_name[payload]:
                _add(found, (target, payload), {"file": jf.rel, "line": line, "kind": "import"})
        for local, target, orig in local_hits:
            if orig in by_name and target in by_name[orig]:
                for m in jf.finditer(r"(?<![\w$.])" + re.escape(local) + r"\s*\("):
                    _add(found, (target, orig), {"file": jf.rel, "line": jf.line_of(m.start()), "kind": "import"})
        for ns, target in ns_hits:
            for name in by_name:
                if target in by_name[name]:
                    for m in jf.finditer(r"(?<![\w$.])" + re.escape(ns) + r"\s*\.\s*" + re.escape(name) + r"\s*\("):
                        _add(found, (target, name), {"file": jf.rel, "line": jf.line_of(m.start()), "kind": "import"})
        for name, rels in by_name.items():                     # same-file callers
            if jf.rel in rels:
                own = [f for f in jf.funcs if f["name"] == name]
                for m in jf.finditer(r"(?<![\w$.])" + re.escape(name) + r"\s*\("):
                    ln = jf.line_of(m.start())
                    head = jf.code[max(0, jf.code.rfind("\n", 0, m.start())):m.start()]
                    if re.search(r"\bfunction\s*\*?\s*$", head) or any(f["start"] == ln and re.search(
                            r"(function|=>|\{\s*$)", jf.code.splitlines()[ln - 1]) and f["name"] == name for f in own):
                        continue                              # the declaration itself
                    if any(f["start"] <= ln <= f["end"] for f in own):
                        continue                              # recursion
                    _add(found, (jf.rel, name), {"file": jf.rel, "line": ln, "kind": "same-file"})
    return found


def _js_importers(jsfiles, module_rel):
    out = {}
    scanned = set(jsfiles)
    stem = re.sub(r"\.(js|mjs|cjs|jsx|ts|tsx)$", "", module_rel.rsplit("/", 1)[-1])
    if stem == "index":
        stem = module_rel.rsplit("/", 2)[-2] if "/" in module_rel else stem
    for jf in jsfiles.values():
        if jf.rel == module_rel or stem not in jf.text:
            continue
        for spec, line, kind, payload in jf.imports:
            if _js_resolve(spec, jf.rel, scanned) == module_rel:
                out[(jf.rel, line, "module-import")] = {"file": jf.rel, "line": line, "kind": "module-import"}
    return out


# ================================= Java =========================================

class _JavaFile(_Lazy):
    _LAZY = ("code", "spans", "classes", "methods", "_starts")

    def __init__(self, rel, text):
        self.rel = rel
        self.text = text

    def _prepare(self):
        try:
            from java_detector import mask_comments_and_find_strings, _brace_blocks
        except ImportError:
            from src.java_detector import mask_comments_and_find_strings, _brace_blocks
        text = self.text
        self.code, spans = mask_comments_and_find_strings(text)
        self.spans = spans
        blocks = _brace_blocks(self.code, spans)
        self._starts = [0] + [m.end() for m in re.finditer("\n", self.code)]
        self.classes, self.methods = [], []
        for (o, c) in blocks:
            head_start = max(self.code.rfind(ch, 0, o) for ch in ";{}") + 1
            head = self.code[head_start:o]
            cm = re.search(r"\b(?:class|interface|enum)\s+([A-Za-z_]\w*)", head)
            if cm:
                self.classes.append({"name": cm.group(1), "start": self.line_of(o), "end": self.line_of(c)})
                continue
            mm = re.search(r"([A-Za-z_]\w*)\s*\([^()]*\)\s*(?:throws\s+[\w.,\s]+)?$", head)
            if mm and mm.group(1) not in _KEYWORDS and re.search(r"[\w>\]]\s+" + re.escape(mm.group(1)) + r"\s*\(", head):
                self.methods.append({"name": mm.group(1), "start": self.line_of(o), "end": self.line_of(c)})
        for m in self.methods:
            owners = [k for k in self.classes if k["start"] <= m["start"] <= k["end"]]
            owner = min(owners, key=lambda k: k["end"] - k["start"]) if owners else None
            m["cls"] = owner["name"] if owner else None
            m["qual"] = (m["cls"] + "." if m["cls"] else "") + m["name"]

    def line_of(self, pos):
        lo, hi = 0, len(self._starts)
        while lo < hi:
            mid = (lo + hi) // 2
            if self._starts[mid] <= pos:
                lo = mid + 1
            else:
                hi = mid
        return lo

    def finditer(self, pattern):
        return [m for m in re.finditer(pattern, self.code) if not _in_string(self.spans, m.start())]

    def enclosing(self, line):
        best = None
        for m in self.methods:
            if m["start"] <= line <= m["end"] and (best is None or m["end"] - m["start"] < best["end"] - best["start"]):
                best = m
        return best


def _java_callers(javafiles, wanted):
    found = {}
    for (def_rel, qual) in wanted:
        cls, _, name = qual.rpartition(".")
        for jf in javafiles.values():
            if name not in jf.text:
                continue
            if jf.rel == def_rel:
                for m in jf.finditer(r"(?<![\w.])" + re.escape(name) + r"\s*\(|\b(?:this|" + re.escape(cls or "_") + r")\s*\.\s*" + re.escape(name) + r"\s*\("):
                    ln = jf.line_of(m.start())
                    own = [x for x in jf.methods if x["qual"] == qual]
                    if any(x["start"] == ln for x in own):
                        continue                              # the method's own declaration
                    if any(x["start"] <= ln <= x["end"] for x in own):
                        continue                              # recursion
                    _add(found, (def_rel, qual), {"file": jf.rel, "line": ln, "kind": "same-file"})
            elif cls and re.search(r"\b" + re.escape(cls) + r"\b", jf.code):
                for m in jf.finditer(r"\.\s*" + re.escape(name) + r"\s*\("):
                    _add(found, (def_rel, qual), {"file": jf.rel, "line": jf.line_of(m.start()), "kind": "class-ref"})
    return found


def _java_importers(javafiles, module_rel, classes):
    out = {}
    for jf in javafiles.values():
        if jf.rel == module_rel or not any(c in jf.text for c in classes):
            continue
        for cls in classes:
            m = re.search(r"\b" + re.escape(cls) + r"\b", jf.code)
            if m:
                out[(jf.rel, jf.line_of(m.start()), "module-import")] = {
                    "file": jf.rel, "line": jf.line_of(m.start()), "kind": "module-import"}
    return out


# ================================ attach ========================================

def _finish(callers):
    ordered = sorted(callers, key=lambda c: (c["file"], c["line"], c["kind"]))
    return ordered[:MAX_CALLERS], len({c["file"] for c in callers})


def attach_callers(findings, files):
    """Add wrapper / callers / caller_count to every finding.

    files: [(absolute path, relative path)] of the scanned files.
    """
    py, js, jv = {}, {}, {}
    for abspath, rel in files:
        low = rel.lower()
        if low.endswith(PY_EXT):
            py[rel] = _PyFile(rel, _read(abspath))
        elif low.endswith(JS_EXT):
            js[rel] = _JsFile(rel, _read(abspath))
        elif low.endswith(JAVA_EXT):
            jv[rel] = _JavaFile(rel, _read(abspath))

    owner = {}                                       # finding index -> (language, def key | None)
    wanted = {"py": set(), "js": set(), "java": set()}
    module_level = {"py": set(), "js": set(), "java": {}}
    for i, f in enumerate(findings):
        rel, line = f["file"], f["line"]
        if rel in py and py[rel].tree is not None:
            d = py[rel].enclosing(line)
            key = (rel, d["qual"]) if d else None
            lang = "py"
        elif rel in js:
            d = js[rel].enclosing(line)
            key = (rel, d["name"]) if d else None
            lang = "js"
        elif rel in jv:
            d = jv[rel].enclosing(line)
            key = (rel, d["qual"]) if d else None
            lang = "java"
        else:
            continue
        owner[i] = (lang, key, rel)
        if key:
            wanted[lang].add(key)
        elif lang == "java":
            module_level["java"].setdefault(rel, set()).update(k["name"] for k in jv[rel].classes[:1])
        else:
            module_level[lang].add(rel)

    def enclosing_key(rel, line):
        if rel in py and py[rel].tree is not None:
            d = py[rel].enclosing(line)
            return (rel, d["qual"]) if d else None
        if rel in js:
            d = js[rel].enclosing(line)
            return (rel, d["name"]) if d else None
        if rel in jv:
            d = jv[rel].enclosing(line)
            return (rel, d["qual"]) if d else None
        return None

    def direct_for(keys):
        part = {"py": set(), "js": set(), "java": set()}
        for k in keys:
            part["py" if k[0] in py else "js" if k[0] in js else "java"].add(k)
        out = {}
        if part["py"]:
            out.update(_py_callers(py, part["py"]))
        if part["js"]:
            out.update(_js_callers(js, part["js"]))
        if part["java"]:
            out.update(_java_callers(jv, part["java"]))
        return out

    direct = {}                                       # function key -> its direct callers
    frontier = set(wanted["py"]) | set(wanted["js"]) | set(wanted["java"])
    for _ in range(MAX_DEPTH):
        fresh = {k for k in frontier if k not in direct}
        if not fresh:
            break
        found = direct_for(fresh)
        for k in fresh:
            direct[k] = found.get(k, {})
        frontier = set()
        for k in fresh:
            for c in direct[k].values():
                e = enclosing_key(c["file"], c["line"])
                if e:
                    frontier.add(e)

    def reach(key):
        """All callers of `key`, shallowest depth first, following wrappers of wrappers."""
        out, level = {}, [key]
        visited = {key}                         # functions already on the path (incl. the root)
        for depth in range(1, MAX_DEPTH + 1):
            nxt, new_funcs = [], set()
            for k in level:
                for c in direct.get(k, {}).values():
                    e = enclosing_key(c["file"], c["line"])
                    if e in visited:
                        continue                # a loop back into code already counted
                    ck = (c["file"], c["line"], c["kind"])
                    if ck not in out:
                        out[ck] = dict(c, depth=depth)
                    if e and e not in new_funcs:
                        new_funcs.add(e)
                        nxt.append(e)
            visited |= new_funcs
            level = nxt
        return list(out.values())

    importers = {}
    for rel in module_level["py"]:
        importers[rel] = _py_importers(py, rel)
    for rel in module_level["js"]:
        importers[rel] = _js_importers(js, rel)
    for rel, classes in module_level["java"].items():
        importers[rel] = _java_importers(jv, rel, classes)

    for i, f in enumerate(findings):
        f.setdefault("wrapper", None)
        f.setdefault("callers", [])
        f.setdefault("caller_count", 0)
        if i not in owner:
            continue
        lang, key, rel = owner[i]
        if key:
            f["wrapper"] = key[1]
            items = reach(key)
        else:
            items = [dict(c, depth=1) for c in importers.get(rel, {}).values()]
        f["callers"], f["caller_count"] = _finish(items)
    return findings
