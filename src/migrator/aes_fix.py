"""
aes_fix.py - AES key length and weak modes, with libcst.

Level A (patched): a key that is GENERATED at random with 16 bytes and used as an AES key in the same scope
    key = os.urandom(16)  /  get_random_bytes(16)  /  secrets.token_bytes(16)   ->   32
    AESGCM.generate_key(bit_length=128)                                            ->   256
"Same scope" is the safety rule: a fresh key that never leaves the function cannot hurt data that was encrypted with an
older key. A key that is stored, loaded, passed in, or written as a literal is NOT touched.

Level C (flagged, never patched):
    AES.MODE_ECB / modes.ECB()      ECB leaks patterns; use GCM (AES.MODE_GCM / AESGCM).
    a hard-coded 16-byte key        cannot be lengthened automatically: store a new 32-byte key.
"""
from dataclasses import dataclass, field

import libcst as cst
from libcst.metadata import MetadataWrapper, PositionProvider

RANDOM_NAMES = ("urandom", "get_random_bytes", "token_bytes")
AES_CALLS = ("AES.new", "algorithms.AES", "AESGCM", "AESCCM")


@dataclass
class Site:
    line: int
    what: str
    reason: str


@dataclass
class FixResult:
    source: str
    patched: list = field(default_factory=list)
    suggestions: list = field(default_factory=list)        # Level C: flagged, not changed
    error: str = ""


def _dotted(node):
    if isinstance(node, cst.Name):
        return node.value
    if isinstance(node, cst.Attribute):
        left = _dotted(node.value)
        return "%s.%s" % (left, node.attr.value) if left else None
    return None


def _is_int(node, value):
    return isinstance(node, cst.Integer) and node.evaluated_value == value


class _Collect(cst.CSTVisitor):
    """Pass 1: find fresh 16-byte keys that are used as an AES key in the same scope, ECB and literal keys."""
    METADATA_DEPENDENCIES = (PositionProvider,)

    def __init__(self):
        super().__init__()
        self.scopes = [{"gens": {}, "uses": set()}]
        self.patch_at = set()                       # (line, column) of random-bytes calls to change
        self.suggestions = []

    def _pos(self, node):
        p = self.get_metadata(PositionProvider, node).start
        return p.line, p.column

    def visit_FunctionDef(self, node):
        self.scopes.append({"gens": {}, "uses": set()})
        return True

    def leave_FunctionDef(self, node):
        self._close(self.scopes.pop())

    def leave_Module(self, node):
        self._close(self.scopes[0])

    def _close(self, scope):
        for var, pos in scope["gens"].items():
            if var in scope["uses"]:
                self.patch_at.add(pos)

    def visit_Assign(self, node):
        if len(node.targets) == 1 and isinstance(node.targets[0].target, cst.Name) and isinstance(node.value, cst.Call):
            call = node.value
            name = _dotted(call.func) or ""
            if name.split(".")[-1] in RANDOM_NAMES and len(call.args) == 1 and _is_int(call.args[0].value, 16):
                self.scopes[-1]["gens"][node.targets[0].target.value] = self._pos(call)
        return True

    def visit_Call(self, node):
        name = _dotted(node.func) or ""
        if any(name == a or name.endswith("." + a) for a in AES_CALLS) and node.args:
            first = node.args[0].value
            if isinstance(first, cst.Name):
                for scope in self.scopes:           # a module-level key used inside a function counts too
                    scope["uses"].add(first.value)
            elif isinstance(first, cst.SimpleString) and "b" in first.prefix.lower() and len(first.evaluated_value) == 16:
                self.suggestions.append(Site(self._pos(node)[0], name, "hard-coded 16-byte AES key: store a new random 32-byte key; "
                                             "this cannot be lengthened automatically"))
        if name.endswith("modes.ECB"):
            self.suggestions.append(Site(self._pos(node)[0], name + "()", "ECB mode leaks patterns in the data: use GCM (AESGCM or modes.GCM)"))
        return True

    def visit_Attribute(self, node):
        if node.attr.value == "MODE_ECB":
            self.suggestions.append(Site(self._pos(node)[0], _dotted(node) or "MODE_ECB",
                                         "ECB mode leaks patterns in the data: use AES.MODE_GCM (with a nonce and a tag)"))
        return True


class _Apply(cst.CSTTransformer):
    METADATA_DEPENDENCIES = (PositionProvider,)

    def __init__(self, patch_at):
        super().__init__()
        self.patch_at = patch_at
        self.patched = []

    def leave_Call(self, original, updated):
        p = self.get_metadata(PositionProvider, original).start
        name = _dotted(updated.func) or ""
        if (p.line, p.column) in self.patch_at and updated.args and _is_int(updated.args[0].value, 16):
            self.patched.append(Site(p.line, name, "fresh random 16-byte AES key made and used in the same scope -> 32 bytes"))
            return updated.with_changes(args=[updated.args[0].with_changes(value=cst.Integer("32"))] + list(updated.args[1:]))
        if name.endswith("AESGCM.generate_key"):
            for i, arg in enumerate(updated.args):
                if arg.keyword is not None and arg.keyword.value == "bit_length" and _is_int(arg.value, 128):
                    args = list(updated.args)
                    args[i] = arg.with_changes(value=cst.Integer("256"))
                    self.patched.append(Site(p.line, name, "AESGCM.generate_key(128) -> 256 bits"))
                    return updated.with_changes(args=args)
        return updated


def fix_aes(source, path=""):
    """Never raises: a file libcst cannot parse comes back unchanged with `error` set."""
    try:
        module = cst.parse_module(source)
    except Exception as exc:
        return FixResult(source=source, error="could not parse: %s" % str(exc).splitlines()[0][:200])
    collect = _Collect()
    MetadataWrapper(module).visit(collect)
    apply = _Apply(collect.patch_at)
    new = MetadataWrapper(module).visit(apply)
    return FixResult(source=new.code, patched=apply.patched, suggestions=collect.suggestions)
