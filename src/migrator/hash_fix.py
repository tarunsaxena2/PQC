"""
hash_fix.py - Level A: hashlib.sha1() / hashlib.md5() / hashlib.new("sha1") -> SHA-256, with libcst.

Only calls in a SECURITY context are patched. A hash used as a checksum, cache key or ETag is left alone and reported,
because changing it changes stored values for no security gain. The decision uses names only (function, class, file
path, the statement itself), never program behaviour:

    usedforsecurity=False            -> skipped, "explicitly not security"
    checksum, etag, cache, uuid ...  -> skipped, "non-security use"
    password, token, sign, hmac ...  -> PATCHED
    neither                          -> skipped, "unclear" (becomes a Level C suggestion; a person decides)

libcst keeps comments, spacing and line endings, and the edit replaces a name in place, so line numbers do not move.
A patched digest is 64 hex characters instead of 40 (SHA-1) or 32 (MD5): anything that stores or compares it must be updated.
"""
import re
from dataclasses import dataclass, field

import libcst as cst
from libcst.metadata import MetadataWrapper, PositionProvider

SECURITY_WORDS = {
    "password", "passwd", "pwd", "passphrase", "token", "secret", "signature", "sign", "signing", "signed", "hmac",
    "auth", "authenticate", "authentication", "authorization", "credential", "credentials", "salt", "nonce",
    "cert", "certificate", "verify", "verification", "session", "csrf", "otp", "apikey", "private", "encrypt",
}
NON_SECURITY_WORDS = {
    "checksum", "etag", "cache", "cached", "dedup", "dedupe", "duplicate", "duplicates", "shard", "bucket",
    "partition", "uuid", "filename", "memo", "gravatar", "avatar",
}
WEAK = {"sha1": "SHA-1", "md5": "MD5"}
_LITERAL_NAMES = {"sha1": "sha1", "sha-1": "sha1", "md5": "md5"}


@dataclass
class Site:
    line: int
    call: str                 # the call as written, e.g. hashlib.sha1
    decision: str             # "patched", "non-security" or "unclear"
    reason: str
    kind: str = ""            # "SHA-1" or "MD5"


@dataclass
class FixResult:
    source: str
    patched: list = field(default_factory=list)
    skipped: list = field(default_factory=list)
    error: str = ""


def _words(text):
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    return set(re.findall(r"[a-z]+", text.lower()))


def classify(context, explicit_not_security=False, path=""):
    """(decision, reason) for the text around a weak-hash call. Non-security words win over security words.
    The file path can only argue AGAINST patching (a file called checksums.py); it never counts as security evidence."""
    if explicit_not_security:
        return "non-security", "usedforsecurity=False says this is not a security use"
    words = _words(context)
    other = sorted((words | _words(path)) & NON_SECURITY_WORDS)
    if other:
        return "non-security", "looks like a non-security use (%s)" % ", ".join(other)
    sec = sorted(words & SECURITY_WORDS)
    if sec:
        return "patched", "security context (%s)" % ", ".join(sec)
    return "unclear", "nothing in the names says whether this is a security use"


def _node_code(node):
    return cst.Module(body=[]).code_for_node(node)


class _Hash(cst.CSTTransformer):
    METADATA_DEPENDENCIES = (PositionProvider,)

    def __init__(self, path):
        super().__init__()
        self.path = path
        self.names = []                 # enclosing function and class names
        self.statements = []            # code of the enclosing simple statement
        self.modules = {"hashlib"}
        self.result = FixResult(source="")

    # -- context
    def visit_Import(self, node):
        if not isinstance(node.names, cst.ImportStar):
            for alias in node.names:
                if isinstance(alias.name, cst.Name) and alias.name.value == "hashlib" and alias.asname:
                    target = alias.asname.name
                    if isinstance(target, cst.Name):
                        self.modules.add(target.value)
        return False

    def visit_FunctionDef(self, node):
        self.names.append(node.name.value)
        return True

    def leave_FunctionDef(self, original, updated):
        self.names.pop()
        return updated

    def visit_ClassDef(self, node):
        self.names.append(node.name.value)
        return True

    def leave_ClassDef(self, original, updated):
        self.names.pop()
        return updated

    def visit_SimpleStatementLine(self, node):
        self.statements.append(_node_code(node))
        return True

    def leave_SimpleStatementLine(self, original, updated):
        self.statements.pop()
        return updated

    def _context(self):
        return " ".join(self.names + self.statements[-1:])

    # -- the rewrite
    def leave_Call(self, original, updated):
        func = updated.func
        if not (isinstance(func, cst.Attribute) and isinstance(func.value, cst.Name) and func.value.value in self.modules):
            return updated
        name = func.attr.value
        line = self.get_metadata(PositionProvider, original).start.line
        written = "%s.%s" % (func.value.value, name)
        if name in WEAK:
            kind, new_call = WEAK[name], None
        elif name == "new" and updated.args and isinstance(updated.args[0].value, cst.SimpleString) and not updated.args[0].keyword:
            literal = updated.args[0].value
            algo = _LITERAL_NAMES.get(literal.evaluated_value.lower()) if isinstance(literal.evaluated_value, str) else None
            if algo is None:
                return updated
            kind, new_call = WEAK[algo], literal
        else:
            return updated
        off = any(a.keyword is not None and a.keyword.value == "usedforsecurity"
                  and isinstance(a.value, cst.Name) and a.value.value == "False" for a in updated.args)
        decision, reason = classify(self._context(), explicit_not_security=off, path=self.path)
        site = Site(line=line, call=written, decision=decision, reason=reason, kind=kind)
        if decision != "patched":
            self.result.skipped.append(site)
            return updated
        self.result.patched.append(site)
        if new_call is None:
            return updated.with_changes(func=func.with_changes(attr=cst.Name("sha256")))
        fixed = cst.SimpleString(new_call.prefix + new_call.quote + "sha256" + new_call.quote)
        args = [updated.args[0].with_changes(value=fixed)] + list(updated.args[1:])
        return updated.with_changes(args=args)


def fix_hashes(source, path=""):
    """Patch the security-context SHA-1/MD5 calls of one Python file. Never raises: a file libcst cannot parse comes
    back unchanged with `error` set."""
    try:
        module = cst.parse_module(source)
    except Exception as exc:                                   # libcst.ParserSyntaxError and friends
        return FixResult(source=source, error="could not parse: %s" % str(exc).splitlines()[0][:200])
    tr = _Hash(path)
    new = MetadataWrapper(module).visit(tr)
    tr.result.source = new.code
    return tr.result
