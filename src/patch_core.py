"""
patch_core.py - building blocks of the PQC patch generator (Solo plan, Day 17).

    Patch      one proposed change for one finding (before / after / diff / deps / notes / verified)
    Rewrite    what a template returns when it recognises the code on the finding's line
    register   decorator that files a template under (language, primitive, purpose)
    REGISTRY   {(language, primitive, purpose): [template, ...]}

A template is a function  template(source_text, finding) -> Rewrite | str | None.
None means "the code on that line does not have the shape I handle"; a str means the same
with a reason the developer should read ("the key is created elsewhere", ...).

Rules the whole patch generator follows:
  * Patches are computed on text only. The original files are never written.
  * To try a patch it is applied to a temporary COPY of the scan folder (patcher.patched_copy).
  * `verified` stays False until the equivalence harness (Day 19) has run the patch.
  * Each patch is computed from the ORIGINAL file, so several patches for one file can be
    merged afterwards (apply_edits) without line numbers drifting.
"""
import ast
import difflib
from dataclasses import dataclass, field, asdict

REGISTRY = {}


@dataclass
class Rewrite:
    """A template's answer: replace one line, add imports, add helper files."""
    line: int                       # 1-based line to replace (may differ from the finding's line)
    after_line: str                 # the whole replacement line (indentation included)
    imports: list = field(default_factory=list)       # import statements to add at the top
    deps: list = field(default_factory=list)          # pip requirements, e.g. "kyber-py>=1.0"
    notes: list = field(default_factory=list)         # what the developer must still do
    added_files: dict = field(default_factory=dict)   # path next to the patched file -> content
    template: str = ""


@dataclass
class Patch:
    finding_id: str
    file: str
    line: int
    language: str
    primitive: str
    purpose: str
    status: str = "generated"       # "generated" or "unsupported"
    edit_line: int = 0              # line that is replaced (e.g. the key-creation line for AES-128 -> 256)
    template: str = ""
    before: str = ""
    after: str = ""
    diff: str = ""
    deps: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    imports: list = field(default_factory=list)
    added_files: dict = field(default_factory=dict)
    new_source: str = ""            # the patched file on its own (this patch only)
    verified: bool = False          # True only after the equivalence harness (patch_verify.py) passes
    verification: dict = field(default_factory=dict)   # what the harness checked and found

    def to_dict(self):
        return asdict(self)


def register(language, primitive, purpose):
    """Decorator: file a template under (language, primitive, purpose)."""
    def deco(fn):
        REGISTRY.setdefault((language, primitive, purpose), []).append(fn)
        return fn
    return deco


def supported():
    """Sorted list of (language, primitive, purpose, template name) that exist."""
    return sorted((k[0], k[1], k[2], fn.__name__) for k, fns in REGISTRY.items() for fn in fns)


# ---------------------------------------------------------------------------
# text helpers
# ---------------------------------------------------------------------------
def replace_span(source, node, new_text):
    """Replace one single-line AST node by new_text. Returns (new_line_text) for that line.

    Offsets in the AST are UTF-8 byte offsets, so the slice is done on bytes.
    """
    if node.lineno != node.end_lineno:
        raise ValueError("node spans several lines")
    line = source.splitlines()[node.lineno - 1]
    raw = line.encode("utf-8")
    return (raw[:node.col_offset] + new_text.encode("utf-8") + raw[node.end_col_offset:]).decode("utf-8")


def _import_insert_index(source):
    """0-based index of the line AFTER which new imports go (-1 = top of file)."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return -1
    last, doc_end = -1, -1
    for i, stmt in enumerate(tree.body):
        if i == 0 and isinstance(stmt, ast.Expr) and isinstance(getattr(stmt, "value", None), ast.Constant) \
                and isinstance(stmt.value.value, str):
            doc_end = stmt.end_lineno - 1
        elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
            last = stmt.end_lineno - 1
    return max(last, doc_end)


def apply_edits(source, edits, imports=()):
    """Apply single-line edits [(line, after_line)], then add import lines. Pure function.

    Edits are applied by ORIGINAL line number (line count does not change), imports last.
    """
    lines = source.split("\n")
    for line_no, after in dict.fromkeys(edits):      # identical edits (two findings, one line) apply once
        lines[line_no - 1] = after
    text = "\n".join(lines)
    wanted = [s for s in dict.fromkeys(imports) if s not in text.split("\n")]
    if wanted:
        lines = text.split("\n")
        at = _import_insert_index(text) + 1
        lines[at:at] = wanted
        text = "\n".join(lines)
    return text


def unified(before_text, after_text, path):
    """Unified diff of one file ('' when nothing changed)."""
    return "".join(difflib.unified_diff(
        before_text.splitlines(keepends=True), after_text.splitlines(keepends=True),
        fromfile="a/" + path, tofile="b/" + path))


def new_file_diff(path, content):
    """Unified diff that creates a new file."""
    return "".join(difflib.unified_diff([], content.splitlines(keepends=True),
                                        fromfile="/dev/null", tofile="b/" + path))
