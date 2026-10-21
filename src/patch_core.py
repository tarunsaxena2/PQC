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
import re
from dataclasses import dataclass, field, asdict

REGISTRY = {}


@dataclass
class Rewrite:
    """A template's answer: what to replace, which imports and helper files to add.

    Either give one line (`line`, `after_line`) or a list of `edits`, each
    (first_line, last_line, replacement_text). A replacement of None deletes those lines.
    """
    line: int = 0                   # 1-based line to replace (may differ from the finding's line)
    after_line: str = None          # the whole replacement line (indentation included)
    edits: list = field(default_factory=list)         # [(first_line, last_line, text or None)]
    imports: list = field(default_factory=list)       # import statements to add at the top
    deps: list = field(default_factory=list)          # pip requirements, e.g. "kyber-py>=1.0"
    notes: list = field(default_factory=list)         # what the developer must still do
    added_files: dict = field(default_factory=dict)   # path next to the patched file -> content
    template: str = ""

    def __post_init__(self):
        if not self.edits:
            if self.after_line is None:
                raise ValueError("a Rewrite needs after_line or edits")
            self.edits = [(self.line, self.line, self.after_line)]
        self.edits = [tuple(e) for e in self.edits]
        self.line = self.edits[0][0]


@dataclass
class Patch:
    finding_id: str
    file: str
    line: int
    language: str
    primitive: str
    purpose: str
    status: str = "generated"       # "generated" or "unsupported"
    edit_line: int = 0              # first line that is replaced (e.g. the key-creation line for AES-128 -> 256)
    edit_end_line: int = 0          # last line that is replaced
    edits: list = field(default_factory=list)   # [[first_line, last_line, text or None], ...] on the original file
    template: str = ""
    before: str = ""
    after: str = ""
    diff: str = ""
    deps: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    imports: list = field(default_factory=list)
    added_files: dict = field(default_factory=dict)
    modified_files: dict = field(default_factory=dict)   # existing files other than the source (pom.xml, build.gradle) -> new text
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


_JS_IMPORT_LINE = re.compile(
    r"""^(?:import\s.*['"][^'"]*['"]\s*;?\s*(?://.*)?$"""          # import x from 'y';   import 'y';
    r"""|(?:const|let|var)\s+[^=;]+=\s*require\s*\(.*$"""          # const x = require('y');
    r"""|\}\s*=\s*require\s*\(.*$"""                             # } = require('y');  (end of a multi-line destructuring)
    r"""|\}\s*from\s+['"].*$)""")                                  # } from 'y';        (end of a multi-line import)
_JS_HEADER_LINE = re.compile(r"""^(?:#!.*|\s*//.*|\s*/\*.*|\s*\*.*|\s*['"]use strict['"];?\s*)$""")


def _js_import_insert_index(source):
    """Same as _import_insert_index for JavaScript text (it cannot be parsed with ast).

    After the last column-0 import / require line; without one, after the file header
    (shebang, leading comments, 'use strict'); else -1 (top of file).
    """
    lines = source.split("\n")
    last = -1
    for i, line in enumerate(lines):
        if _JS_IMPORT_LINE.match(line):
            last = i
    if last >= 0:
        return last
    header = -1
    for i, line in enumerate(lines[:40]):
        if line.strip() == "" and header >= 0:
            continue
        if _JS_HEADER_LINE.match(line):
            header = i
        else:
            break
    return header


def _import_insert_index(source):
    """0-based index of the line AFTER which new imports go (-1 = top of file)."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return _js_import_insert_index(source)
    last, doc_end = -1, -1
    for i, stmt in enumerate(tree.body):
        if i == 0 and isinstance(stmt, ast.Expr) and isinstance(getattr(stmt, "value", None), ast.Constant) \
                and isinstance(stmt.value.value, str):
            doc_end = stmt.end_lineno - 1
        elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
            last = stmt.end_lineno - 1
    return max(last, doc_end)


def normalise_edits(edits):
    """Every edit as (first_line, last_line, text or None). (line, text) pairs are accepted too."""
    out = []
    for e in edits:
        out.append((e[0], e[0], e[1]) if len(e) == 2 else (e[0], e[1], e[2]))
    return out


def apply_edits(source, edits, imports=()):
    """Apply edits, then add import lines. Pure function.

    Each edit is (first_line, last_line, text) on the ORIGINAL line numbers (text None deletes the
    lines). Edits are applied from the bottom up so numbers do not drift; identical edits count once
    and edits that overlap raise ValueError. Imports are added last.
    """
    lines = source.split("\n")
    todo = list(dict.fromkeys(normalise_edits(edits)))
    ordered = sorted(todo, key=lambda e: (e[0], e[1]))
    for a, b in zip(ordered, ordered[1:]):
        if b[0] <= a[1]:
            raise ValueError("overlapping edits at lines %d-%d and %d-%d" % (a[0], a[1], b[0], b[1]))
    for first, last, text in sorted(todo, key=lambda e: -e[0]):
        lines[first - 1:last] = [] if text is None else text.split("\n")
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
