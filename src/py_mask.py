"""
py_mask.py - tell the Python regex detector which text is not code.

The regex detector reads raw lines, so `# uses hashlib.md5` or a docstring that
says "never call RSA.generate(1024)" used to produce findings. PyMask finds the
parts of a file that are NOT executable code:

    comment   everything after '#'
    doc       a string that is a whole statement (docstrings, notes)
    prose     a string with 3+ spaces, i.e. a sentence, not an algorithm name

A regex match that starts inside such a region is dropped. Strings that look
like identifiers or commands ('aes-256-cbc', 'secp256r1', 'openssl genrsa ...')
are kept, because code really does pass algorithm names as strings; patterns in
STRING_OK also look inside sentence-like strings on purpose (PEM headers, shell
commands, curve and cipher names).

If the file cannot be tokenised (Python 2, broken syntax) whatever was read
before the error is used, and the rest is left alone: the mask only ever removes
findings, it never invents text, and it errs on the side of keeping a finding.
"""
import io
import tokenize

STRING_OK = {
    "RSA-PEM-KEY", "RSA-GEN-OPENSSL-CLI", "RSA-GEN-SSHKEYGEN", "ECC-CLI", "HASH-SHA2-CLI",
    "ECC-CURVE-NAME", "ECC-CURVE-PNAME", "AES-VARIANT", "AES-ECB", "HASH-HASHLIB-NEW",
}
_STATEMENT_START = {tokenize.NEWLINE, tokenize.NL, tokenize.INDENT, tokenize.DEDENT, tokenize.ENCODING}
_FSTRING = tuple(getattr(tokenize, n) for n in ("FSTRING_START", "FSTRING_MIDDLE", "FSTRING_END")
                 if hasattr(tokenize, n))


class PyMask:
    """Masked column ranges per line: {line: [(start, end, kind)]}."""

    def __init__(self, text):
        self.regions = {}
        try:
            toks = list(self._tokens(text))
        except Exception:                      # tokenizer failed at the very start
            toks = []
        prev_type = tokenize.ENCODING
        for i, tok in enumerate(toks):
            ttype, tstr, (r1, c1), (r2, c2), _ = tok
            if ttype == tokenize.COMMENT:
                self._add(r1, c1, r2, c2, "comment", text)
            elif ttype == tokenize.STRING:
                nxt = toks[i + 1][0] if i + 1 < len(toks) else tokenize.NEWLINE
                body = tstr.lstrip("rbuRBUfF").strip("\"'")
                if prev_type in _STATEMENT_START and nxt in (tokenize.NEWLINE, tokenize.NL, tokenize.ENDMARKER):
                    self._add(r1, c1, r2, c2, "doc", text)
                elif body.count(" ") >= 3:
                    self._add(r1, c1, r2, c2, "prose", text)
            if ttype not in (tokenize.COMMENT,) and ttype not in _FSTRING:
                prev_type = ttype
            elif ttype in _FSTRING:
                prev_type = ttype

    @staticmethod
    def _tokens(text):
        """Tokens up to the first tokenizer error (the error itself is swallowed)."""
        gen = tokenize.generate_tokens(io.StringIO(text).readline)
        while True:
            try:
                yield next(gen)
            except StopIteration:
                return
            except (tokenize.TokenError, IndentationError, SyntaxError):
                return

    def _add(self, r1, c1, r2, c2, kind, text):
        lines = text.splitlines()
        for row in range(r1, r2 + 1):
            start = c1 if row == r1 else 0
            end = c2 if row == r2 else (len(lines[row - 1]) if row - 1 < len(lines) else 0)
            self.regions.setdefault(row, []).append((start, end, kind))

    def hides(self, line_no, col, pattern_id):
        """True if a match starting at (line_no, col) is not executable code."""
        for start, end, kind in self.regions.get(line_no, ()):
            if start <= col < end:
                if kind in ("comment", "doc"):
                    return True
                if pattern_id not in STRING_OK:        # prose string
                    return True
        return False


class LazyPyMask:
    """A PyMask that tokenises the file only when the first regex match needs checking.

    Most files contain no crypto at all; for them the mask is never built.
    """

    def __init__(self, text):
        self._text = text
        self._mask = None

    def hides(self, line_no, col, pattern_id):
        if self._mask is None:
            self._mask = PyMask(self._text)
        return self._mask.hides(line_no, col, pattern_id)
