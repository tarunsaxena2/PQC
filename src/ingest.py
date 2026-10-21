"""
ingest.py - getting code in safely: zip upload, GitHub URL, pasted snippet (Solo plan, Day 5 and Day 22).

Uploaded code is only ever READ as text, never imported or executed. Before a
single byte is written to disk the archive is checked for:

    zip-slip         member names with '..', absolute paths, drive letters
    symlinks         a link could point outside the scan folder
    too many files   default 20 000
    zip bombs        total unzipped size (default 200 MB) and an extreme
                     compression ratio on any one big member
    huge archives    default 50 MB compressed

Anything suspicious raises IngestError with a plain-language message that the
website shows to the person instead of crashing.

GitHub URL (Day 22): `owner/repo`, `https://github.com/owner/repo`, `.../tree/<branch>`,
`.../commit/<sha>`. Only public github.com repositories are fetched, with the standard library
(no git, no GitHub token), from one fixed host (codeload.github.com). The URL is parsed with strict
patterns, redirects may only go to GitHub hosts over https, and the download is cut off while it
streams (50 MB, 60 s). The downloaded bytes then go through safe_extract_zip like any upload.

Pasted snippet: written to one temporary file named by language and scanned like a repo.
"""
import io
import os
import posixpath
import re
import stat
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass


class IngestError(Exception):
    """The upload was rejected. str(error) is safe to show to the user."""


@dataclass(frozen=True)
class Limits:
    max_zip_bytes: int = 50 * 1024 * 1024        # compressed upload
    max_files: int = 20_000
    max_unzipped_bytes: int = 200 * 1024 * 1024
    max_ratio: int = 200                         # unzipped / zipped, per member
    ratio_min_size: int = 1024 * 1024            # ignore ratio on tiny members


def _check_name(name):
    """Reject names that could escape the destination folder."""
    norm = name.replace("\\", "/")
    if norm.startswith("/") or (len(norm) > 1 and norm[1] == ":"):
        raise IngestError("Unsafe path in zip (absolute path): " + name)
    parts = posixpath.normpath(norm).split("/")
    if ".." in parts:
        raise IngestError("Unsafe path in zip (zip-slip): " + name)
    if "\x00" in name:
        raise IngestError("Unsafe path in zip (null byte)")


def _is_symlink(info):
    mode = info.external_attr >> 16
    return stat.S_ISLNK(mode)


def safe_extract_zip(source, dest, limits=None, symlinks="reject"):
    """Extract a zip (path or bytes) into dest. Returns the number of files.

    Raises IngestError for any unsafe or oversized archive; nothing is written
    unless every member passed all checks.

    symlinks: "reject" (default, uploads) refuses an archive that contains a symlink; "skip" (GitHub
    downloads, where real repositories often hold one) leaves symlink members out and extracts the rest.
    A symlink is never created on disk in either mode.
    """
    limits = limits or Limits()
    data = source if isinstance(source, (bytes, bytearray)) else None
    if data is not None:
        if len(data) > limits.max_zip_bytes:
            raise IngestError("Zip is larger than %d MB." % (limits.max_zip_bytes // 2**20))
        fileobj = io.BytesIO(data)
    else:
        if os.path.getsize(source) > limits.max_zip_bytes:
            raise IngestError("Zip is larger than %d MB." % (limits.max_zip_bytes // 2**20))
        fileobj = source
    try:
        zf = zipfile.ZipFile(fileobj)
    except zipfile.BadZipFile:
        raise IngestError("This is not a valid zip file.")

    with zf:
        infos = [i for i in zf.infolist() if not i.is_dir()]
        if symlinks == "skip":
            infos = [i for i in infos if not _is_symlink(i)]
        if len(infos) > limits.max_files:
            raise IngestError("Too many files (%d). Limit is %d." % (len(infos), limits.max_files))
        total = 0
        for info in zf.infolist():
            _check_name(info.filename)
            if symlinks != "skip" and _is_symlink(info):
                raise IngestError("Symlinks are not allowed in uploads: " + info.filename +
                                  ". Remove the symlinks and zip again, or use the GitHub URL tab.")
        for info in infos:
            total += info.file_size
            if total > limits.max_unzipped_bytes:
                raise IngestError("Unzipped size is over %d MB (possible zip bomb)."
                                  % (limits.max_unzipped_bytes // 2**20))
            if (info.file_size >= limits.ratio_min_size and info.compress_size > 0
                    and info.file_size / info.compress_size > limits.max_ratio):
                raise IngestError("Suspicious compression ratio (possible zip bomb): "
                                  + info.filename)
            if info.flag_bits & 0x1:
                raise IngestError("Encrypted zip files are not supported.")

        dest = os.path.abspath(dest)
        os.makedirs(dest, exist_ok=True)
        count = 0
        for info in infos:
            target = os.path.abspath(os.path.join(dest, *info.filename.replace("\\", "/").split("/")))
            if os.path.commonpath([dest, target]) != dest:      # belt and braces
                raise IngestError("Unsafe path in zip (zip-slip): " + info.filename)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            written = 0
            with zf.open(info) as src, open(target, "wb") as out:
                while True:
                    chunk = src.read(1 << 16)
                    if not chunk:
                        break
                    written += len(chunk)
                    # the header can lie about its size: count what really comes out
                    if written > info.file_size + 1024 or written > limits.max_unzipped_bytes:
                        raise IngestError("Zip member is larger than it claims: " + info.filename)
                    out.write(chunk)
            count += 1
    return count


# ---------------------------------------------------------------------------
# GitHub URL -> zip bytes (Day 22)
# ---------------------------------------------------------------------------
ALLOWED_HOSTS = ("github.com", "codeload.github.com")
DOWNLOAD_HOST = "codeload.github.com"
DOWNLOAD_TIMEOUT = 20          # seconds without data
DOWNLOAD_DEADLINE = 60         # seconds in total
_OWNER = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_REPO = re.compile(r"[A-Za-z0-9._-]{1,100}$")
_REF = re.compile(r"[A-Za-z0-9._/-]{1,200}$")
_HINT = "Enter a public GitHub repository like https://github.com/owner/repo or owner/repo."


def _clean_ref(ref):
    if (not _REF.match(ref) or ".." in ref or ref.startswith(("/", "-", ".")) or ref.endswith(("/", ".lock"))
            or "//" in ref):
        raise IngestError("The branch, tag or commit in the URL is not valid.")
    return ref


def parse_github_url(text):
    """(owner, repo, [ref candidates]) from a GitHub URL or owner/repo. A ref of None means the default branch.

    A branch name may contain '/', and `/tree/<ref>/<folder>` cannot tell them apart, so up to three
    candidates are returned, shortest first; the fetch tries them in order.
    """
    t = (text or "").strip()
    if not t:
        raise IngestError(_HINT)
    if len(t) > 300 or any(c.isspace() for c in t) or "\x00" in t:
        raise IngestError("That does not look like a GitHub repository URL. " + _HINT)
    m = re.match(r"^(?:https://|http://)?(?:www\.)?github\.com/(.+)$", t, re.I)
    if m:
        path = m.group(1)
    elif "://" not in t and re.match(r"^[\w.-]+/[\w.-]+(?:/.*)?$", t):
        path = t
    else:
        raise IngestError("Only public github.com repositories are supported. " + _HINT)
    path = re.split(r"[?#]", path)[0].strip("/")
    parts = path.split("/")
    if len(parts) < 2:
        raise IngestError(_HINT)
    owner, repo = parts[0], parts[1]
    if repo.lower().endswith(".git"):
        repo = repo[:-4]
    if not _OWNER.match(owner) or not _REPO.match(repo) or repo in (".", ".."):
        raise IngestError("That does not look like a valid GitHub owner/repository name. " + _HINT)
    rest = parts[2:]
    if not rest:
        return owner, repo, [None]
    if rest[0] == "tree" and len(rest) >= 2:
        refs = ["/".join(rest[1:1 + k]) for k in range(1, min(3, len(rest) - 1) + 1)]
    elif rest[0] == "commit" and len(rest) >= 2:
        refs = [rest[1]]
    else:
        raise IngestError("Use the repository URL (https://github.com/owner/repo) or a /tree/<branch> link.")
    return owner, repo, [_clean_ref(r) for r in refs]


class _GitHubRedirects(urllib.request.HTTPRedirectHandler):
    """Follow redirects only to GitHub hosts over https."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        u = urllib.parse.urlparse(newurl)
        if u.scheme != "https" or (u.hostname or "").lower() not in ALLOWED_HOSTS:
            raise IngestError("GitHub redirected to an unexpected address; the download was refused.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def default_opener():
    return urllib.request.build_opener(_GitHubRedirects)


def _download(url, opener, limits, timeout, deadline, progress=None):
    started = time.monotonic()
    request = urllib.request.Request(url, headers={"User-Agent": "pqc-migration-advisor",
                                                   "Accept": "application/zip"})
    cap_mb = limits.max_zip_bytes // 2**20
    with opener.open(request, timeout=timeout) as resp:
        length = resp.headers.get("Content-Length")
        if length and length.isdigit() and int(length) > limits.max_zip_bytes:
            raise IngestError("This repository is larger than %d MB. Upload a smaller zip instead." % cap_mb)
        chunks, size = [], 0
        while True:
            chunk = resp.read(1 << 16)
            if not chunk:
                break
            size += len(chunk)
            if size > limits.max_zip_bytes:
                raise IngestError("This repository is larger than %d MB (download stopped). Upload a smaller "
                                  "zip instead." % cap_mb)
            if time.monotonic() - started > deadline:
                raise IngestError("The download took longer than %d seconds and was stopped." % deadline)
            chunks.append(chunk)
            if progress:
                progress(size, limits.max_zip_bytes)
    return b"".join(chunks)


def fetch_github_zip(text, limits=None, opener=None, timeout=DOWNLOAD_TIMEOUT, deadline=DOWNLOAD_DEADLINE,
                     progress=None):
    """Download a public GitHub repository as zip bytes. Returns (bytes, label). Raises IngestError.

    progress(downloaded_bytes, limit_bytes) is called after every chunk (for a progress bar).
    """
    limits = limits or Limits()
    owner, repo, refs = parse_github_url(text)
    opener = opener or default_opener()
    for ref in refs:
        url = "https://%s/%s/%s/zip/%s" % (DOWNLOAD_HOST, owner, repo, urllib.parse.quote(ref or "HEAD", safe="/"))
        try:
            data = _download(url, opener, limits, timeout, deadline, progress)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                continue
            if e.code in (403, 429):
                raise IngestError("GitHub is limiting requests right now. Try again later or upload the zip instead.")
            raise IngestError("GitHub answered with an error (HTTP %d)." % e.code)
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            reason = getattr(e, "reason", e)
            raise IngestError("Could not download from github.com (%s). Check the network or upload the zip "
                              "instead." % (str(reason)[:80] or type(e).__name__))
        return data, "%s/%s%s" % (owner, repo, "@" + ref if ref else "")
    raise IngestError("Repository or branch not found. It may not exist or may be private; only public "
                      "repositories can be fetched.")


# ---------------------------------------------------------------------------
# pasted snippet (Day 22)
# ---------------------------------------------------------------------------
SNIPPET_FILES = {"Python": "snippet.py", "Java": "Snippet.java", "JavaScript": "snippet.js",
                 "TypeScript": "snippet.ts"}
MAX_SNIPPET_BYTES = 200 * 1024


def guess_language(text):
    """Best guess among SNIPPET_FILES for a pasted snippet (Python when nothing stands out)."""
    if re.search(r"\b(?:public|private|protected)\s+(?:static\s+)?(?:final\s+)?(?:class|interface|enum)\b|"
                 r"^\s*import\s+(?:java|javax|org|com)\.|\bKeyPairGenerator\b|\bCipher\.getInstance\b|"
                 r"\bSignature\.getInstance\b", text, re.M):
        return "Java"
    if re.search(r":\s*(?:string|number|Buffer|Uint8Array|any)\b|\binterface\s+\w+\s*\{|\bas\s+const\b", text):
        return "TypeScript"
    if re.search(r"\brequire\s*\(|^\s*import\s+.+\s+from\s+['\"]|\bcrypto\.(?:create|generate|public|private)|"
                 r"\bconst\s+\w+\s*=|=>|\bfunction\s+\w*\(", text, re.M):
        return "JavaScript"
    return "Python"


def write_snippet(text, language, dest):
    """Write a pasted snippet to dest/<name by language> and return the path. Raises IngestError."""
    if not text or not text.strip():
        raise IngestError("Paste some code first.")
    if "\x00" in text:
        raise IngestError("The pasted text contains a null byte; it does not look like source code.")
    if len(text.encode("utf-8", "replace")) > MAX_SNIPPET_BYTES:
        raise IngestError("The snippet is larger than %d KB. Upload it as a zip instead." % (MAX_SNIPPET_BYTES // 1024))
    if language not in SNIPPET_FILES:
        language = guess_language(text)
    os.makedirs(dest, exist_ok=True)
    path = os.path.join(dest, SNIPPET_FILES[language])
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    return path
