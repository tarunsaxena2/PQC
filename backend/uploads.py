"""
uploads.py - receiving and storing a ZIP upload. No web framework in here, so it is easy to test.

The safety checks (zip-slip, symlinks, zip bombs, file count, unzipped size) are the engine's own
`safe_extract_zip` in src/ingest.py: one implementation, already tested, shared with the Streamlit app.
Uploaded code is only ever read as text, never imported or executed.

Files live in  <UPLOAD_ROOT>/scan_<id>/src  (the path is derived from the scan id, nothing is stored in the DB).
"""
import os
import shutil

from src.ingest import IngestError, Limits, safe_extract_zip

UPLOAD_ROOT = os.environ.get("PQC_UPLOAD_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "uploads"))
MAX_UPLOAD_BYTES = int(os.environ.get("PQC_MAX_UPLOAD_MB", "50")) * 1024 * 1024
_CHUNK = 1 << 20


class UploadRejected(Exception):
    """The upload is refused. `message` is safe to show to the user."""

    def __init__(self, status_code, message):
        super().__init__(message)
        self.status_code = status_code
        self.message = message


def limits():
    return Limits(max_zip_bytes=MAX_UPLOAD_BYTES)


def _mb(n):
    return ("%d MB" % (n // 2 ** 20)) if n >= 2 ** 20 else ("%d bytes" % n)


def read_limited(stream):
    """Read the whole upload, but stop as soon as it goes over the limit."""
    buf = bytearray()
    while True:
        chunk = stream.read(_CHUNK)
        if not chunk:
            break
        buf += chunk
        if len(buf) > MAX_UPLOAD_BYTES:
            raise UploadRejected(413, "Zip is larger than %s." % _mb(MAX_UPLOAD_BYTES))
    if not buf:
        raise UploadRejected(400, "The uploaded file is empty.")
    return bytes(buf)


def scan_dir(scan_id):
    return os.path.join(UPLOAD_ROOT, "scan_%d" % scan_id)


def source_dir(scan_id):
    return os.path.join(scan_dir(scan_id), "src")


def remove_scan_files(scan_id):
    shutil.rmtree(scan_dir(scan_id), ignore_errors=True)


def save_and_extract(scan_id, data):
    """Check and extract the zip bytes. Returns (source_dir, number_of_files).
    On any problem nothing stays on disk and UploadRejected (status 400) is raised."""
    dest = source_dir(scan_id)
    try:
        count = safe_extract_zip(data, dest, limits())
    except IngestError as exc:
        remove_scan_files(scan_id)
        raise UploadRejected(400, str(exc))
    except Exception:
        remove_scan_files(scan_id)
        raise
    return dest, count
