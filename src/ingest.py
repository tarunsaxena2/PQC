"""
ingest.py - safe zip extraction for uploaded code (Solo plan, Day 5).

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
"""
import io
import os
import posixpath
import stat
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


def safe_extract_zip(source, dest, limits=None):
    """Extract a zip (path or bytes) into dest. Returns the number of files.

    Raises IngestError for any unsafe or oversized archive; nothing is written
    unless every member passed all checks.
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
        if len(infos) > limits.max_files:
            raise IngestError("Too many files (%d). Limit is %d." % (len(infos), limits.max_files))
        total = 0
        for info in zf.infolist():
            _check_name(info.filename)
            if _is_symlink(info):
                raise IngestError("Symlinks are not allowed in uploads: " + info.filename)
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
