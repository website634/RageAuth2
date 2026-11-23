from pathlib import PurePath
from urllib.parse import quote


def attachment_headers(filename: str | None, size_bytes: int | None) -> dict[str, str]:
    safe_filename = _safe_download_filename(filename)
    headers = {
        "Content-Disposition": (
            f"attachment; filename=\"{safe_filename}\"; "
            f"filename*=UTF-8''{quote(safe_filename)}"
        ),
        "X-Content-Type-Options": "nosniff",
    }
    if size_bytes:
        headers["Content-Length"] = str(size_bytes)
    return headers


def _safe_download_filename(filename: str | None) -> str:
    candidate = PurePath(filename or "download.bin").name
    candidate = "".join(
        "_" if char in {'"', "\\", "\r", "\n", "\x00"} else char
        for char in candidate
    ).strip()
    return candidate or "download.bin"
