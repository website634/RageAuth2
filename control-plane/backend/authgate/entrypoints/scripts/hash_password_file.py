from __future__ import annotations

import os
import stat
from pathlib import Path

from authgate.adapters.password_hasher import PasslibHasher
from authgate.entrypoints.scripts.bootstrap_v2_control_plane import _write_once


def main() -> None:
    input_path = Path(os.environ["PASSWORD_INPUT_FILE"])
    output_path = Path(os.environ["PASSWORD_HASH_OUTPUT_FILE"])
    password = _read_password(input_path)
    try:
        password_hash = PasslibHasher().get_password_hash(password.decode("utf-8"))
        _write_once(output_path, password_hash)
    finally:
        password[:] = b"\x00" * len(password)
    print("Password hash provisioned.")


def _read_password(path: Path) -> bytearray:
    if not path.is_absolute():
        raise RuntimeError("Password input path must be absolute")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(
        os, "O_NOFOLLOW", 0
    )
    descriptor = os.open(path, flags)
    try:
        details = os.fstat(descriptor)
        value = bytearray(os.read(descriptor, 514).rstrip(b"\r\n"))
    finally:
        os.close(descriptor)
    if (
        not stat.S_ISREG(details.st_mode)
        or (os.name != "nt" and details.st_mode & 0o077)
        or not 16 <= len(value) <= 512
        or b"\x00" in value
        or b"\r" in value
        or b"\n" in value
    ):
        value[:] = b"\x00" * len(value)
        raise RuntimeError("Password input file is unsafe")
    try:
        value.decode("utf-8")
    except UnicodeDecodeError as error:
        value[:] = b"\x00" * len(value)
        raise RuntimeError("Password input must contain UTF-8") from error
    return value


if __name__ == "__main__":
    main()
