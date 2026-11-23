#!/usr/bin/env python3
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
from collections import Counter
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, BinaryIO, Iterator

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows-only local test fallback
    fcntl = None


REPORT_SCHEMA = "rageauth.v2_log_review.v1"
MAX_LINE_BYTES = 256 * 1024
MAX_EXPANDED_BYTES_PER_FILE = 2 * 1024 * 1024 * 1024
MAX_CATEGORY_LENGTH = 160
MAX_COUNTER_ENTRIES = 100
ROTATION_SUFFIX = re.compile(r"^\.\d+(?:\.gz)?$")
SAFE_CATEGORY = re.compile(r"^[A-Za-z0-9_.:/-]+$")
UUID_SEGMENT = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-"
    r"[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
)
OPAQUE_SEGMENT = re.compile(r"^[A-Za-z0-9_-]{20,}$")
NUMERIC_SEGMENT = re.compile(r"^\d{4,}$")
SEVERITIES = {"info", "warning", "critical"}


class ReviewError(RuntimeError):
    pass


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build a redacted operational summary from RageAuth V2 logs."
    )
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument(
        "--lock-file",
        type=Path,
        default=Path("/run/lock/rageauth-v2-log-review.lock"),
    )
    return parser.parse_args()


def load_config(path: Path) -> dict[str, Any]:
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or path.is_symlink():
        raise ReviewError("Review configuration must be a regular file")
    if metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise ReviewError("Review configuration must not be group/world writable")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ReviewError("Review configuration is invalid") from error
    if not isinstance(value, dict):
        raise ReviewError("Review configuration must be an object")
    return value


def validate_config(value: dict[str, Any]) -> dict[str, Any]:
    instances = value.get("instances")
    if not isinstance(instances, list) or not 1 <= len(instances) <= 16:
        raise ReviewError("Review configuration needs 1-16 instances")

    normalized_instances: list[dict[str, str]] = []
    names: set[str] = set()
    for item in instances:
        if not isinstance(item, dict) or set(item) != {"name", "root"}:
            raise ReviewError("Each review instance needs only name and root")
        name = item.get("name")
        root = item.get("root")
        if (
            not isinstance(name, str)
            or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,39}", name)
            or name in names
        ):
            raise ReviewError("Review instance names must be unique and safe")
        if not isinstance(root, str) or not Path(root).is_absolute():
            raise ReviewError("Review instance roots must be absolute paths")
        root_path = Path(root)
        if not root_path.is_dir() or root_path.is_symlink():
            raise ReviewError(f"Review instance root is unavailable: {name}")
        names.add(name)
        normalized_instances.append({"name": name, "root": str(root_path)})

    window_hours = value.get("window_hours", 24)
    retain_reports = value.get("retain_reports", 90)
    if not isinstance(window_hours, int) or not 1 <= window_hours <= 24 * 30:
        raise ReviewError("window_hours must be between 1 and 720")
    if not isinstance(retain_reports, int) or not 7 <= retain_reports <= 365:
        raise ReviewError("retain_reports must be between 7 and 365")
    return {
        "instances": normalized_instances,
        "window_hours": window_hours,
        "retain_reports": retain_reports,
    }


def build_report(config: dict[str, Any], now: datetime | None = None) -> dict[str, Any]:
    checked = validate_config(config)
    generated_at = (now or datetime.now(UTC)).astimezone(UTC)
    since = generated_at - timedelta(hours=checked["window_hours"])
    reports: dict[str, Any] = {}
    for instance in checked["instances"]:
        reports[instance["name"]] = review_instance(
            Path(instance["root"]),
            since,
            generated_at,
        )
    return {
        "schema": REPORT_SCHEMA,
        "generated_at": isoformat(generated_at),
        "window_started_at": isoformat(since),
        "window_hours": checked["window_hours"],
        "privacy": {
            "aggregate_only": True,
            "raw_identifiers_included": False,
            "messages_included": False,
            "request_ids_included": False,
        },
        "instances": reports,
    }


def review_instance(root: Path, since: datetime, now: datetime) -> dict[str, Any]:
    aggregate = new_event_aggregate()
    files: list[dict[str, Any]] = []
    lifecycle_started: set[str] = set()
    lifecycle_finished: set[str] = set()

    for source_name, relative in (
        ("gateway_a", Path("logs/gateway-a/security-audit.log")),
        ("gateway_b", Path("logs/gateway-b/security-audit.log")),
        ("control", Path("logs/control/security-audit.log")),
    ):
        source = root / relative
        for path in retained_files(source):
            file_result = review_event_file(
                path,
                root,
                source_name,
                since,
                now,
                aggregate,
                lifecycle_started,
                lifecycle_finished,
            )
            files.append(file_result)

    mirror = review_remote_mirror(
        root / "audit-data/security-chain.jsonl",
        root,
        since,
        now,
    )
    disk = shutil.disk_usage(root)
    aggregate["top_codes"] = top_counts(aggregate.pop("codes"))
    aggregate["top_critical_codes"] = top_counts(
        aggregate.pop("critical_codes")
    )
    aggregate["top_warning_codes"] = top_counts(
        aggregate.pop("warning_codes")
    )
    aggregate["top_event_types"] = top_counts(aggregate.pop("event_types"))
    aggregate["top_paths"] = top_counts(aggregate.pop("paths"))
    aggregate["top_status_codes"] = top_counts(
        aggregate.pop("status_codes")
    )
    aggregate["by_severity"] = ordered_counts(
        aggregate["by_severity"], ("critical", "warning", "info", "invalid")
    )
    aggregate["by_status_family"] = ordered_counts(
        aggregate["by_status_family"], ("5xx", "4xx", "3xx", "2xx", "1xx", "none")
    )
    aggregate["request_lifecycle"] = {
        "started": len(lifecycle_started),
        "finished": len(lifecycle_finished),
        "started_without_finish_in_retained_window": len(
            lifecycle_started - lifecycle_finished
        ),
        "finish_without_start_in_retained_window": len(
            lifecycle_finished - lifecycle_started
        ),
    }
    return {
        "root_label": root.name,
        "event_summary": aggregate,
        "remote_mirror": mirror,
        "source_files": sorted(files, key=lambda item: item["name"]),
        "storage": {
            "total_bytes": disk.total,
            "used_bytes": disk.used,
            "free_bytes": disk.free,
            "free_percent": round((disk.free / disk.total) * 100, 3),
        },
    }


def new_event_aggregate() -> dict[str, Any]:
    return {
        "records_in_window": 0,
        "records_outside_window": 0,
        "malformed_records": 0,
        "future_dated_records": 0,
        "by_severity": Counter(),
        "by_status_family": Counter(),
        "codes": Counter(),
        "critical_codes": Counter(),
        "warning_codes": Counter(),
        "event_types": Counter(),
        "paths": Counter(),
        "status_codes": Counter(),
    }


def review_event_file(
    path: Path,
    root: Path,
    source_name: str,
    since: datetime,
    now: datetime,
    aggregate: dict[str, Any],
    lifecycle_started: set[str],
    lifecycle_finished: set[str],
) -> dict[str, Any]:
    metadata = regular_file_metadata(path, root)
    modified_at = datetime.fromtimestamp(path.stat().st_mtime, UTC)
    if modified_at < since:
        return {
            "name": f"{source_name}/{metadata['relative_path']}",
            "compressed": path.suffix == ".gz",
            "bytes": metadata["bytes"],
            "modified_at": metadata["modified_at"],
            "records": 0,
            "records_in_window": 0,
            "malformed_records": 0,
            "scan_skipped_before_window": True,
        }
    lines = 0
    malformed = 0
    in_window = 0
    for record in iter_json_lines(path):
        lines += 1
        if record is None or not valid_event_record(record):
            malformed += 1
            aggregate["malformed_records"] += 1
            continue
        occurred_at = parse_timestamp(record.get("occurred_at"))
        if occurred_at is None:
            malformed += 1
            aggregate["malformed_records"] += 1
            continue
        if occurred_at > now + timedelta(minutes=5):
            aggregate["future_dated_records"] += 1
            continue
        if occurred_at < since:
            aggregate["records_outside_window"] += 1
            continue

        in_window += 1
        aggregate["records_in_window"] += 1
        severity = record.get("severity")
        safe_severity = severity if severity in SEVERITIES else "invalid"
        aggregate["by_severity"][safe_severity] += 1
        code = safe_category(record.get("code"), "invalid_code")
        aggregate["codes"][code] += 1
        if safe_severity == "critical":
            aggregate["critical_codes"][code] += 1
        elif safe_severity == "warning":
            aggregate["warning_codes"][code] += 1
        event_type = safe_category(record.get("event_type"), "invalid_event_type")
        aggregate["event_types"][event_type] += 1
        aggregate["paths"][normalize_path(record.get("path"))] += 1
        status_code = record.get("status_code")
        aggregate["by_status_family"][status_family(status_code)] += 1
        if isinstance(status_code, int) and 100 <= status_code <= 599:
            aggregate["status_codes"][str(status_code)] += 1

        request_id = record.get("request_id")
        if isinstance(request_id, str) and 1 <= len(request_id) <= 160:
            request_digest = hashlib.sha256(request_id.encode("utf-8")).hexdigest()
            if event_type == "http_request_started":
                lifecycle_started.add(request_digest)
            elif event_type in {"http_request_completed", "http_request_failed"}:
                lifecycle_finished.add(request_digest)

    return {
        "name": f"{source_name}/{metadata['relative_path']}",
        "compressed": path.suffix == ".gz",
        "bytes": metadata["bytes"],
        "modified_at": metadata["modified_at"],
        "records": lines,
        "records_in_window": in_window,
        "malformed_records": malformed,
        "scan_skipped_before_window": False,
    }


def review_remote_mirror(
    path: Path,
    root: Path,
    since: datetime,
    now: datetime,
) -> dict[str, Any]:
    if not path.exists():
        return {
            "present": False,
            "latest_batch_in_window": False,
            "latest_batch_records": 0,
            "malformed_tail": False,
        }
    metadata = regular_file_metadata(path, root)
    value = read_last_json_record(path)
    valid = valid_remote_batch(value)
    received_at = parse_timestamp(value.get("received_at")) if valid else None
    valid = bool(
        valid
        and received_at is not None
        and received_at <= now + timedelta(minutes=5)
    )
    return {
        "present": True,
        "relative_path": metadata["relative_path"],
        "bytes": metadata["bytes"],
        "modified_at": metadata["modified_at"],
        "latest_batch_in_window": bool(valid and received_at >= since),
        "latest_batch_records": int(value["accepted_count"]) if valid else 0,
        "latest_received_at": isoformat(received_at) if valid else None,
        "malformed_tail": not valid,
        "latest_sequence": int(value["sequence"]) if valid else 0,
    }


def valid_event_record(value: Any) -> bool:
    return bool(
        isinstance(value, dict)
        and value.get("schema") in {
            "rageauth.security_event.v1",
            "rageauth.security_event.v2",
        }
        and isinstance(value.get("event_type"), str)
        and isinstance(value.get("code"), str)
        and isinstance(value.get("severity"), str)
    )


def valid_remote_batch(value: Any) -> bool:
    return bool(
        isinstance(value, dict)
        and value.get("schema") == "rageauth.remote_audit_batch.v1"
        and isinstance(value.get("sequence"), int)
        and value["sequence"] > 0
        and isinstance(value.get("accepted_count"), int)
        and value["accepted_count"] >= 0
        and isinstance(value.get("records"), list)
        and len(value["records"]) == value["accepted_count"]
    )


def retained_files(base: Path) -> list[Path]:
    if not base.parent.is_dir():
        return []
    candidates: list[Path] = []
    for path in base.parent.iterdir():
        if path.name == base.name:
            candidates.append(path)
            continue
        if path.name.startswith(base.name):
            suffix = path.name[len(base.name) :]
            if ROTATION_SUFFIX.fullmatch(suffix):
                candidates.append(path)
    return sorted(candidates, key=lambda path: (path.stat().st_mtime_ns, path.name))


def regular_file_metadata(path: Path, root: Path) -> dict[str, Any]:
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or path.is_symlink():
        raise ReviewError(f"Audit input is not a regular file: {path.name}")
    try:
        relative = path.relative_to(root)
    except ValueError as error:
        raise ReviewError("Audit input escaped its configured root") from error
    return {
        "relative_path": relative.as_posix(),
        "bytes": metadata.st_size,
        "modified_at": isoformat(datetime.fromtimestamp(metadata.st_mtime, UTC)),
    }


def iter_json_lines(path: Path) -> Iterator[dict[str, Any] | None]:
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or path.is_symlink():
        raise ReviewError(f"Audit input is not a regular file: {path.name}")
    opener = gzip.open if path.suffix == ".gz" else open
    expanded = 0
    with opener(path, "rb") as handle:
        while True:
            line = handle.readline(MAX_LINE_BYTES + 1)
            if not line:
                return
            expanded += len(line)
            if expanded > MAX_EXPANDED_BYTES_PER_FILE:
                raise ReviewError(f"Audit input exceeds the expanded-size limit: {path.name}")
            if len(line) > MAX_LINE_BYTES or not line.endswith(b"\n"):
                expanded += drain_oversized_line(handle)
                yield None
                continue
            try:
                decoded = line[:-1].decode("utf-8", errors="strict")
                value = json.loads(decoded)
            except (UnicodeError, json.JSONDecodeError):
                yield None
                continue
            yield value if isinstance(value, dict) else None


def read_last_json_record(path: Path) -> dict[str, Any] | None:
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or path.is_symlink():
        raise ReviewError(f"Audit input is not a regular file: {path.name}")
    if metadata.st_size == 0:
        return None
    read_size = min(metadata.st_size, MAX_LINE_BYTES + 2)
    with path.open("rb") as handle:
        handle.seek(metadata.st_size - read_size)
        tail = handle.read(read_size).rstrip(b"\n")
    newline = tail.rfind(b"\n")
    if metadata.st_size > read_size and newline < 0:
        return None
    line = tail[newline + 1 :]
    if not line or len(line) > MAX_LINE_BYTES:
        return None
    try:
        value = json.loads(line.decode("utf-8", errors="strict"))
    except (UnicodeError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def drain_oversized_line(handle: BinaryIO) -> int:
    drained = 0
    while True:
        chunk = handle.readline(MAX_LINE_BYTES + 1)
        drained += len(chunk)
        if not chunk or chunk.endswith(b"\n"):
            return drained
        if drained > MAX_EXPANDED_BYTES_PER_FILE:
            raise ReviewError("Audit input contains an unbounded line")


def safe_category(value: Any, fallback: str) -> str:
    if not isinstance(value, str):
        return fallback
    candidate = value.strip()[:MAX_CATEGORY_LENGTH]
    return candidate if candidate and SAFE_CATEGORY.fullmatch(candidate) else fallback


def normalize_path(value: Any) -> str:
    if not isinstance(value, str) or not value.startswith("/"):
        return "internal"
    normalized: list[str] = []
    for segment in value.split("?", 1)[0].split("/"):
        if not segment:
            continue
        if UUID_SEGMENT.fullmatch(segment):
            normalized.append(":uuid")
        elif NUMERIC_SEGMENT.fullmatch(segment):
            normalized.append(":number")
        elif OPAQUE_SEGMENT.fullmatch(segment):
            normalized.append(":opaque")
        elif SAFE_CATEGORY.fullmatch(segment) and len(segment) <= 80:
            normalized.append(segment)
        else:
            normalized.append(":dynamic")
    return "/" + "/".join(normalized[:20])


def status_family(value: Any) -> str:
    if not isinstance(value, int) or not 100 <= value <= 599:
        return "none"
    return f"{value // 100}xx"


def parse_timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(UTC)


def top_counts(counter: Counter[str]) -> dict[str, int]:
    return {
        key: count
        for key, count in sorted(counter.items(), key=lambda item: (-item[1], item[0]))[
            :MAX_COUNTER_ENTRIES
        ]
    }


def ordered_counts(counter: Counter[str], keys: tuple[str, ...]) -> dict[str, int]:
    return {key: int(counter.get(key, 0)) for key in keys}


def isoformat(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def ensure_output_directory(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    metadata = path.lstat()
    if not stat.S_ISDIR(metadata.st_mode) or path.is_symlink():
        raise ReviewError("Report output must be a regular directory")
    os.chmod(path, 0o700)


def write_report(
    report: dict[str, Any],
    output_dir: Path,
    retain_reports: int,
) -> Path:
    ensure_output_directory(output_dir)
    stamp = report["generated_at"].replace("-", "").replace(":", "")
    name = f"v2-log-review-{stamp}.json"
    destination = output_dir / name
    payload = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode("utf-8")
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=".v2-log-review-",
        dir=output_dir,
    )
    temporary = Path(temporary_name)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(descriptor, 0o600)
        else:  # pragma: no cover - exercised by Windows-only local tests
            os.chmod(temporary, 0o600)
        handle = os.fdopen(descriptor, "wb", closefd=True)
        descriptor = -1
        with handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, destination)
        os.chmod(destination, 0o600)
    finally:
        payload = b""
        if descriptor >= 0:
            os.close(descriptor)
        if temporary.exists():
            temporary.unlink()

    digest_path = destination.with_suffix(destination.suffix + ".sha256")
    digest = hashlib.sha256(destination.read_bytes()).hexdigest()
    digest_path.write_text(f"{digest}  {destination.name}\n", encoding="ascii")
    os.chmod(digest_path, 0o600)
    prune_reports(output_dir, retain_reports)
    return destination


def prune_reports(output_dir: Path, retain_reports: int) -> None:
    reports = sorted(output_dir.glob("v2-log-review-*.json"), reverse=True)
    for report in reports[retain_reports:]:
        metadata = report.lstat()
        if not stat.S_ISREG(metadata.st_mode) or report.is_symlink():
            raise ReviewError("Refusing to prune a non-regular report")
        digest = report.with_suffix(report.suffix + ".sha256")
        report.unlink()
        if digest.exists():
            digest_metadata = digest.lstat()
            if not stat.S_ISREG(digest_metadata.st_mode) or digest.is_symlink():
                raise ReviewError("Refusing to prune a non-regular report digest")
            digest.unlink()


@contextmanager
def exclusive_lock(path: Path) -> Iterator[None]:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    descriptor = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        if fcntl is not None:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        if fcntl is not None:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


def main() -> int:
    args = parse_args()
    config = validate_config(load_config(args.config))
    with exclusive_lock(args.lock_file):
        report = build_report(config)
        destination = write_report(
            report,
            args.output_dir,
            config["retain_reports"],
        )
    print(destination)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
