from __future__ import annotations

import gzip
import importlib.util
import json
import os
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path


SCRIPT = Path(__file__).parents[1] / "v2_log_review.py"
SPEC = importlib.util.spec_from_file_location("v2_log_review", SCRIPT)
assert SPEC and SPEC.loader
review = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(review)


class V2LogReviewTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name) / "call-of-duty"
        for relative in (
            "logs/gateway-a",
            "logs/gateway-b",
            "logs/control",
            "audit-data",
        ):
            (self.root / relative).mkdir(parents=True)
        self.now = datetime(2026, 8, 7, 12, 0, tzinfo=UTC)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_summary_is_aggregate_only_and_normalizes_dynamic_paths(self) -> None:
        secret = "rage-secret-license-never-report-this"
        hwid = "raw-hwid-never-report-this"
        request_id = "request-private-value"
        gateway = self.root / "logs/gateway-a/security-audit.log"
        records = [
            event(
                event_type="http_request_started",
                code="http_request_started",
                request_id=request_id,
                path="/v2/users/6b34eb2c-b840-48e0-9c35-be35fd90552c",
                occurred_at="2026-08-07T11:58:00Z",
                message=secret,
                metadata={"hwid": hwid},
            ),
            event(
                event_type="http_request_completed",
                code="http_401",
                request_id=request_id,
                path="/v2/users/6b34eb2c-b840-48e0-9c35-be35fd90552c",
                occurred_at="2026-08-07T11:58:01Z",
                status_code=401,
                severity="warning",
            ),
        ]
        write_jsonl(gateway, records)

        rotated = self.root / "logs/gateway-b/security-audit.log.1.gz"
        with gzip.open(rotated, "wt", encoding="utf-8") as handle:
            handle.write(json.dumps(event(occurred_at="2026-08-07T11:57:00Z")) + "\n")

        report = review.build_report(config_for(self.root), self.now)
        serialized = json.dumps(report)
        self.assertNotIn(secret, serialized)
        self.assertNotIn(hwid, serialized)
        self.assertNotIn(request_id, serialized)
        self.assertNotIn("6b34eb2c-b840-48e0-9c35-be35fd90552c", serialized)
        summary = report["instances"]["cod"]["event_summary"]
        self.assertEqual(summary["records_in_window"], 3)
        self.assertEqual(summary["by_status_family"]["4xx"], 1)
        self.assertEqual(summary["top_warning_codes"]["http_401"], 1)
        self.assertEqual(summary["top_status_codes"]["401"], 1)
        self.assertEqual(summary["top_paths"]["/v2/users/:uuid"], 2)
        self.assertEqual(
            summary["request_lifecycle"]["started_without_finish_in_retained_window"],
            0,
        )

    def test_malformed_lines_and_remote_mirror_are_reported(self) -> None:
        gateway = self.root / "logs/gateway-a/security-audit.log"
        gateway.write_bytes(
            (json.dumps(event(occurred_at="2026-08-07T11:00:00Z")) + "\n").encode()
            + b"not-json\n"
        )
        remote = self.root / "audit-data/security-chain.jsonl"
        write_jsonl(
            remote,
            [
                {
                    "schema": "rageauth.remote_audit_batch.v1",
                    "sequence": 7,
                    "accepted_count": 2,
                    "received_at": "2026-08-07T11:30:00Z",
                    "records": [{}, {}],
                }
            ],
        )

        report = review.build_report(config_for(self.root), self.now)
        instance = report["instances"]["cod"]
        self.assertEqual(instance["event_summary"]["malformed_records"], 1)
        self.assertTrue(instance["remote_mirror"]["latest_batch_in_window"])
        self.assertEqual(instance["remote_mirror"]["latest_batch_records"], 2)
        self.assertEqual(instance["remote_mirror"]["latest_sequence"], 7)

    def test_report_write_is_private_hashed_and_retained(self) -> None:
        write_jsonl(
            self.root / "logs/control/security-audit.log",
            [event(occurred_at="2026-08-07T11:00:00Z")],
        )
        output = Path(self.temporary.name) / "reports"
        report = review.build_report(config_for(self.root), self.now)
        destination = review.write_report(report, output, 7)
        if os.name != "nt":
            self.assertEqual(destination.stat().st_mode & 0o777, 0o600)
        digest = destination.with_suffix(".json.sha256")
        self.assertTrue(digest.is_file())
        self.assertIn(destination.name, digest.read_text(encoding="ascii"))


def config_for(root: Path) -> dict:
    return {
        "instances": [{"name": "cod", "root": str(root)}],
        "window_hours": 24,
        "retain_reports": 90,
    }


def event(**overrides) -> dict:
    value = {
        "schema": "rageauth.security_event.v2",
        "event_type": "login_succeeded",
        "code": "license_login_succeeded",
        "message": "Authentication completed.",
        "severity": "info",
        "occurred_at": "2026-08-07T11:59:00Z",
        "path": "/v2/auth/login",
        "status_code": 200,
    }
    value.update(overrides)
    return value


def write_jsonl(path: Path, records: list[dict]) -> None:
    path.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )


if __name__ == "__main__":
    unittest.main()
