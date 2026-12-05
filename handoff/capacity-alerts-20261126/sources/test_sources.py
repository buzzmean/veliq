import copy
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import cp_source as source
import cp_projector as projector

NOW = source.epoch("2026-11-26T12:00:00.000000Z")
OWNER = "a"*32


def row(index=1, *, received=None, component="CLUB_LINK", code="CONNECTION_LOST", state="failed"):
    at = NOW - 30
    return {"device_key": "b"*32, "event_id": f"{index:032x}", "received_at": source.utc_stamp(NOW-10 if received is None else received),
            "pc": "PC13", "version": "0.3.791", "incident": "c"*32, "component": component,
            "observer": "PASSIVE_TCP_TABLE", "code": code, "state": state, "at": source.utc_stamp(at), "occurrences": None if component=="CLUB_LINK" else "1", "last_at":None if component=="CLUB_LINK" else source.utc_stamp(at),
            "native_code": None, "event_number": None, "process_verified": True, "pid": "2000", "birth": "134400000000000000", "app": "langameservice.exe",
            "club_link": {"kind": "LANGAME", "link_id": "c"*32, "peer_id": "e"*32, "protocol": "TCP4", "event": code,
                          "previous": "ESTABLISHED" if code=="CONNECTION_LOST" else "ABSENT", "current": "ABSENT" if code=="CONNECTION_LOST" else "ESTABLISHED",
                          "last_established_at": source.utc_stamp(at-5 if code=="CONNECTION_LOST" else at)} if component=="CLUB_LINK" else None, "context": []}


def response(rows, *, now=NOW):
    return json.dumps({"schema13_present": True, "observed_at": source.utc_stamp(now), "scan_until": source.utc_stamp(now-5), "rows": rows}).encode()


class ProjectionTests(unittest.TestCase):
    def test_passive_loss_report_has_unknown_cause_and_no_raw_identity(self):
        value = row()
        value.update({"message": "LEAKME_RAW_LOG", "url": "https://LEAKME_PRIVATE_URL", "account_id": OWNER, "path": "C:/LEAKME"})
        item = source.normalize(value, NOW)
        encoded = json.dumps(item)
        self.assertNotIn("LEAKME", encoded)
        self.assertNotIn(OWNER, encoded)
        self.assertNotIn("e"*32, encoded)
        self.assertNotIn("DIRECT_PROBE", encoded)
        self.assertEqual(item["cause_verdict"], "UNKNOWN")
        self.assertEqual(item["category"], "CLUB_CONNECTIVITY")
        self.assertIn({"kind": "TCP_STATE", "value": "ABSENT"}, item["evidence"])

    def test_same_incident_recovery_preserves_stable_identity(self):
        failed = source.normalize(row(1), NOW)
        recovered = source.normalize(row(2, code="CONNECTION_RESTORED", state="recovered"), NOW)
        self.assertEqual(failed["id"], recovered["id"])
        self.assertFalse(failed["recovered"])
        self.assertTrue(recovered["recovered"])

    def test_unverified_owner_and_inconsistent_passive_evidence_rejected(self):
        for field, value in (("process_verified", False), ("app", "other.exe"), ("observer", "DIRECT_TCP_PROBE"), ("birth", "0")):
            bad = row(); bad[field] = value
            with self.assertRaises(ValueError): source.normalize(bad, NOW)
        bad = row(); bad["club_link"]["current"] = "ESTABLISHED"
        with self.assertRaises(ValueError): source.normalize(bad, NOW)

    def test_link_metadata_matches_public791_model(self):
        for change in ({"incident":"f"*32},{"native_code":1},{"provider_state":1},{"operation":"OPEN"},
                       {"event_number":1},{"record_number":1},{"port":1883},{"lost":1},{"occurrences":1},{"last_at":source.utc_stamp(NOW-30)}):
            with self.subTest(change=change):
                bad = row();bad.update(change)
                with self.assertRaises(ValueError):source.normalize(bad,NOW)
        restored = row(code="CONNECTION_RESTORED",state="recovered")
        restored["club_link"]["last_established_at"] = restored["at"].replace(".000000Z",".000000001Z")
        with self.assertRaises(ValueError):source.normalize(restored,NOW)

    def test_scm_fault_is_service_error_and_generic_storage_not_primary(self):
        value = row(component="LANGAME", code="SCM_NOT_RUNNING")
        value["observer"] = "SCM_QUERY"
        value["native_code"] = "1067"
        item = source.normalize(value, NOW)
        self.assertEqual(item["category"], "LANGAME")
        self.assertEqual(item["code"], "SCM_NOT_RUNNING")
        for component in ("STORAGE_ISCSI", "NETWORK", "OWNER_PROXY"):
            with self.assertRaises(ValueError): source.normalize(row(component=component), NOW)

    def test_context_is_bounded_previous_window_and_redacted(self):
        value = row()
        template = {"at": source.utc_stamp(NOW-35), "component": "CAPTURE", "observer": "CAPTURE_BACKEND", "state": "ready", "code": "CAPTURE_READY", "native_code": 0, "message": "LEAKME"}
        value["context"] = [dict(template, at=source.utc_stamp(NOW-31-i)) for i in range(10)]
        value["context"] += [dict(template, at=source.utc_stamp(NOW-29)), dict(template, at=source.utc_stamp(NOW-100))]
        item = source.normalize(value, NOW)
        self.assertEqual(len(item["context"]), 8)
        self.assertNotIn("LEAKME", json.dumps(item))
        self.assertTrue(all(NOW-60 <= entry["at"] <= NOW-30 for entry in item["context"]))
        value["context"] = [dict(template, code="LEAKME_TOKEN_AS_SYMBOL", observer="LEAKME_OBSERVER")]
        item = source.normalize(value, NOW)
        self.assertEqual(item["context"][0]["code"], "OTHER_CODE")
        self.assertNotIn("LEAKME", json.dumps(item))

    def test_old_repeated_context_uses_valid_last_occurrence_not_first(self):
        value = row()
        context = {"at":source.utc_stamp(NOW-86400),"last_at":source.utc_stamp(NOW-31),"occurrences":"13",
                   "component":"CAPTURE","observer":"CAPTURE_BACKEND","state":"failed","code":"CAPTURE_FAILED"}
        value["context"] = [context]
        item = source.normalize(value,NOW)
        self.assertEqual(item["context"][0]["at"],NOW-31)
        self.assertEqual(item["context"][0]["first_at"],NOW-86400)
        self.assertEqual(item["context"][0]["repeat_count"],13)
        for change in ({"last_at":"bad"},{"last_at":source.utc_stamp(NOW-100)},{"occurrences":"1"}):
            value["context"] = [dict(context,**change)]
            self.assertEqual(source.normalize(value,NOW)["context"],[])

    def test_initial_snapshot_seeds_only_once_without_4096_backfill(self):
        rows = [row(i, received=NOW-6-i/1000) for i in range(1, 258)]
        producer = source.CPSource(OWNER, socket.gethostname(), lambda sql: response(rows), clock=lambda: NOW)
        batch = producer.poll(None)
        self.assertTrue(batch["baseline"])
        self.assertEqual(len(batch["incidents"]), 256)
        self.assertFalse(batch["truncated"])
        self.assertTrue(batch["coverage"]["bootstrap_truncated"])
        self.assertIsNone(batch["input_cursor"])
        self.assertEqual(batch["scope"], hashlib.sha256(("club-alert-scope:v1:"+OWNER).encode()).hexdigest())
        self.assertNotIn(OWNER, json.dumps(batch))
        self.assertEqual(batch["cursor"]["watermark"], source.utc_stamp(NOW-5))

    def test_new_page_cursor_retains_anchor_and_repeats_are_preserved(self):
        cursor = {"baseline_at": source.utc_stamp(NOW-120), "watermark": source.utc_stamp(NOW-20)}
        rows = [row(i, received=NOW-10+i/1000) for i in range(1, 258)]
        rows[0]["occurrences"] = "34000"
        rows[0]["last_at"] = source.utc_stamp(NOW-12)
        rows[0].update(component="LANGAME",code="SCM_NOT_RUNNING",observer="SCM_QUERY",state="failed",native_code="1067",club_link=None)
        producer = source.CPSource(OWNER, socket.gethostname(), lambda sql: response(rows), clock=lambda: NOW)
        batch = producer.poll(cursor)
        self.assertFalse(batch["baseline"])
        self.assertTrue(batch["truncated"])
        self.assertEqual(batch["input_cursor"], cursor)
        self.assertEqual(batch["cursor"]["watermark"], cursor["watermark"])
        self.assertEqual(batch["cursor"]["after"][2], rows[255]["event_id"])
        self.assertEqual(batch["incidents"][0]["repeat_count"], 34000)

    def test_sql_only_fixed_schema_scoped_owner_and_same_session_context(self):
        sql = source.sql_projection(OWNER, None, NOW)
        self.assertIn("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY", sql)
        self.assertIn("statement_timeout='3s'", sql)
        self.assertIn("LIMIT 257", sql)
        self.assertIn("c.summary->>'session'=e.summary->>'session'", sql)
        self.assertNotIn("'summary',e.summary", sql)
        with self.assertRaises(source.SourceUnavailable): source.sql_projection("' OR TRUE--", None, NOW)
        cursor = {"baseline_at": "';SELECT pg_sleep(1);--", "watermark": source.utc_stamp(NOW)}
        with self.assertRaises(source.SourceUnavailable): source.sql_projection(OWNER, cursor, NOW)

    def test_wrong_hostname_and_source_error_never_mean_pc_offline(self):
        producer = source.CPSource(OWNER, "wrong-host", lambda sql: response([]), clock=lambda: NOW)
        with self.assertRaises(source.SourceUnavailable): producer.poll()
        producer = source.CPSource(OWNER, socket.gethostname(), lambda sql: b"secret SQL error LEAKME", clock=lambda: NOW)
        with self.assertRaises(source.SourceUnavailable) as error: producer.poll()
        self.assertNotIn("LEAKME", str(error.exception))

    def test_cursor_and_source_payload_are_bounded(self):
        with self.assertRaises(source.SourceUnavailable): source.validate_cursor({"arbitrary_sql": "x"}, NOW)
        producer = source.CPSource(OWNER, socket.gethostname(), lambda sql: b"x"*(source.MAX_BYTES+1), clock=lambda: NOW)
        with self.assertRaises(source.SourceUnavailable): producer.poll()

    def test_unsafe_primary_refuses_cursor_advance_and_emits_only_digest(self):
        bad = row(); bad["process_verified"] = False
        producer = source.CPSource(OWNER, socket.gethostname(), lambda sql: response([bad]), clock=lambda: NOW)
        with self.assertRaises(source.SourceUnavailable) as error:
            producer.poll()
        self.assertEqual(str(error.exception), "CP_PROJECTION_RECORD_UNSAFE")
        self.assertEqual(error.exception.details["unsafe_count"], 1)
        self.assertRegex(error.exception.details["record_digest"], "^[0-9a-f]{64}$")
        self.assertNotIn(bad["device_key"], json.dumps(error.exception.details))

    def test_bad_optional_context_does_not_block_valid_loss(self):
        value = row(); value["context"] = [{"component":"CAPTURE","at":"bad","code":"CAPTURE_READY"}, {"component":{},"at":"bad"}]
        producer = source.CPSource(OWNER, socket.gethostname(), lambda sql: response([value]), clock=lambda: NOW)
        batch = producer.poll()
        self.assertEqual(len(batch["incidents"]), 1)
        self.assertEqual(batch["incidents"][0]["context"], [])
        self.assertEqual(batch["coverage"]["context_incomplete_incidents"], 1)

    def test_actual_child_output_limit_is_enforced_without_db(self):
        command = (sys.executable, "-c", "import sys;sys.stdin.buffer.read();sys.stdout.buffer.write(b'x'*2200000);sys.stdout.flush()")
        with patch.object(source.os, "geteuid", return_value=0), patch.object(source, "DB_COMMAND", command):
            with self.assertRaises(source.SourceUnavailable) as error:
                source.run_local_postgres("SELECT 1;")
        self.assertEqual(str(error.exception), "DB_RESPONSE_LIMIT")

    def test_actual_child_sql_error_is_redacted(self):
        command = (sys.executable, "-c", "import sys;sys.stdin.buffer.read();sys.stderr.write('LEAKME_PASSWORD_AND_SQL');sys.exit(1)")
        with patch.object(source.os, "geteuid", return_value=0), patch.object(source, "DB_COMMAND", command):
            with self.assertRaises(source.SourceUnavailable) as error:
                source.run_local_postgres("SELECT 1;")
        self.assertEqual(str(error.exception), "DB_QUERY_FAILED")
        self.assertNotIn("LEAKME", str(error.exception))


class SnapshotTests(unittest.TestCase):
    def test_untrusted_request_cannot_inject_query_or_paths(self):
        with tempfile.TemporaryDirectory() as temp:
            request = Path(temp)/"request.json"
            request.write_text(json.dumps({"schema":1,"cursor":None,"sql":"DROP TABLE devices"}))
            with self.assertRaises(source.SourceUnavailable): projector.read_request(request)
            request.unlink(); request.symlink_to("/etc/passwd")
            with self.assertRaises(OSError): projector.read_request(request)

    def test_atomic_snapshot_preserves_old_file_on_write_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)/"snapshot.json"
            path.parent.chmod(0o750)
            projector.write_snapshot(path, {"schema":1,"first":True}, os.getgid(), owner_uid=os.getuid())
            previous = path.read_bytes()
            with patch.object(projector.os, "replace", side_effect=OSError("injected")), self.assertRaises(OSError):
                projector.write_snapshot(path, {"schema":1,"second":True}, os.getgid(), owner_uid=os.getuid())
            self.assertEqual(path.read_bytes(), previous)
            self.assertEqual(list(Path(temp).glob(".snapshot-*")), [])
            self.assertEqual(path.stat().st_mode & 0o777, 0o640)

    def test_snapshot_refuses_untrusted_directory_and_symlink_destination(self):
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp); parent.chmod(0o777)
            with self.assertRaises(source.SourceUnavailable): projector.write_snapshot(parent/"snapshot", {}, os.getgid(), owner_uid=os.getuid())
            parent.chmod(0o750)
            (parent/"snapshot").symlink_to(parent/"other")
            with self.assertRaises(source.SourceUnavailable): projector.write_snapshot(parent/"snapshot", {}, os.getgid(), owner_uid=os.getuid())


if __name__ == "__main__":
    unittest.main()
