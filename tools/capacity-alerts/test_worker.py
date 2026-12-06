import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import worker
from engine.alert_engine import AlertEngine, Incident
from push_transport import PushError
from sources.cp_source import normalize, utc_stamp


class API:
    def __init__(self, fail=False):
        self.sent = []
        self.fail = fail

    def send(self, chat, text):
        if self.fail:
            raise PushError("TELEGRAM_UNAVAILABLE")
        self.sent.append((chat, text))
        return len(self.sent)


class WorkerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.state = self.root / "state"
        self.state.mkdir(mode=0o700)
        self.snapshot = self.root / "snapshot.json"
        self.now = time.time()
        self.scope = "a" * 64
        self.config = worker.Config((12345,), self.scope, self.state, self.snapshot)
        self.cursor = {"baseline_at": utc_stamp(self.now - 10), "watermark": utc_stamp(self.now - 10)}
        self.engine = AlertEngine(self.state / "state.json", identity=self.scope)
        self.engine.observe(self.now - 9, [], cursor=self.cursor, baseline=True)
        self.api = API()

    def tearDown(self):
        self.engine.close()
        self.temporary.cleanup()

    def incident(self, recovered=False):
        return {"id": "device-1:incident-1", "device_label": "PC13", "version": "0.3.790",
                "component": "CLUB_LINK", "code": "CONNECTION_RESTORED" if recovered else "CONNECTION_LOST",
                "native_code": None, "first_seen": self.now - 2, "last_seen": self.now,
                "repeat_count": 1, "recovered": recovered, "category": "CLUB_CONNECTIVITY",
                "cause_verdict": "UNKNOWN", "evidence": [{"kind": "EVENT_SOURCE", "value": "PASSIVE_TCP_TABLE"}]}

    def page(self, incidents=None, *, input_cursor=None, cursor=None, **updates):
        value = {"schema": 1, "source": "cp_schema13_langame", "source_ok": True,
                 "scope": self.scope, "observed_at": self.now, "baseline": False,
                 "input_cursor": self.cursor if input_cursor is None else input_cursor,
                 "cursor": cursor or {"baseline_at": self.cursor["baseline_at"], "watermark": utc_stamp(self.now - 1)},
                 "incidents": [self.incident()] if incidents is None else incidents}
        value.update(updates)
        self.snapshot.write_text(json.dumps(value), encoding="utf-8")
        self.snapshot.chmod(0o640)
        return value

    def dispatcher(self):
        return worker.Dispatcher(self.config, self.engine, self.api, trusted_uid=os.geteuid())

    def test_loss_is_sent_before_any_langame_recovery(self):
        page = self.page()
        result = self.dispatcher().cycle(self.now)
        self.assertEqual(1, result["sent"])
        self.assertEqual(page["cursor"], self.engine.cursor)
        self.assertEqual(0, len(self.engine.pending()))
        self.assertEqual(12345, self.api.sent[0][0])
        self.assertIn("CONNECTION_LOST", self.api.sent[0][1])
        self.assertIn("не установлена", self.api.sent[0][1])
        self.assertNotIn("CONNECTION_RESTORED", self.api.sent[0][1])

    def test_actual_cp_projection_reaches_private_report_with_pc_alias(self):
        at = self.now - 2
        row = {"device_key": "b" * 32, "event_id": "a" * 32,
               "received_at": utc_stamp(self.now - 1), "pc": "PC13", "version": "0.3.791",
               "incident": "c" * 32, "component": "CLUB_LINK", "observer": "PASSIVE_TCP_TABLE",
               "code": "CONNECTION_LOST", "state": "failed", "at": utc_stamp(at),
               "occurrences": None, "last_at": None, "native_code": None, "event_number": None,
               "process_verified": True, "pid": "2000", "birth": "134400000000000000",
               "app": "langameservice.exe", "context": [],
               "club_link": {"kind": "LANGAME", "link_id": "c" * 32, "peer_id": "e" * 32,
                             "protocol": "TCP4", "event": "CONNECTION_LOST", "previous": "ESTABLISHED",
                             "current": "ABSENT", "last_established_at": utc_stamp(at - 1)}}
        self.page([normalize(row, self.now)])
        result = self.dispatcher().cycle(self.now)
        self.assertEqual(1, result["sent"])
        self.assertIn("PC13 [bbbbbb]", self.api.sent[0][1])
        self.assertIn("CONNECTION_LOST", self.api.sent[0][1])
        self.assertNotIn("e" * 32, self.api.sent[0][1])

    def test_unsafe_primary_batch_cannot_silently_advance_cursor(self):
        self.page(skipped_unsafe=1)
        result = self.dispatcher().cycle(self.now)
        self.assertEqual("SOURCE_RECORD_UNSAFE", result["source"])
        self.assertEqual(self.cursor, self.engine.cursor)
        self.assertEqual([], self.api.sent)

    def test_cached_snapshot_never_rolls_cursor_back(self):
        self.page()
        dispatch = self.dispatcher()
        dispatch.cycle(self.now)
        advanced = self.engine.cursor
        result = dispatch.cycle(self.now + 1)
        self.assertEqual("WAITING_FOR_NEXT_PAGE", result["source"])
        self.assertEqual(advanced, self.engine.cursor)
        self.assertEqual(1, len(self.api.sent))

    def test_telegram_failure_keeps_durable_outbox_for_restart(self):
        self.page()
        dispatch = self.dispatcher()
        self.api.fail = True
        with self.assertRaises(PushError):
            dispatch.cycle(self.now)
        self.assertEqual(1, len(self.engine.pending()))
        advanced = self.engine.cursor
        self.engine.close()
        self.engine = AlertEngine(self.state / "state.json", identity=self.scope)
        self.api.fail = False
        result = self.dispatcher().cycle(self.now + 1)
        self.assertEqual(1, result["sent"])
        self.assertEqual(advanced, self.engine.cursor)
        self.assertEqual(0, len(self.engine.pending()))

    def test_confirmed_recipient_is_not_resent_after_crash_before_ack(self):
        self.engine.observe(self.now, [self.incident()], cursor=self.cursor)
        alert = self.engine.pending()[0]
        delivery = worker.Delivery(self.state / "delivery.json", self.config.allowed_chats)
        delivery.send(alert, self.api)
        self.assertEqual(1, len(self.api.sent))
        self.engine.close()
        self.engine = AlertEngine(self.state / "state.json", identity=self.scope)
        self.dispatcher().cycle(self.now + 1)
        self.assertEqual(1, len(self.api.sent))
        self.assertEqual(0, len(self.engine.pending()))

    def test_foreign_source_scope_does_not_queue_or_send(self):
        self.page(scope="b" * 64)
        result = self.dispatcher().cycle(self.now)
        self.assertEqual("SOURCE_SCOPE_OR_SCHEMA", result["source"])
        self.assertEqual([], self.api.sent)
        self.assertEqual(self.cursor, self.engine.cursor)

    def test_stale_source_is_not_a_pc_down_event(self):
        self.page(observed_at=self.now - 30)
        result = self.dispatcher().cycle(self.now)
        self.assertEqual("SOURCE_STALE", result["source"])
        self.assertEqual([], self.api.sent)

    def test_missing_snapshot_does_not_block_already_queued_report(self):
        self.engine.observe(self.now, [self.incident()], cursor=self.cursor)
        result = self.dispatcher().cycle(self.now)
        self.assertEqual("INPUT_UNAVAILABLE", result["source"])
        self.assertEqual(1, result["sent"])

    def test_scope_binding_refuses_changed_private_recipient(self):
        # Binding must happen before adopting a previous outbox.
        other = self.root / "empty-state"
        other.mkdir(mode=0o700)
        config = worker.Config((12345,), self.scope, other, self.snapshot)
        worker.bind_scope(config, 123456)
        worker.bind_scope(config, 123456)
        with self.assertRaisesRegex(worker.WorkerError, "RECIPIENT_SCOPE_CHANGED"):
            worker.bind_scope(worker.Config((67890,), self.scope, other, self.snapshot), 123456)

    def test_unbound_old_outbox_is_not_adopted(self):
        with self.assertRaisesRegex(worker.WorkerError, "UNBOUND_PREVIOUS_STATE"):
            worker.bind_scope(self.config, 123456)

    def test_cursor_symlink_is_not_followed(self):
        target = self.root / "target.json"
        target.write_text('{"private":"unchanged"}')
        self.config.request_file.symlink_to(target)
        with self.assertRaises(worker.WorkerError):
            self.dispatcher().request()
        self.assertEqual('{"private":"unchanged"}', target.read_text())

    def test_config_enforces_private_acl_and_separate_root_snapshot(self):
        path = self.root / "config.json"
        value = {"schema": 1, "expected_username": "veliq_capacity_bot", "allowed_users": [12345],
                 "allowed_chats": [12345], "source_scope": self.scope,
                 "state_directory": str(self.state), "snapshot_file": str(self.snapshot), "snapshot_max_age": 20}
        path.write_text(json.dumps(value))
        path.chmod(0o640)
        config = worker.load_config(path, trusted_uid=os.geteuid())
        self.assertEqual((12345,), config.allowed_chats)
        value["allowed_chats"] = [-12345]
        path.write_text(json.dumps(value))
        with self.assertRaises(worker.WorkerError):
            worker.load_config(path, trusted_uid=os.geteuid())

    def test_local_unit_precheck_does_not_call_telegram(self):
        with patch.object(worker, "load_config", return_value=self.config), \
                patch.object(worker, "load_credential", return_value="dummy-fixture"), \
                patch.object(worker.signal, "signal"), \
                patch.object(worker, "PushClient", side_effect=AssertionError("NETWORK_IN_LOCAL_PRECHECK")):
            self.assertEqual(0, worker.main(["--config", str(self.root / "config"), "--check-local"]))

    def test_explicit_test_request_uses_running_worker_and_no_fake_incident(self):
        empty = self.root / "signal-state"
        empty.mkdir(mode=0o700)
        config = worker.Config((12345,), self.scope, empty, self.snapshot)
        stop, requested = threading.Event(), threading.Event()
        requested.set()
        class Client(API):
            def preflight(self):
                return 42
            def send(self, chat, text):
                result = super().send(chat, text)
                stop.set()
                return result
        api = Client()
        self.assertEqual(0, worker.run(config, api, stop, test_requested=requested))
        self.assertEqual(1, len(api.sent))
        self.assertIn("контрольное сообщение", api.sent[0][1])
        self.assertIn("обрыв сети не создавался", api.sent[0][1])
        self.assertNotIn("CONNECTION_LOST", api.sent[0][1])


class RetryTests(unittest.TestCase):
    def test_preflight_429_waits_retry_after_and_then_recovers(self):
        class Stop:
            def __init__(self):
                self.waits = []
            def is_set(self):
                return False
            def wait(self, value):
                self.waits.append(value)
        class Client:
            def __init__(self):
                self.calls = 0
            def preflight(self):
                self.calls += 1
                if self.calls == 1:
                    raise PushError("RATE_LIMIT", retry_after=17)
                return 42
        stop, api = Stop(), Client()
        self.assertEqual(42, worker.preflight_with_retry(api, stop))
        self.assertEqual([17], stop.waits)
        self.assertEqual(2, api.calls)

    def test_fatal_preflight_is_not_retried(self):
        class Client:
            def preflight(self):
                raise PushError("WRONG_BOT", fatal=True)
        with self.assertRaises(PushError):
            worker.preflight_with_retry(Client(), threading.Event())


if __name__ == "__main__":
    unittest.main()
