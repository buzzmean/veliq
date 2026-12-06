import dataclasses
import importlib.util
import json
import os
import pathlib
import tempfile
import unittest
from unittest import mock

from alert_engine import AlertEngine, EngineError, Incident, facts

NOW = 1795680000


def event(identity="incident-a", **changes):
    base = Incident(id=identity, device_label="PC13", version="0.3.790", component="CLUB_LINK",
                    code="CONNECTION_LOST", native_code=None, first_seen=NOW - 20,
                    last_seen=NOW, repeat_count=1, category="CLUB_CONNECTIVITY")
    return dataclasses.replace(base, **changes)


class EngineCases(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.temp.name)
        self.path = self.root / "state.json"
        self.opened = []

    def tearDown(self):
        for engine in self.opened:
            engine.close()
        self.temp.cleanup()

    def engine(self, *, baseline=True, **options):
        engine = AlertEngine(self.path, **options)
        self.opened.append(engine)
        if baseline and not engine.initialized:
            engine.observe(NOW, [], baseline=True, cursor={"watermark": 0})
        return engine

    def test_first_start_seeds4096_without_backfill(self):
        engine = self.engine(baseline=False)
        rows = [event("old-" + str(i)) for i in range(4096)]
        result = engine.observe(NOW, rows, baseline=True, cursor={"watermark": "initial"})
        self.assertTrue(result.baseline)
        self.assertEqual(result.processed, 4096)
        self.assertEqual(engine.pending(), [])
        engine.observe(NOW + 1, rows, cursor={"watermark": "next"})
        self.assertEqual(engine.pending(), [])

    def test_failed_source_never_establishes_baseline_or_creates_pc_outage(self):
        engine = self.engine(baseline=False)
        engine.observe(NOW, [event()], source_ok=False, cursor={"watermark": 99})
        self.assertFalse(engine.initialized)
        self.assertIsNone(engine.cursor)
        self.assertEqual(engine.pending(), [])
        engine.observe(NOW + 1, [], cursor={"watermark": 100})
        self.assertTrue(engine.initialized)

    def test_new_failure_is_queued_before_any_recovery(self):
        engine = self.engine()
        result = engine.observe(NOW + 1, [event()], cursor={"watermark": 1})
        self.assertEqual(result.queued, 1)
        alert = engine.pending()[0]
        self.assertIn("Разрыв наблюдавшегося соединения LANGAME", alert.text)
        self.assertIn("PC13", alert.text)
        self.assertIn("Причина: не установлена", alert.text)

    def test_repeat_id_and_count_never_resend_even_after_ack_restart(self):
        engine = self.engine()
        engine.observe(NOW + 1, [event()])
        alert = engine.pending()[0]
        self.assertTrue(engine.ack(alert.id, NOW + 2))
        engine.close()
        engine = self.engine()
        engine.observe(NOW + 3, [event(repeat_count=2500, last_seen=NOW + 3)])
        self.assertEqual(engine.pending(), [])

    def test_recovery_once_and_distinct_from_failure(self):
        engine = self.engine()
        engine.observe(NOW + 1, [event(), event(recovered=True, code="CONNECTION_RESTORED")])
        queued = engine.pending()
        self.assertEqual(len(queued), 2)
        self.assertNotEqual(queued[0].id, queued[1].id)
        self.assertIn("TCP-соединение LANGAME снова установлено", queued[1].text)
        engine.observe(NOW + 2, [event(recovered=True, repeat_count=10)])
        self.assertEqual(len(engine.pending()), 2)

    def test_recovery_without_failure_does_not_fabricate_error(self):
        engine = self.engine()
        engine.observe(NOW + 1, [event(recovered=True)])
        self.assertEqual(len(engine.pending()), 1)
        self.assertIn("TCP-соединение LANGAME снова установлено", engine.pending()[0].text)
        engine.observe(NOW + 2, [event()])
        self.assertIn("Отложенный отчёт", engine.pending()[1].text)
        self.assertIn("восстановление уже зафиксировано", engine.pending()[1].text)

    def test_delayed_upload_is_not_lost_by_client_timestamp_cutoff(self):
        engine = self.engine()
        engine.observe(NOW + 1, [event(first_seen=NOW - 86400, last_seen=NOW - 86300)])
        self.assertEqual(len(engine.pending()), 1)

    def test_missing_source_later_keeps_pending_cursor_and_dedupe(self):
        engine = self.engine()
        engine.observe(NOW + 1, [event()], cursor={"watermark": 1})
        before = engine.pending()
        engine.observe(NOW + 2, [], source_ok=False, cursor={"watermark": 999})
        self.assertEqual(before, engine.pending())
        self.assertEqual(engine.cursor, {"watermark": 1})

    def test_outbox_survives_crash_before_send(self):
        engine = self.engine()
        engine.observe(NOW + 1, [event()], cursor={"watermark": 1})
        queued = engine.pending()
        engine.close()
        restored = self.engine()
        self.assertEqual(restored.pending(), queued)
        self.assertEqual(restored.cursor, {"watermark": 1})

    def test_crash_after_send_before_ack_is_explicit_atleastonce(self):
        engine = self.engine()
        engine.observe(NOW + 1, [event()])
        telegram_delivered_id = engine.pending()[0].id
        engine.close()  # Delivery happened externally; no durable ACK yet.
        restored = self.engine()
        self.assertEqual(restored.pending()[0].id, telegram_delivered_id)
        restored.ack(telegram_delivered_id, NOW + 2)
        restored.close()
        self.assertEqual(self.engine().pending(), [])

    def test_ack_unknown_is_noop(self):
        engine = self.engine()
        engine.observe(NOW + 1, [event()])
        before = self.path.read_bytes()
        self.assertFalse(engine.ack("unknown", NOW + 3))
        self.assertEqual(self.path.read_bytes(), before)

    def test_queue_backpressure_holds_cursor_and_drains_large_batch_without_loss(self):
        engine = self.engine(max_outbox=1)
        rows = [event("batch-" + str(i)) for i in range(3)]
        messages = []
        for index in range(3):
            result = engine.observe(NOW + index + 1, rows, cursor={"watermark": 3})
            self.assertEqual(result.queued, 1)
            self.assertEqual(result.backpressure, index != 2)
            self.assertEqual(engine.cursor, {"watermark": 0 if index != 2 else 3})
            alert = engine.pending()[0]
            messages.append(alert.id)
            engine.ack(alert.id)
        self.assertEqual(len(set(messages)), 3)

    def test_duplicate_entries_in_batch_queue_once(self):
        engine = self.engine()
        engine.observe(NOW + 1, [event(), event(), event(repeat_count=9)])
        self.assertEqual(len(engine.pending()), 1)

    def test_atomic_state_replace_failure_never_advances_cursor(self):
        engine = self.engine()
        with mock.patch("alert_engine.os.replace", side_effect=OSError("secret path")):
            with self.assertRaisesRegex(EngineError, "STATE_WRITE_FAILED"):
                engine.observe(NOW + 1, [event()], cursor={"watermark": 1})
        with self.assertRaisesRegex(EngineError, "STATE_RELOAD_REQUIRED"):
            engine.pending()
        engine.close()
        restored = self.engine()
        self.assertEqual(restored.cursor, {"watermark": 0})
        self.assertEqual(restored.pending(), [])

    def test_failed_ack_replays_durable_pending_after_restart(self):
        engine = self.engine()
        engine.observe(NOW + 1, [event()])
        sent = engine.pending()[0]
        with mock.patch("alert_engine.os.replace", side_effect=OSError("no disk")):
            with self.assertRaisesRegex(EngineError, "STATE_WRITE_FAILED"):
                engine.ack(sent.id, NOW + 2)
        engine.close()
        self.assertEqual(self.engine().pending()[0], sent)

    def test_failure_after_replace_forces_reload_of_atomic_new_state(self):
        engine = self.engine()
        real = os.fsync
        calls = []
        def fsync(fd):
            calls.append(fd)
            if len(calls) == 2:
                raise OSError("directory fsync")
            return real(fd)
        with mock.patch("alert_engine.os.fsync", side_effect=fsync):
            with self.assertRaisesRegex(EngineError, "STATE_WRITE_FAILED"):
                engine.observe(NOW + 1, [event()], cursor={"watermark": 1})
        engine.close()
        restored = self.engine()
        self.assertEqual(restored.cursor, {"watermark": 1})
        self.assertEqual(len(restored.pending()), 1)

    def test_corrupt_state_refuses_restart_without_silently_resetting_dedupe(self):
        engine = self.engine()
        engine.close()
        self.path.write_text("broken")
        self.path.chmod(0o600)
        with self.assertRaisesRegex(EngineError, "STATE_INVALID"):
            self.engine(baseline=False)

    def test_single_process_lease_and_safe_release(self):
        engine = self.engine()
        with self.assertRaisesRegex(EngineError, "ALREADY_RUNNING"):
            self.engine(baseline=False)
        engine.close()
        self.engine(baseline=False)

    def test_state_permissions_and_symlink_hardlink_rejected(self):
        engine = self.engine()
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        engine.close()
        self.path.chmod(0o644)
        with self.assertRaisesRegex(EngineError, "STATE_FILE_PERMISSIONS"):
            self.engine(baseline=False)
        self.path.chmod(0o600)
        hard = self.root / "hard"
        os.link(self.path, hard)
        with self.assertRaisesRegex(EngineError, "STATE_FILE_PERMISSIONS"):
            self.engine(baseline=False)
        hard.unlink()
        target = self.root / "target"
        self.path.rename(target)
        self.path.symlink_to(target)
        with self.assertRaisesRegex(EngineError, "STATE_UNAVAILABLE"):
            self.engine(baseline=False)

    def test_unknown_ids_are_not_evicted_when_dedupe_capacity_reached(self):
        engine = self.engine(max_incidents=1)
        engine.observe(NOW + 1, [event()])
        with self.assertRaisesRegex(EngineError, "DEDUPE_LIMIT"):
            engine.observe(NOW + 2, [event("other")])
        engine.observe(NOW + 3, [event()])
        self.assertEqual(len(engine.pending()), 1)

    def test_no_blame_inferred_from_scm_passive_tcp_or_direct_probe(self):
        engine = self.engine()
        evidence = [{"kind": "SCM_STATE", "value": "LANGAME_CRASH"},
                    {"kind": "DIRECT_PROBE", "value": "FAILED"},
                    {"kind": "EVENT_SOURCE", "value": "PASSIVE_TCP_TABLE"},
                    {"kind": "TCP_STATE", "value": "ABSENT"},
                    {"kind": "OWNER_VERIFIED", "value": True}]
        engine.observe(NOW + 1, [event(cause_verdict="VELIQ_CONFIRMED", evidence=evidence)])
        text = engine.pending()[0].text
        self.assertIn("Причина: не установлена", text)
        self.assertIn("EVENT_SOURCE=PASSIVE_TCP_TABLE", text)
        self.assertIn("OWNER_VERIFIED=1", text)
        self.assertNotIn("влияние VELIQ подтверждено", text)

    def test_future_confirmed_cause_requires_exact_audited_proof_marker(self):
        engine = self.engine()
        engine.observe(NOW + 1, [event(cause_verdict="VELIQ_CONFIRMED", evidence=[
            {"kind": "CAUSAL_PROOF", "value": "VELIQ_SAME_FLOW_ACTION"}])])
        self.assertIn("влияние VELIQ подтверждено", engine.pending()[0].text)

    def test_pii_paths_addresses_and_account_ids_never_render(self):
        engine = self.engine()
        unsafe = "alice@example.com C:\\Users\\alice https://private/token account=123"
        engine.observe(NOW + 1, [event(unsafe, device_label=unsafe, version=unsafe, component=unsafe,
                                       code=unsafe, native_code=unsafe, evidence=[
                                           {"kind": "PRIVATE_URL", "value": unsafe},
                                           {"kind": "NATIVE_CODE", "value": unsafe}])])
        text = engine.pending()[0].text
        self.assertNotIn("alice", text)
        self.assertNotIn("private", text)
        self.assertNotIn("123", text)
        self.assertNotIn("@", text)
        self.assertNotIn(unsafe, self.path.read_text())

    def test_msk_time_and_safe_codes_are_preserved(self):
        engine = self.engine()
        engine.observe(NOW + 1, [event(native_code=10054, evidence=[{"kind": "WINDOWS_EVENT_ID", "value": 7031}])])
        text = engine.pending()[0].text
        self.assertIn("МСК", text)
        self.assertIn("Нативный код: 10054", text)
        self.assertIn("WINDOWS_EVENT_ID=7031", text)

    def test_cursor_is_copied_and_committed_with_queued_alert(self):
        engine = self.engine()
        cursor = {"watermark": {"time": "2026-11-26T12:00:00Z", "anchor": ["a", "b"]}}
        engine.observe(NOW + 1, [event()], cursor=cursor)
        cursor["watermark"]["anchor"].append("mutated")
        self.assertEqual(engine.cursor["watermark"]["anchor"], ["a", "b"])
        engine.close()
        self.assertEqual(self.engine().cursor["watermark"]["anchor"], ["a", "b"])

    def test_repeated_baseline_cannot_silently_suppress_new_incidents(self):
        engine = self.engine()
        with self.assertRaisesRegex(EngineError, "BASELINE_ALREADY_INITIALIZED"):
            engine.observe(NOW + 1, [event()], baseline=True)

    def test_non_langame_incident_categories_rejected(self):
        engine = self.engine()
        for category in ("STORAGE_ISCSI", "SERVER_HEALTH", "PROXY", "CAPACITY"):
            with self.assertRaises(EngineError):
                engine.observe(NOW + 1, [event(category=category)])
        self.assertEqual(engine.pending(), [])

    def test_invalid_times_counts_and_oversized_batch_are_explicit(self):
        engine = self.engine()
        for changes in ({"first_seen": float("nan")}, {"last_seen": NOW - 99},
                        {"repeat_count": True}, {"repeat_count": 0}):
            with self.assertRaises(EngineError):
                engine.observe(NOW + 1, [event(**changes)])
        with self.assertRaisesRegex(EngineError, "BATCH_LIMIT"):
            engine.observe(NOW + 1, (event(str(i)) for i in range(8193)))

    def test_evidence_is_finite_bounded_code_projection(self):
        self.assertEqual(facts([{"kind": "NATIVE_CODE", "value": True},
                                {"kind": "NATIVE_CODE", "value": -1},
                                {"kind": "OWNER_VERIFIED", "value": 1},
                                {"kind": "EVENT_SOURCE", "value": "secret"}]), ())

    def test_context_contains_only_recent_bounded_coded_metadata_and_msk(self):
        engine = self.engine()
        context = [{"at": NOW - index, "component": "windows", "observer": "WINDOWS_EVENT_LOG",
                    "state": "observed", "code": "LANGAME_CRASH", "native_code": 1067} for index in range(12)]
        engine.observe(NOW + 1, [event(context=context)])
        text = engine.pending()[0].text
        self.assertIn("Последние события (коды):", text)
        self.assertEqual(text.count("native=1067"), 8)
        self.assertIn("windows / WINDOWS_EVENT_LOG", text)
        self.assertIn("МСК", text)
        self.assertIn("Причина: не установлена", text)

    def test_context_rejects_paths_executables_urls_foreign_fields_and_old_rows(self):
        engine = self.engine()
        good = {"at": NOW, "component": "windows", "observer": "SCM_QUERY",
                "state": "observed", "code": "SCM_NOT_RUNNING", "native_code": 1067}
        context = [good | {"at": NOW - 3600}, good | {"exe": "secret.exe"},
                   good | {"code": "secret.exe"}, good | {"component": "alice@example.com"},
                   good | {"observer": "https://private.example/token"}]
        engine.observe(NOW + 1, [event(context=context)])
        text = engine.pending()[0].text
        self.assertNotIn("secret.exe", text)
        self.assertNotIn("alice", text)
        self.assertNotIn("private", text)
        self.assertEqual(text.count("native=1067"), 1)

    def test_long_coded_context_is_bounded_without_losing_failure_report(self):
        engine = self.engine()
        context = [{"at": NOW - i, "component": "C" * 64, "observer": "O" * 64,
                    "code": "E" * 64, "native_code": "N" * 64, "state": ["invalid"]} for i in range(8)]
        engine.observe(NOW + 1, [event(context=context, component="C" * 64, code="E" * 64,
                                       native_code="N" * 64)])
        self.assertEqual(len(engine.pending()), 1)
        self.assertLessEqual(len(engine.pending()[0].text), 3500)

    def test_actual_source_normalized_pc_alias_retains_safe_hash_suffix(self):
        source_path = pathlib.Path(__file__).resolve().parents[1] / "sources" / "cp_source.py"
        spec = importlib.util.spec_from_file_location("engine_source_integration", source_path)
        source = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(source)
        raw = {"device_key": "abcdef" + "0" * 26, "event_id": "b" * 32,
               "incident": "c" * 32, "component": "LANGAME", "code": "SCM_NOT_RUNNING",
               "state": "failed", "observer": "SCM_QUERY", "at": source.utc_stamp(NOW),
               "pc": "PC13", "version": "0.3.790", "native_code": 1067}
        normalized = source.normalize(raw, NOW)
        self.assertEqual(normalized["device_label"], "PC13-abcdef")
        engine = self.engine()
        engine.observe(NOW + 1, [normalized])
        text = engine.pending()[0].text
        self.assertIn("ПК: PC13 [abcdef]", text)
        self.assertNotIn("имя ПК не подтверждено", text)

    def test_only_source_pc_suffix_and_device_fallback_are_accepted(self):
        from alert_engine import device_text
        self.assertEqual(device_text("DEVICE-abcdef"), "имя ПК не подтверждено [abcdef]")
        self.assertEqual(device_text("ПК13-ABCDEF"), "ПК13 [abcdef]")
        for value in ("PC13-alice", "PC13-abcdef@alice.com", "PC13-abcdef\nPC14",
                      "PC13-abcdef/secret", "PC1234-abcdef", "PC13-abcdef0"):
            self.assertEqual(device_text(value), "имя ПК не подтверждено")

    def test_last_context_repeat_time_keeps_original_time_and_count(self):
        engine = self.engine()
        context = [{"at": NOW, "first_at": NOW - 3600, "repeat_count": 7,
                    "component": "CAPTURE", "observer": "CAPTURE_BACKEND", "state": "failed",
                    "code": "CAPTURE_FAILED", "native_code": 5}]
        engine.observe(NOW + 1, [event(context=context)])
        text = engine.pending()[0].text
        self.assertIn("×7 (первое:", text)
        self.assertIn("CAPTURE_FAILED", text)
        self.assertIn("Причина: не установлена", text)

    def test_malformed_repeat_context_is_omitted_without_dropping_incident(self):
        engine = self.engine()
        template = {"at": NOW, "component": "CAPTURE", "observer": "CAPTURE_BACKEND",
                    "state": "failed", "code": "CAPTURE_FAILED", "native_code": 5}
        context = [template | {"first_at": NOW - 1, "repeat_count": True},
                   template | {"first_at": NOW + 1, "repeat_count": 2},
                   template | {"repeat_count": 2}]
        engine.observe(NOW + 1, [event(context=context)])
        self.assertEqual(len(engine.pending()), 1)
        self.assertNotIn("Последние события", engine.pending()[0].text)


if __name__ == "__main__":
    unittest.main()
