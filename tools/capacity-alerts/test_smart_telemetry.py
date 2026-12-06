"""Проверки доставки используют только локальные снимки и поддельный транспорт."""
import copy
import os
import sys
import types
import unittest
from unittest.mock import patch

from smart_telemetry import CRITICAL, SmartAggregator
from sources.cp_source import smart_record, utc_stamp

if os.name == "nt":
    # В этих тестах Dispatcher работает поверх памяти. POSIX flock нужен
    # реальному AlertEngine только при открытии постоянного файла в Linux.
    with patch.dict(sys.modules, {"fcntl": types.ModuleType("fcntl")}):
        import worker
else:
    import worker


NOW = 1800000000
VER = "0.3.900"


def event(pc, code="LANGAME_CRASH", component="LANGAME"):
    return {"pc": f"PC{pc:02d}", "device": f"{pc:032x}", "id": f"{pc:064x}",
            "code": code, "component": component, "version": VER, "cpu": 0, "ram": 0}


def feed(engine, now, rows):
    engine.observe(now, rows, baseline=False, source_ok=True, cursor={"received": now})


class TelegramAggregatorTests(unittest.TestCase):
    def test_worker_four_devices_one_delivery_and_cleanup(self):
        engine = SmartAggregator(300)
        api = types.SimpleNamespace(messages=[])
        def send(chat, text):
            api.messages.append(text)
            return len(api.messages)
        api.send = send
        d = worker.Dispatcher.__new__(worker.Dispatcher)
        d.config = types.SimpleNamespace(snapshot_file="fixture", source_scope="owner", snapshot_max_age=20,
                                         enable_smart_telemetry_v1=True)
        d.engine, d.trusted_uid, d.api = engine, 0, api
        d.request = lambda: None
        d.delivery = worker.Delivery.__new__(worker.Delivery)
        d.delivery.rows, d.delivery.recipients, d.delivery.path = {}, (11,), "fixture"
        baseline = utc_stamp(NOW-5)
        def cycle(now, rows):
            snapshot = {"schema": 1, "source":"cp_schema13_smart_v1", "source_ok":True, "scope":"owner",
                        "observed_at":now, "input_cursor":engine.cursor, "baseline":not engine.initialized,
                        "cursor":{"baseline_at":baseline, "watermark":utc_stamp(now-5)}, "incidents":rows}
            with patch.object(worker, "read_json", return_value=snapshot), patch.object(worker, "atomic_json"):
                status = d.cycle(now)
            self.assertEqual(status["source"], "OK")
        cycle(NOW, [])
        cycle(NOW+1, [event(i) for i in (8,9,10,11,8)])
        self.assertEqual(api.messages, [])
        cycle(NOW+301, [])
        cycle(NOW+302, [])
        self.assertEqual(len(api.messages), 1)
        self.assertIn("Затронуто: 4 ПК (PC08, PC09, PC10, PC11)", api.messages[0])
        self.assertEqual((len(engine.buckets),len(engine.state["outbox"]),engine.members), (0,0,0))

    def test_critical_immediate_retry_and_restart(self):
        for code in CRITICAL:
            saved=[]
            g=SmartAggregator(save=lambda state:saved.append(copy.deepcopy(state)))
            row=event(8,code,"SERVICE")
            feed(g,NOW,[row,row])
            first,=g.pending(NOW,limit=128)
            restart=SmartAggregator(state=saved[-1])
            repeated,=restart.pending(NOW+1,limit=128)
            self.assertEqual(first.id,repeated.id)
            restart.ack(first.id,NOW+1)
            feed(restart,NOW+2,[dict(row,id="f"*64)])
            self.assertEqual(restart.pending(NOW+2,limit=128),[])

    def test_loss_requires_two_devices_restore_requires_delivered_loss(self):
        g=SmartAggregator(300)
        a,b=[event(i,"CONNECTION_LOST","CLUB_LINK") for i in (8,9)]
        feed(g,NOW,[a,dict(b,code="CONNECTION_RESTORED")])
        self.assertFalse(g.pending(NOW+300,limit=128))
        a,b=[dict(e,id=str(i)*64) for i,e in enumerate((a,b),1)]
        feed(g,NOW+301,[a,b])
        loss,=g.pending(NOW+601,limit=128)
        g.ack(loss.id,NOW+601)
        feed(g,NOW+602,[dict(a,code="CONNECTION_RESTORED")])
        restore,=g.pending(NOW+902,limit=128)
        self.assertIn("CONNECTION_RESTORED",restore.text)

    def test_projection_limits_sensitive_fields(self):
        row={"device_key":"a"*32,"event_id":"b"*32,"pc":"PC08","version":VER,
             "state":"failed","component":"SERVICE","code":"HIGH_CPU_SUSTAINED",
             "observer":"RESOURCE_WATCHDOG","cpu":"812","ram":str(160<<20),"command_line":"PRIVATE"}
        item=smart_record(row,NOW)
        self.assertEqual((item["cpu"],item["ram"]),(812,160<<20))
        self.assertNotIn("PRIVATE",str(item))
        self.assertIsNone(smart_record(dict(row,code="VELIQ_CRASH",boot_noise=True),NOW))
        self.assertIsNone(smart_record(dict(row,observer="UNVERIFIED"),NOW))

    def test_ten_thousand_devices_release_window(self):
        engine = SmartAggregator(window=300)
        for start in range(0, 10000, 256):
            feed(engine, NOW, [event(i) for i in range(start, min(start + 256, 10000))])
        summary, = engine.pending(NOW + 300, limit=128)
        self.assertIn("Затронуто: 10000 ПК", summary.text)
        self.assertLess(len(summary.text), 256)
        engine.ack(summary.id, NOW + 301)
        self.assertEqual((engine.buckets, engine.state["outbox"], engine.members), ({}, {}, 0))
        feed(engine, NOW + 3601, [])
        self.assertFalse(engine.state["seen"])

    def test_old_worker_config(self):
        self.assertFalse(worker.Config((1,), "scope", None, None).enable_smart_telemetry_v1)
        self.assertEqual(worker.Config((1,), "scope", None, None).smart_telemetry_window_seconds,300)


if __name__=="__main__":
    unittest.main()
