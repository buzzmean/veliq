"""Evidence gates and durable notification identity, with no Telegram calls."""
import copy
import importlib.util
import json
from pathlib import Path
import socket
import sys
import tempfile
import unittest

import cp_source as source
from test_sources import NOW, OWNER, row, response

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"engine"))
from alert_engine import AlertEngine


def fault(index=1):
    item=row(index, component="LANGAME",code="LANGAME_CRASH",state="observed")
    item.update(observer="WINDOWS_EVENT_LOG",event_number="1000",record_number="500",operation="APPLICATION_FAULT")
    return item


class FalseAlertTests(unittest.TestCase):
    def test_legacy_812_wer_and_provider_errors_are_audit_only(self):
        for event_id, code in ((1001,"LANGAME_CRASH"),(1000,"LANGAME_CRASH"),(0,"LANGAME_ERROR")):
            item=fault();item.update(event_number=str(event_id),code=code,operation=None)
            self.assertIsNone(source.normalize(item,NOW))
        rows=[]
        for index in range(1,12):
            item=fault(index);item.update(code="LANGAME_ERROR",event_number=None,operation=None)
            rows.append(item)
        producer=source.CPSource(OWNER,socket.gethostname(),lambda sql:response(rows),clock=lambda:NOW)
        batch=producer.poll({"baseline_at":source.utc_stamp(NOW-120),"watermark":source.utc_stamp(NOW-20)})
        self.assertEqual(batch["incidents"],[])
        self.assertEqual(batch["coverage"]["audit_only_rows"],11)
        self.assertEqual(batch["cursor"]["watermark"],source.utc_stamp(NOW-5))

    def test_same_record_11_report_ids_survives_sender_and_engine_restart(self):
        items=[]
        for index in range(1,12):
            item=fault(index);item["incident"]=f"{index+100:032x}"
            items.append(source.normalize(item,NOW))
        self.assertEqual(len({item["id"] for item in items}),1)
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/"state.json"
            with AlertEngine(path) as engine:
                engine.observe(NOW-1,[],baseline=True)
                self.assertEqual(engine.observe(NOW,items).queued,1)
                pending=engine.pending(NOW)
                self.assertEqual(len(pending),1)
                self.assertIn("Отчёт Windows о сбое Langame",pending[0].text)
                self.assertNotIn("SCM_STATE",pending[0].text)
                self.assertIn("WINDOWS_FAULT=APPLICATION_FAULT",pending[0].text)
                engine.ack(pending[0].id,NOW)
            with AlertEngine(path) as engine:
                self.assertEqual(engine.observe(NOW+1,items).queued,0)
                self.assertEqual(engine.pending(NOW+1),[])
                next_record=fault(20);next_record["record_number"]="501"
                self.assertEqual(engine.observe(NOW+2,[source.normalize(next_record,NOW)]).queued,1)

    def test_record_reuse_time_and_device_separate_real_incidents(self):
        first=fault();a=source.normalize(first,NOW)["id"]
        for change in ({"record_number":"501"},{"at":source.utc_stamp(NOW-29),"last_at":source.utc_stamp(NOW-29)}, {"device_key":"d"*32}):
            item=dict(first,**change)
            self.assertNotEqual(source.normalize(item,NOW)["id"],a)

    def test_fake_scm_state_and_normal_stop_do_not_trigger(self):
        item=fault();item.update(observer="SCM_QUERY",code="SCM_NOT_RUNNING",state="failed",native_code=0)
        self.assertIsNone(source.normalize(item,NOW))
        item["native_code"]=1067
        normalized=source.normalize(item,NOW)
        self.assertIn({"kind":"SCM_STATE","value":"SCM_NOT_RUNNING"}, normalized["evidence"])
        self.assertFalse(any(fact["kind"]=="WINDOWS_FAULT" for fact in normalized["evidence"]))

    def test_real_passive_loss_still_immediate_without_recovery(self):
        with tempfile.TemporaryDirectory() as temp:
            with AlertEngine(Path(temp)/"state.json") as engine:
                engine.observe(NOW-1,[],baseline=True)
                self.assertEqual(engine.observe(NOW,[source.normalize(row(),NOW)]).queued,1)
                self.assertIn("Разрыв наблюдавшегося",engine.pending(NOW)[0].text)
                self.assertEqual(source.normalize(row(),NOW)["cause_verdict"],"UNKNOWN")


if __name__=="__main__":unittest.main()
