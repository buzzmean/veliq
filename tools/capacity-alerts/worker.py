#!/usr/bin/env python3
"""Push-only доставка журнала PC→LANGAME; не управляет ПК и не опрашивает Telegram."""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import sys
import tempfile
import threading
import time

# Isolated Python does not add the script directory to the import search path.
# The installed directory is root-owned and is never writable by the worker.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from credentials import load_credential, private_read
from engine.alert_engine import AlertEngine, EngineError
from push_transport import PushClient, PushError
from sources.cp_source import SourceUnavailable, validate_cursor

MAX_JSON = 2 * 1024 * 1024
TEST_MESSAGE = ("Проверка уведомлений PC → LANGAME.\n"
                "Канал отправки отчётов работает. Это контрольное сообщение; "
                "обрыв сети не создавался. Для отправки не требуется восстановление LANGAME.")


class WorkerError(Exception):
    """Только фиксированный локальный код, без данных конфигурации или исключения."""


def encoded(value):
    try:
        return json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True,
                          separators=(",", ":")).encode("ascii")
    except (TypeError, ValueError, OverflowError):
        raise WorkerError("JSON_INVALID") from None


def read_json(path, limit, *, trusted_uid=0, group_read=False):
    try:
        raw = private_read(path, limit, trusted_uid=trusted_uid, allow_group_read=group_read)
        return json.loads(raw)
    except (PushError, OSError, ValueError, TypeError):
        raise WorkerError("INPUT_UNAVAILABLE") from None


def private_directory(path):
    try:
        path = Path(path)
        info = path.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or path.resolve() != path):
            raise WorkerError("STATE_DIRECTORY_PROTECTION")
        return path
    except OSError:
        raise WorkerError("STATE_DIRECTORY_UNAVAILABLE") from None


def atomic_json(path, value):
    path = Path(path)
    private_directory(path.parent)
    temporary = None
    try:
        if path.exists() or path.is_symlink():
            info = path.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077 or info.st_nlink != 1):
                raise WorkerError("STATE_FILE_PROTECTION")
        fd, temporary = tempfile.mkstemp(prefix=".incident-", dir=path.parent)
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded(value) + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        temporary = None
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except WorkerError:
        raise
    except OSError:
        raise WorkerError("STATE_WRITE_FAILED") from None
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass


@dataclasses.dataclass(frozen=True)
class Config:
    allowed_chats: tuple[int, ...]
    source_scope: str
    state_directory: Path
    snapshot_file: Path
    snapshot_max_age: int = 20
    enable_smart_telemetry_v1: bool = False
    smart_telemetry_window_seconds: int = 300

    @property
    def request_file(self):
        return self.state_directory / "request.json"


def load_config(path, *, trusted_uid=0):
    value = read_json(path, 16384, trusted_uid=trusted_uid, group_read=True)
    smart = value.pop("enable_smart_telemetry_v1", False) if isinstance(value, dict) else False
    window = value.pop("smart_telemetry_window_seconds", 300) if isinstance(value, dict) else 300
    if type(smart) is not bool or type(window) is not int or not 1 <= window <= 3600:
        raise WorkerError("CONFIG_INVALID")
    required = {"schema", "expected_username", "allowed_users", "allowed_chats", "source_scope",
                "state_directory", "snapshot_file", "snapshot_max_age"}
    try:
        if (not isinstance(value, dict) or set(value) != required
                or type(value["schema"]) is not int or value["schema"] != 1
                or value["expected_username"] != "veliq_capacity_bot"):
            raise ValueError()
        users, chats = value["allowed_users"], value["allowed_chats"]
        for ids in (users, chats):
            if (not isinstance(ids, list) or not 1 <= len(ids) <= 16
                    or any(type(v) is not int or not 0 < v < 2**63 for v in ids)
                    or len(set(ids)) != len(ids)):
                raise ValueError()
        if set(users) != set(chats):
            raise ValueError()
        scope = value["source_scope"]
        if not isinstance(scope, str) or not re.fullmatch(r"[0-9a-f]{64}", scope):
            raise ValueError()
        paths = []
        for name in ("state_directory", "snapshot_file"):
            raw = value[name]
            if not isinstance(raw, str) or len(raw) > 512:
                raise ValueError()
            target = Path(raw)
            if not target.is_absolute() or ".." in target.parts or target.resolve() != target:
                raise ValueError()
            paths.append(target)
        if paths[0] == paths[1] or paths[0] in paths[1].parents:
            raise ValueError()
        age = value["snapshot_max_age"]
        if type(age) is not int or not 10 <= age <= 60:
            raise ValueError()
        return Config(tuple(chats), scope, paths[0], paths[1], age, smart, window)
    except (KeyError, ValueError, TypeError, AttributeError, OSError):
        raise WorkerError("CONFIG_INVALID") from None


def bind_scope(config, bot_id):
    private_directory(config.state_directory)
    path = config.state_directory / "binding.json"
    binding = {"schema": 1, "bot_id": bot_id, "source_scope": config.source_scope,
               "recipients_sha256": hashlib.sha256(encoded(config.allowed_chats)).hexdigest()}
    if path.exists() or path.is_symlink():
        if read_json(path, 4096, trusted_uid=os.geteuid()) != binding:
            raise WorkerError("RECIPIENT_SCOPE_CHANGED")
    else:
        if any((config.state_directory / name).exists() for name in ("state.json", "delivery.json", "smart-state.json", "smart-delivery.json")):
            raise WorkerError("UNBOUND_PREVIOUS_STATE")
        atomic_json(path, binding)


class Delivery:
    """Отдельные подтверждения получателей не теряются при повторном старте."""
    def __init__(self, path, recipients):
        self.path, self.recipients = Path(path), tuple(recipients)
        try:
            self.rows = read_json(self.path, 512 * 1024, trusted_uid=os.geteuid())
        except WorkerError:
            if self.path.exists() or self.path.is_symlink():
                raise
            self.rows = {}
        if not isinstance(self.rows, dict) or len(self.rows) > 1024:
            raise WorkerError("DELIVERY_STATE_INVALID")
        for key, row in self.rows.items():
            if (not isinstance(key, str) or not re.fullmatch(r"[0-9a-f]{64}", key)
                    or not isinstance(row, dict) or len(row) > len(self.recipients)
                    or any(chat not in {str(v) for v in self.recipients}
                           or type(message) is not int or message <= 0 for chat, message in row.items())):
                raise WorkerError("DELIVERY_STATE_INVALID")

    def prune(self, pending_ids):
        keep = {key: row for key, row in self.rows.items() if key in pending_ids}
        if keep != self.rows:
            atomic_json(self.path, keep)
            self.rows = keep

    def send(self, alert, api):
        row = dict(self.rows.get(alert.id, {}))
        for chat in self.recipients:
            if str(chat) in row:
                continue
            message_id = api.send(chat, alert.text + "\nОтчёт: " + alert.id[:12])
            if type(message_id) is not int or message_id <= 0:
                raise WorkerError("DELIVERY_NOT_CONFIRMED")
            row[str(chat)] = message_id
            updated = dict(self.rows)
            updated[alert.id] = row
            atomic_json(self.path, updated)
            self.rows = updated
        return len(row) == len(self.recipients)


class Dispatcher:
    def __init__(self, config, engine, api, *, trusted_uid=0):
        self.config, self.engine, self.api = config, engine, api
        self.trusted_uid = trusted_uid
        delivery_file = "smart-delivery.json" if config.enable_smart_telemetry_v1 else "delivery.json"
        self.delivery = Delivery(config.state_directory / delivery_file, config.allowed_chats)
        self.last_source_code = "NOT_READ"

    def request(self):
        payload = {"schema": 1, "cursor": self.engine.cursor}
        # Keep the mtime quiet while the root exporter is still serving this page.
        try:
            old = read_json(self.config.request_file, 4096, trusted_uid=os.geteuid())
        except WorkerError:
            old = None
        if old != payload:
            atomic_json(self.config.request_file, payload)

    def ingest(self, now):
        snapshot = read_json(self.config.snapshot_file, MAX_JSON,
                             trusted_uid=self.trusted_uid, group_read=True)
        if (not isinstance(snapshot, dict) or type(snapshot.get("schema")) is not int or snapshot.get("schema") != 1
                or snapshot.get("source") != ("cp_schema13_smart_v1" if self.config.enable_smart_telemetry_v1 else "cp_schema13_langame")
                or snapshot.get("source_ok") is not True
                or snapshot.get("scope") != self.config.source_scope):
            raise WorkerError("SOURCE_SCOPE_OR_SCHEMA")
        skipped = snapshot.get("skipped_unsafe", 0)
        if type(skipped) is not int or skipped != 0:
            raise WorkerError("SOURCE_RECORD_UNSAFE")
        observed = snapshot.get("observed_at")
        if (type(observed) not in (int, float) or not now - self.config.snapshot_max_age <= observed <= now + 3):
            raise WorkerError("SOURCE_STALE")
        if "input_cursor" not in snapshot:
            raise WorkerError("SOURCE_CURSOR_MISSING")
        if encoded(snapshot["input_cursor"]) != encoded(self.engine.cursor):
            return "WAITING_FOR_NEXT_PAGE"
        cursor = validate_cursor(snapshot.get("cursor"), now)
        if cursor is None:
            raise WorkerError("SOURCE_CURSOR_INVALID")
        incidents = snapshot.get("incidents")
        baseline = snapshot.get("baseline")
        if (not isinstance(incidents, list) or len(incidents) > 256
                or type(baseline) is not bool or baseline != (not self.engine.initialized)):
            raise WorkerError("SOURCE_PAGE_INVALID")
        result = self.engine.observe(now, incidents, source_ok=True, cursor=cursor, baseline=baseline)
        self.request()  # Engine committed cursor and outbox before requesting another page.
        return "BACKPRESSURE" if result.backpressure else "OK"

    def cycle(self, now):
        self.request()
        try:
            self.last_source_code = self.ingest(now)
        except (WorkerError, SourceUnavailable) as error:
            code = str(error)
            self.last_source_code = code if re.fullmatch(r"[A-Z0-9_]{1,64}", code) else "SOURCE_INVALID"
        pending = self.engine.pending(now, limit=128)
        self.delivery.prune({alert.id for alert in pending})
        sent = 0
        for alert in pending[:2]:
            if self.delivery.send(alert, self.api):
                self.engine.ack(alert.id, now)
                sent += 1
        return {"source": self.last_source_code, "sent": sent,
                "pending": len(self.engine.pending(now, limit=128))}


def preflight_with_retry(api, stop):
    backoff = 1
    while not stop.is_set():
        try:
            return api.preflight()
        except PushError as error:
            if error.fatal:
                raise
            print(json.dumps({"telegram_preflight": error.code}), flush=True)
            delay = error.retry_after if error.retry_after is not None else backoff
            stop.wait(min(86400, max(1, delay)))
            backoff = min(60, backoff * 2)
    return None


def run(config, api, stop, *, test_requested=None):
    bot_id = preflight_with_retry(api, stop)
    if bot_id is None:
        return 0
    print(json.dumps({"result": "PRIVATE_BOT_OWNER_PREFLIGHT_PASS", "messages_sent": 0}), flush=True)
    bind_scope(config, bot_id)
    last_status, backoff, last_test_at = None, 1, -60.0
    with AlertEngine(config.state_directory / "state.json", identity=config.source_scope) as engine:
        if config.enable_smart_telemetry_v1:
            from smart_telemetry import SmartAggregator
            path = config.state_directory / "smart-state.json"
            state = read_json(path, 16 << 20, trusted_uid=os.geteuid()) if path.exists() or path.is_symlink() else None
            engine = SmartAggregator(config.smart_telemetry_window_seconds, state, lambda value: atomic_json(path, value))
        dispatcher = Dispatcher(config, engine, api)
        while not stop.is_set():
            try:
                status = dispatcher.cycle(time.time())
                if status != last_status:
                    print(json.dumps(status), flush=True)
                    last_status = status
                if test_requested is not None and test_requested.is_set():
                    if time.monotonic() - last_test_at >= 60:
                        for chat in config.allowed_chats:
                            api.send(chat, TEST_MESSAGE)
                        last_test_at = time.monotonic()
                        print(json.dumps({"result": "TEST_DELIVERY_CONFIRMED",
                                          "recipients": len(config.allowed_chats)}), flush=True)
                    test_requested.clear()
                backoff = 1
                stop.wait(1)
            except PushError as error:
                # Transport only exposes fixed safe codes; never print a URL/description.
                print(json.dumps({"telegram": error.code}), flush=True)
                if error.fatal:
                    return 78
                delay = error.retry_after if error.retry_after is not None else backoff
                stop.wait(min(86400, max(1, delay)))
                backoff = min(60, backoff * 2)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check-local", action="store_true")
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--test-delivery", action="store_true")
    args = parser.parse_args(argv)
    stop = threading.Event()
    test_requested = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *unused: stop.set())
    if hasattr(signal, "SIGUSR1"):
        signal.signal(signal.SIGUSR1, lambda *unused: test_requested.set())
    try:
        config = load_config(args.config)
        token = load_credential()
        if args.check_local:
            private_directory(config.state_directory)
            print(json.dumps({"result": "LOCAL_CONFIG_CREDENTIAL_CHECK_PASS", "network_calls": 0}))
            return 0
        api = PushClient(token, config.allowed_chats, stop)
        if args.check or args.test_delivery:
            if preflight_with_retry(api, stop) is None:
                return 130
            if args.test_delivery:
                for chat in config.allowed_chats:
                    api.send(chat, TEST_MESSAGE)
                print(json.dumps({"result": "TEST_DELIVERY_CONFIRMED", "recipients": len(config.allowed_chats)}))
            else:
                print(json.dumps({"result": "CONFIG_CREDENTIAL_PRIVATE_ACL_CHECK_PASS", "messages_sent": 0}))
            return 0
        return run(config, api, stop, test_requested=test_requested)
    except PushError as error:
        print(error.code, file=sys.stderr)
        return 78 if error.fatal else 69
    except (WorkerError, EngineError, SourceUnavailable) as error:
        print(str(error), file=sys.stderr)
    except (OSError, ValueError, TypeError, KeyError):
        print("INCIDENT_WORKER_FAILED", file=sys.stderr)
    return 78


if __name__ == "__main__":
    raise SystemExit(main())
