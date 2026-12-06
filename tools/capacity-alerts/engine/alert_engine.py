"""BT03: журнал PC→Langame, устойчивые дедупликация и исходящая очередь.

Здесь нет сетевых вызовов, опроса Telegram, определения доступности ПК по
heartbeat либо вывода о виновнике из совпадения времени. Источник передаёт
только проверенную проекцию относящихся к Langame событий C03.
"""
from __future__ import annotations

import copy
import dataclasses
import datetime as dt
import fcntl
import hashlib
import json
import math
import os
import pathlib
import re
import stat
import tempfile
from collections.abc import Mapping

MSK = dt.timezone(dt.timedelta(hours=3), "МСК")
MAX_TIMESTAMP = 253402289999
MAX_BATCH = 8192
CATEGORIES = frozenset({"LANGAME", "CLUB_CONNECTIVITY"})
FACT_ENUMS = {
    "EVENT_SOURCE": {"SCM_QUERY", "WINDOWS_EVENT_LOG", "DIRECT_TCP_PROBE", "PASSIVE_TCP_TABLE", "UNKNOWN"},
    "INCIDENT_STATE": {"failed", "recovered", "observed"},
    "SCM_STATE": {"SCM_NOT_RUNNING", "SCM_RUNNING"},
    "WINDOWS_FAULT": {"APPLICATION_FAULT", "SERVICE_TERMINATION", "SERVICE_START_FAILURE"},
    "DIRECT_PROBE": {"FAILED", "CONNECTED", "UNKNOWN"},
    "TCP_STATE": {"ABSENT", "ESTABLISHED"},
    "CLUB_LINK_EVENT": {"CONNECTION_LOST", "CONNECTION_RESTORED"},
    "INTERNET_PROBE": {"UNKNOWN", "FAILED", "CONNECTED", "HTTPS_RESPONSE", "HTTPS_FAILED"},
    # Зарезервировано для будущего отдельно проверенного causal producer.
    # Текущий C03 таких доказательств не содержит и источник их не добавляет.
    "CAUSAL_PROOF": {"VELIQ_SAME_FLOW_ACTION", "EXTERNAL_SAME_FLOW_FAILURE"},
}


class EngineError(Exception):
    """Только локальный безопасный код, без исходной строки/SQL/пути."""


@dataclasses.dataclass(frozen=True)
class Incident:
    id: str
    device_label: str
    version: str
    component: str
    code: str
    native_code: str | int | None
    first_seen: float
    last_seen: float
    repeat_count: int
    recovered: bool = False
    category: str = "LANGAME"
    cause_verdict: str = "UNKNOWN"
    evidence: tuple | list = ()
    context: tuple | list = ()


@dataclasses.dataclass(frozen=True)
class Alert:
    id: str
    text: str
    created_at: float


@dataclasses.dataclass(frozen=True)
class ObserveResult:
    processed: int
    queued: int
    backpressure: bool
    cursor_advanced: bool
    baseline: bool


def timestamp(value):
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= MAX_TIMESTAMP:
        raise EngineError("TIME_INVALID")
    return float(value)


def time_text(value):
    return dt.datetime.fromtimestamp(value, MSK).strftime("%d.%m.%Y %H:%M:%S МСК")


def json_bytes(value):
    try:
        return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
    except (ValueError, TypeError, OverflowError):
        raise EngineError("STATE_DATA_INVALID") from None


def safe_code(value, fallback="не указан"):
    if type(value) is int and 0 <= value <= 0xFFFFFFFF:
        return str(value)
    if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_:-]{1,64}", value):
        return value
    return fallback


def device_text(value):
    if isinstance(value, str):
        match = re.fullmatch(r"((?:PC|ПК)[ -]?[0-9]{1,3})(?:-([0-9a-f]{6}))?", value, re.IGNORECASE)
        if match:
            return match[1].upper() + (" [" + match[2].lower() + "]" if match[2] else "")
        match = re.fullmatch(r"DEVICE-([0-9a-f]{6})", value, re.IGNORECASE)
        if match:
            return "имя ПК не подтверждено [" + match[1].lower() + "]"
    return "имя ПК не подтверждено"


def facts(evidence):
    if not isinstance(evidence, (tuple, list)):
        return ()
    clean = []
    for fact in evidence[:32]:
        if not isinstance(fact, Mapping) or set(fact) != {"kind", "value"}:
            continue
        kind, value = fact["kind"], fact["value"]
        if not isinstance(kind, str):
            continue
        valid = False
        if kind in FACT_ENUMS:
            valid = isinstance(value, str) and value in FACT_ENUMS[kind]
        elif kind in {"NATIVE_CODE", "WINDOWS_EVENT_ID"}:
            valid = type(value) is int and 0 <= value <= 0xFFFFFFFF
        elif kind in {"CAPTURE_ACTIVE", "CLUB_INFRA_BYPASS", "OWNER_VERIFIED"}:
            valid = type(value) is bool
        if valid:
            pair = (kind, str(int(value)) if type(value) is bool else str(value))
            if pair not in clean:
                clean.append(pair)
    return tuple(clean[:12])


def cause_text(incident, clean_facts):
    proof = dict(clean_facts).get("CAUSAL_PROOF")
    if incident.cause_verdict == "VELIQ_CONFIRMED" and proof == "VELIQ_SAME_FLOW_ACTION":
        return "влияние VELIQ подтверждено"
    if incident.cause_verdict == "EXTERNAL_CONFIRMED" and proof == "EXTERNAL_SAME_FLOW_FAILURE":
        return "внешний сбой подтверждён"
    return "не установлена; данных для вывода о влиянии VELIQ недостаточно"


def context_lines(incident):
    if not isinstance(incident.context, (list, tuple)):
        return ()
    rows = []
    allowed = {"at", "component", "observer", "state", "code", "native_code", "first_at", "repeat_count"}
    states = {"failed", "recovered", "observed", "unknown", "ready"}
    for row in incident.context[:64]:
        if not isinstance(row, Mapping) or set(row) - allowed:
            continue
        try:
            at = timestamp(row.get("at"))
        except EngineError:
            continue
        if not incident.first_seen - 30 <= at <= incident.last_seen + 30:
            continue
        first, count = at, 1
        if "first_at" in row or "repeat_count" in row:
            try:
                first = timestamp(row.get("first_at"))
            except EngineError:
                continue
            count = row.get("repeat_count")
            if type(count) is not int or not 1 <= count < 2**63 or first > at:
                continue
        component, code = safe_code(row.get("component")), safe_code(row.get("code"))
        if component == "не указан" or code == "не указан":
            continue
        observer = safe_code(row.get("observer"))
        state = row.get("state")
        state = state if isinstance(state, str) and state in states else "unknown"
        text = (time_text(at) + " · " + component + " / " + observer + " · " + state + " · " + code
                + " · native=" + safe_code(row.get("native_code")))
        if count > 1:
            text += " · ×" + str(count) + " (первое: " + time_text(first) + ")"
        if (at, text) not in rows:
            rows.append((at, text))
    return tuple(text for _, text in sorted(rows)[-8:])


def checked_incident(value):
    try:
        incident = value if isinstance(value, Incident) else Incident(**value)
        if not isinstance(incident.id, str) or not 1 <= len(incident.id.encode("utf-8")) <= 512:
            raise ValueError()
        if incident.category not in CATEGORIES or type(incident.recovered) is not bool:
            raise ValueError()
        first, last = timestamp(incident.first_seen), timestamp(incident.last_seen)
        if first > last or type(incident.repeat_count) is not int or not 1 <= incident.repeat_count < 2**63:
            raise ValueError()
        return dataclasses.replace(incident, first_seen=first, last_seen=last)
    except (TypeError, ValueError, AttributeError, UnicodeError):
        raise EngineError("INCIDENT_INVALID") from None


def render(incident, now, *, delayed=False):
    if incident.category == "LANGAME":
        title = "Восстановление Langame зафиксировано" if incident.recovered else "Ошибка Langame на ПК"
    else:
        title = "TCP-соединение LANGAME снова установлено" if incident.recovered else "Разрыв наблюдавшегося соединения LANGAME"
    if incident.category == "LANGAME" and not incident.recovered and "WINDOWS_FAULT" in dict(facts(incident.evidence)):
        title = "Отчёт Windows о сбое Langame"
    if delayed:
        title = "Отложенный отчёт об ошибке связи; восстановление уже зафиксировано"
    label = device_text(incident.device_label)
    version = incident.version if isinstance(incident.version, str) and re.fullmatch(
        r"[0-9]{1,4}(?:\.[0-9]{1,6}){1,3}(?:[+-][A-Za-z0-9.]{1,20})?", incident.version) else "не подтверждена"
    clean_facts = facts(incident.evidence)
    lines = [title, "ПК: " + label, "Версия VELIQ: " + version,
             "Компонент: " + safe_code(incident.component), "Код: " + safe_code(incident.code),
             "Нативный код: " + safe_code(incident.native_code),
             "Начало: " + time_text(incident.first_seen),
             "Последнее событие: " + time_text(incident.last_seen),
             "Число наблюдений: " + str(incident.repeat_count),
             "Причина: " + cause_text(incident, clean_facts)]
    if clean_facts:
        lines.append("Факты: " + "; ".join(k + "=" + v for k, v in clean_facts))
    context = context_lines(incident)
    footer = "Получено наблюдателем: " + time_text(now)
    if context:
        lines.append("Последние события (коды):")
        available = 3500 - len("\n".join(lines + [footer])) - 70
        selected = []
        for row in reversed(context):
            if sum(len(item) + 1 for item in selected) + len(row) + 1 > available:
                break
            selected.append(row)
        lines.extend(reversed(selected))
        if len(selected) < len(context):
            lines.append("Контекст сокращён до " + str(len(selected)) + " записей.")
    lines.append(footer)
    text = "\n".join(lines)
    if len(text) > 3500:
        raise EngineError("ALERT_LIMIT")
    return text


class AlertEngine:
    def __init__(self, state_path, *, identity="HOSTKEY", max_outbox=128,
                 max_incidents=65536, max_state_bytes=16 * 1024 * 1024):
        if (type(max_outbox) is not int or not 1 <= max_outbox <= 1024
                or type(max_incidents) is not int or not 1 <= max_incidents <= 262144
                or type(max_state_bytes) is not int or not 4096 <= max_state_bytes <= 64 * 1024 * 1024
                or not isinstance(identity, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", identity)):
            raise EngineError("CONFIG_INVALID")
        self.path = pathlib.Path(state_path)
        self.identity = identity
        self.max_outbox, self.max_incidents, self.max_state_bytes = max_outbox, max_incidents, max_state_bytes
        self._fd = None
        self._poisoned = False
        try:
            self.path.parent.mkdir(mode=0o700, exist_ok=True)
            parent = self.path.parent.lstat()
            if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid not in (0, os.geteuid())
                    or parent.st_mode & 0o077):
                raise EngineError("STATE_DIRECTORY_PERMISSIONS")
            self._fd = os.open(str(self.path) + ".lock", os.O_CREAT | os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
            self._private_stat(os.fstat(self._fd))
            try:
                fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise EngineError("ALREADY_RUNNING") from None
            self._state = self._load()
        except EngineError:
            self.close()
            raise
        except OSError:
            self.close()
            raise EngineError("STATE_UNAVAILABLE") from None

    @staticmethod
    def _private_stat(info):
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid())
                or info.st_mode & 0o077 or info.st_nlink != 1):
            raise EngineError("STATE_FILE_PERMISSIONS")

    def _load(self):
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        except FileNotFoundError:
            return {"schema": 1, "identity": self.identity, "initialized": False,
                    "cursor": None, "seen": {}, "outbox": [], "saved_at": 0}
        try:
            with os.fdopen(fd, "rb") as stream:
                self._private_stat(os.fstat(stream.fileno()))
                raw = stream.read(self.max_state_bytes + 1)
            if len(raw) > self.max_state_bytes:
                raise EngineError("STATE_LIMIT")
            obj = json.loads(raw)
            if (set(obj) != {"schema", "identity", "initialized", "cursor", "seen", "outbox", "saved_at"}
                    or type(obj["schema"]) is not int or obj["schema"] != 1 or obj["identity"] != self.identity
                    or type(obj["initialized"]) is not bool or not isinstance(obj["seen"], dict)
                    or len(obj["seen"]) > self.max_incidents or not isinstance(obj["outbox"], list)
                    or len(obj["outbox"]) > self.max_outbox):
                raise ValueError()
            timestamp(obj["saved_at"])
            self._cursor(obj["cursor"])
            for key, item in obj["seen"].items():
                if (not re.fullmatch(r"[0-9a-f]{64}", key)
                        or set(item) != {"error", "recovery", "last_seen"}
                        or type(item["error"]) is not bool or type(item["recovery"]) is not bool):
                    raise ValueError()
                timestamp(item["last_seen"])
            ids = set()
            for alert in obj["outbox"]:
                if (set(alert) != {"id", "text", "created_at"} or not isinstance(alert["id"], str)
                        or not re.fullmatch(r"[0-9a-f]{64}", alert["id"]) or alert["id"] in ids
                        or not isinstance(alert["text"], str) or not 1 <= len(alert["text"]) <= 3500):
                    raise ValueError()
                timestamp(alert["created_at"])
                ids.add(alert["id"])
            return obj
        except (ValueError, TypeError, KeyError, UnicodeError, AttributeError):
            raise EngineError("STATE_INVALID") from None

    @staticmethod
    def _cursor(value):
        if value is not None and (not isinstance(value, dict) or len(json_bytes(value)) > 2048):
            raise EngineError("CURSOR_INVALID")
        return copy.deepcopy(value)

    def _check_open(self):
        if self._fd is None:
            raise EngineError("ENGINE_CLOSED")
        if self._poisoned:
            raise EngineError("STATE_RELOAD_REQUIRED")

    @property
    def initialized(self):
        self._check_open()
        return self._state["initialized"]

    @property
    def cursor(self):
        self._check_open()
        return copy.deepcopy(self._state["cursor"])

    def _write(self, state):
        raw = json_bytes(state)
        if len(raw) > self.max_state_bytes:
            raise EngineError("STATE_LIMIT")
        temporary = None
        try:
            fd, name = tempfile.mkstemp(prefix=".alert-state-", dir=self.path.parent)
            temporary = pathlib.Path(name)
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
            directory_fd = os.open(self.path.parent, os.O_DIRECTORY | os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except OSError:
            self._poisoned = True
            raise EngineError("STATE_WRITE_FAILED") from None
        finally:
            if temporary is not None:
                try:
                    temporary.unlink()
                except FileNotFoundError:
                    pass
        self._state = state

    def observe(self, now, incidents, *, source_ok=True, cursor=None, baseline=False):
        self._check_open()
        now = timestamp(now)
        if type(source_ok) is not bool or type(baseline) is not bool:
            raise EngineError("SOURCE_INVALID")
        if not source_ok:
            return ObserveResult(0, 0, False, False, False)
        clean = []
        for index, item in enumerate(incidents):
            if index >= MAX_BATCH:
                raise EngineError("BATCH_LIMIT")
            clean.append(checked_incident(item))
        new_cursor = self._cursor(cursor)
        if baseline and self._state["initialized"]:
            raise EngineError("BASELINE_ALREADY_INITIALIZED")
        first = not self._state["initialized"]
        state = copy.deepcopy(self._state)
        processed = queued = 0
        backpressure = False
        for incident in clean:
            key = hashlib.sha256(incident.id.encode("utf-8")).hexdigest()
            entry = state["seen"].get(key)
            if entry is None:
                if len(state["seen"]) >= self.max_incidents:
                    raise EngineError("DEDUPE_LIMIT")
                entry = {"error": False, "recovery": False, "last_seen": incident.last_seen}
            kind = "recovery" if incident.recovered else "error"
            if first:
                entry["error"] = True
                entry["recovery"] |= incident.recovered
            elif not entry[kind]:
                if len(state["outbox"]) >= self.max_outbox:
                    backpressure = True
                    break
                text = render(incident, now, delayed=not incident.recovered and entry["recovery"])
                alert_id = hashlib.sha256((self.identity + ":" + key + ":" + kind).encode()).hexdigest()
                state["outbox"].append({"id": alert_id, "text": text, "created_at": now})
                entry[kind] = True
                queued += 1
            entry["last_seen"] = max(entry["last_seen"], incident.last_seen)
            state["seen"][key] = entry
            processed += 1
        state["initialized"] = True
        if not backpressure:
            state["cursor"] = new_cursor
        state["saved_at"] = now
        self._write(state)
        return ObserveResult(processed, queued, backpressure, not backpressure, first)

    def pending(self, now=None, *, limit=8):
        self._check_open()
        if now is not None:
            timestamp(now)
        if type(limit) is not int or not 1 <= limit <= 128:
            raise EngineError("PENDING_LIMIT")
        return [Alert(**entry) for entry in self._state["outbox"][:limit]]

    def ack(self, alert_id, now=None):
        self._check_open()
        when = self._state["saved_at"] if now is None else timestamp(now)
        state = copy.deepcopy(self._state)
        old = len(state["outbox"])
        state["outbox"] = [entry for entry in state["outbox"] if entry["id"] != alert_id]
        if len(state["outbox"]) == old:
            return False
        state["saved_at"] = when
        self._write(state)
        return True

    def close(self):
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None

    def __enter__(self):
        return self

    def __exit__(self, *unused):
        self.close()
