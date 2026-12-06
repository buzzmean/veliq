"""Read-only schema13 projection for PC/LanGame notifications; no Telegram or secrets."""

import datetime as dt
import hashlib
import json
import math
import os
import re
import selectors
import signal
import socket
import subprocess
import time

MAX_ROWS = 256
MAX_BYTES = 2 * 1024 * 1024
OVERLAP_SECONDS = 60
SETTLE_SECONDS = 5
UTC = dt.timezone.utc
HEX32 = re.compile(r"[0-9a-f]{32}\Z")
STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z\Z")
DB_COMMAND = ("/usr/sbin/runuser", "-u", "postgres", "--", "/usr/bin/psql", "-X", "-qAtw", "-v", "ON_ERROR_STOP=1", "-d", "neexitlag")
CONTEXT_COMPONENTS = {"CAPTURE", "INTERNET", "WINDOWS", "SERVICE", "STORAGE_ISCSI", "NETWORK", "OWNER_PROXY", "JOURNAL", "RELAY", "CONTROL_PLANE"}
CONTEXT_OBSERVERS = {"CAPTURE_BACKEND", "DIRECT_HTTPS_1", "DIRECT_HTTPS_2", "WINDOWS_EVENT_LOG", "SERVICE_LIFECYCLE", "SCM_QUERY", "PROXY_EXCHANGE", "LISTENER", "AUTHENTICATED_TRANSPORT", "AUTHENTICATED_UPLOAD", "JOURNAL_READ", "JOURNAL_WRITE", "SERVICE_OPERATION", "PASSIVE_TCP_TABLE"}
CONTEXT_CODES = set("OK OS_ERROR TLS_UNKNOWN_AUTHORITY TLS_HOSTNAME TLS_CERTIFICATE_INVALID TLS_CERTIFICATE_VERIFY TLS_RECORD DNS_TIMEOUT DNS_NOT_FOUND DNS_ERROR DEADLINE CANCELED NETWORK_TIMEOUT CONNECT_FAILED READ_FAILED WRITE_FAILED ERROR_UNCLASSIFIED CAPTURE_OFF CAPTURE_READY CAPTURE_FAILED HTTPS_RESPONSE QUERY_OK HISTORY_WINDOW_INCOMPLETE STARTUP_HISTORY_LIMIT_15_MINUTES SERVICE_STARTED SERVICE_STOP_REQUESTED VELIQ_CRASH VELIQ_START_FAILED APPLICATION_CRASH UNEXPECTED_RESTART BUGCHECK SHUTDOWN_REQUESTED STORAGE_ERROR NETWORK_ERROR SCHANNEL_EVENT CRYPT_E_REVOCATION_OFFLINE LISTENING NOT_LISTENING PREVIOUS_EVENTS_LOST UNCLEAN_STOP_TAIL_MAY_BE_MISSING WRITE_OK DEVICE_IDENTITY_CHANGED NO_AUTHENTICATED_SESSION AUTHENTICATED_SESSION RECENT_OPEN_FAILED DURABLE_ACK ORIGIN_PLAN_FAILED UPSTREAM_OPEN_FAILED HTTP_WRITE_FAILED HTTP_READ_FAILED DIRECT_MIDSTREAM_STALL".split())


class SourceUnavailable(Exception):
    """Fixed safe code only; do not retain raw SQL, DB errors, identities or rows."""
    def __init__(self, code, *, unsafe_count=0, record_digest=None):
        super().__init__(code)
        self.details = {}
        if unsafe_count:
            self.details["unsafe_count"] = unsafe_count
        if record_digest is not None:
            self.details["record_digest"] = record_digest


def epoch(value):
    if not isinstance(value, str) or not STAMP.fullmatch(value):
        raise SourceUnavailable("CURSOR_TIMESTAMP_INVALID")
    try:
        return dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC).timestamp()
    except (ValueError, OverflowError):
        raise SourceUnavailable("CURSOR_TIMESTAMP_INVALID") from None


def utc_stamp(value):
    return dt.datetime.fromtimestamp(value, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def validate_cursor(cursor, now=None):
    if cursor is None:
        return None
    now = time.time() if now is None else now
    if not isinstance(cursor, dict) or set(cursor) - {"baseline_at", "watermark", "until", "after"} or not {"baseline_at", "watermark"} <= set(cursor):
        raise SourceUnavailable("CURSOR_SCHEMA_INVALID")
    baseline, watermark = epoch(cursor["baseline_at"]), epoch(cursor["watermark"])
    if baseline > watermark or watermark > now + 3 or baseline < now - 15 * 86400:
        raise SourceUnavailable("CURSOR_RANGE_INVALID")
    if ("until" in cursor) != ("after" in cursor):
        raise SourceUnavailable("CURSOR_PAGE_INVALID")
    if "until" in cursor:
        end = epoch(cursor["until"])
        after = cursor["after"]
        if not isinstance(after, list) or len(after) != 3 or any(not isinstance(v, str) for v in after):
            raise SourceUnavailable("CURSOR_PAGE_INVALID")
        at = epoch(after[0])
        if end < watermark or end > now + 3 or not max(baseline, watermark - OVERLAP_SECONDS) <= at <= end or not HEX32.fullmatch(after[1]) or not HEX32.fullmatch(after[2]):
            raise SourceUnavailable("CURSOR_PAGE_INVALID")
    if len(json.dumps(cursor)) > 1024:
        raise SourceUnavailable("CURSOR_LIMIT")
    return cursor


def run_local_postgres(sql):
    """Actual native HOSTKEY runner from cp_stage49_registry.py, with bounded I/O."""
    if os.geteuid() != 0:
        raise SourceUnavailable("PROJECTOR_ROOT_REQUIRED")
    if not isinstance(sql, str) or len(sql.encode()) > 32768:
        raise SourceUnavailable("SQL_INPUT_LIMIT")
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8", "PGCONNECT_TIMEOUT": "2", "PGOPTIONS": "-c default_transaction_read_only=on"}
    process = subprocess.Popen(DB_COMMAND, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               env=env, start_new_session=True)
    selector = selectors.DefaultSelector()
    output = bytearray()
    error_bytes = 0
    encoded = sql.encode()
    sent = 0
    deadline = time.monotonic() + 5
    try:
        os.set_blocking(process.stdin.fileno(), False)
        os.set_blocking(process.stdout.fileno(), False)
        os.set_blocking(process.stderr.fileno(), False)
        selector.register(process.stdin, selectors.EVENT_WRITE, "stdin")
        selector.register(process.stdout, selectors.EVENT_READ, "stdout")
        selector.register(process.stderr, selectors.EVENT_READ, "stderr")
        while selector.get_map():
            if time.monotonic() >= deadline:
                raise SourceUnavailable("DB_QUERY_TIMEOUT")
            for key, _ in selector.select(max(0, min(0.1, deadline - time.monotonic()))):
                if key.data == "stdin":
                    try:
                        sent += os.write(key.fd, encoded[sent:])
                    except BlockingIOError:
                        continue
                    if sent == len(encoded):
                        selector.unregister(process.stdin)
                        process.stdin.close()
                    continue
                try:
                    chunk = os.read(key.fd, 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(key.fileobj)
                elif key.data == "stdout":
                    output.extend(chunk)
                    if len(output) > MAX_BYTES:
                        raise SourceUnavailable("DB_RESPONSE_LIMIT")
                else:
                    error_bytes += len(chunk)
                    if error_bytes > 65536:
                        raise SourceUnavailable("DB_ERROR_LIMIT")
        if process.wait(timeout=max(0.01, deadline-time.monotonic())) != 0:
            raise SourceUnavailable("DB_QUERY_FAILED")
        return bytes(output)
    except (OSError, subprocess.TimeoutExpired):
        raise SourceUnavailable("DB_QUERY_FAILED") from None
    finally:
        selector.close()
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=2)
        if not process.stdin.closed:
            process.stdin.close()
        process.stdout.close()
        process.stderr.close()


def sql_projection(owner, cursor, now=None, *, smart=False):
    if not isinstance(owner, str) or not HEX32.fullmatch(owner):
        raise SourceUnavailable("CONFIRMED_OWNER_SCOPE_REQUIRED")
    validate_cursor(cursor, now)
    # Interpolated values are exclusively strictly parsed UTC timestamps/hex IDs.
    # No caller-provided SQL, identifiers, URLs, commands, DSNs or database names.
    baseline = cursor is None
    until = "now()-interval '5 seconds'" if baseline or "until" not in cursor else "'" + cursor["until"] + "'::timestamptz"
    since = "now()-interval '14 days'" if baseline else "GREATEST('" + cursor["baseline_at"] + "'::timestamptz,'" + cursor["watermark"] + "'::timestamptz-interval '60 seconds')"
    after = "TRUE"
    if not baseline and "after" in cursor:
        at, device, event = cursor["after"]
        after = f"(e.received_at,md5(e.device_id),e.event_id)>('{at}'::timestamptz,'{device}','{event}')"
    order = "DESC" if baseline else "ASC"
    context_hint = """CASE WHEN COALESCE(c.summary->>'last_at','') ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,9})?Z$'
 THEN left(c.summary->>'last_at',19) ELSE to_char(c.observed_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS') END"""
    context_sql = f"""COALESCE((SELECT jsonb_agg(x.value) FROM(SELECT jsonb_build_object(
 'component',left(c.summary->>'component',32),'observer',left(c.summary->>'observer',32),
 'state',left(c.summary->>'state',16),'code',left(c.summary->>'code',64),
 'at',left(c.summary->>'at',40),'last_at',left(c.summary->>'last_at',40),
 'occurrences',left(c.summary->>'occurrences',24),
 'native_code',left(c.summary->>'native_code',16),'event_number',left(c.summary->>'event_id',16)) value
 FROM club_health_persistent_events c WHERE c.device_id=e.device_id AND c.account_id='{owner}'
 AND c.summary->>'session'=e.summary->>'session'
 AND ({context_hint}) BETWEEN to_char((e.observed_at-interval '31 seconds') AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS')
 AND to_char(e.observed_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS')
 AND c.summary->>'component' IN ('CAPTURE','INTERNET','WINDOWS','SERVICE','STORAGE_ISCSI','NETWORK','OWNER_PROXY','JOURNAL','RELAY','CONTROL_PLANE')
 ORDER BY ({context_hint}) DESC,c.received_at DESC,c.event_id DESC LIMIT 12)x),'[]')"""
    extra_filter = ""
    extra_fields = ""
    if smart:
        context_sql = "'[]'::jsonb"
        extra_filter = """ OR (e.summary->>'code' IN ('VELIQ_PANIC','VELIQ_CRASH','HIGH_CPU_SUSTAINED',
 'HIGH_RAM_SUSTAINED','DRIVER_STOP_UNCONFIRMED','UPDATE_ROLLBACK'))
 OR (e.summary->>'component' IN ('NETWORK','INTERNET','CONTROL_PLANE','RELAY') AND e.summary->>'state'='failed')
 OR (e.summary->>'component'='NETWORK' AND e.summary->>'code'='NETWORK_ERROR')
 OR (e.summary->>'component'='CAPTURE' AND e.summary->>'code'='CAPTURE_FAILED' AND e.summary->>'state'='failed')"""
        extra_fields = """'cpu',left(e.summary #>> '{resources,cpu_basis_points}',6),
 'ram',left(e.summary #>> '{resources,working_set_bytes}',20),
 'boot_noise',CASE WHEN e.summary->>'component' IN ('LANGAME','CLUB_LINK') OR e.summary->>'code'='VELIQ_CRASH'
 THEN EXISTS(SELECT 1 FROM club_health_persistent_events c
 WHERE c.device_id=e.device_id AND c.account_id=e.account_id
 AND c.observed_at BETWEEN e.observed_at-interval '60 seconds' AND e.observed_at+interval '60 seconds'
 AND (c.summary->>'code'='SHUTDOWN_REQUESTED' OR c.summary->>'component'='STORAGE_ISCSI')) ELSE false END,"""
    return f"""BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='500ms';
WITH bounds AS (SELECT now() AS observed_at,{until} AS scan_until,{since} AS scan_since),
owned AS (
 SELECT h.* FROM club_health_persistent_devices h JOIN devices d ON d.id=h.device_id
 WHERE h.account_id='{owner}' AND NOT d.revoked
 AND EXISTS(SELECT 1 FROM activation_slots sl JOIN activation_codes c ON c.id=sl.code_id
 JOIN subscriptions sub ON sub.id=c.subscription_id JOIN accounts a ON a.id=sub.account_id
 WHERE sl.device_id=d.id AND NOT sl.disabled AND NOT c.revoked AND NOT a.disabled AND sub.account_id='{owner}')
 AND NOT EXISTS(SELECT 1 FROM activation_slots sl JOIN activation_codes c ON c.id=sl.code_id
 JOIN subscriptions sub ON sub.id=c.subscription_id JOIN accounts a ON a.id=sub.account_id
 WHERE sl.device_id=d.id AND NOT sl.disabled AND NOT c.revoked AND NOT a.disabled AND sub.account_id<>'{owner}')
 AND NOT EXISTS(SELECT 1 FROM account_device_bindings b JOIN subscriptions sub ON sub.id=b.subscription_id
 WHERE b.device_id=d.id AND sub.account_id<>'{owner}')
), page AS (
 SELECT e.*,h.pc,h.software_version FROM club_health_persistent_events e JOIN owned h ON h.device_id=e.device_id CROSS JOIN bounds b
 WHERE e.account_id='{owner}' AND e.received_at>=b.scan_since AND e.received_at<=b.scan_until AND {after}
 AND ((e.summary->>'component'='CLUB_LINK' AND e.summary->>'code' IN ('CONNECTION_LOST','CONNECTION_RESTORED'))
 OR (e.summary->>'component'='LANGAME' AND ((e.summary->>'observer'='SCM_QUERY' AND e.summary->>'state' IN ('failed','recovered'))
 OR (e.summary->>'observer'='WINDOWS_EVENT_LOG' AND e.summary->>'code' IN ('LANGAME_CRASH','LANGAME_START_FAILED','LANGAME_ERROR')))){extra_filter})
 ORDER BY e.received_at {order},md5(e.device_id) {order},e.event_id {order} LIMIT 257
), projected AS (
 SELECT jsonb_build_object('device_key',md5(e.device_id),'event_id',e.event_id,
 'received_at',to_char(e.received_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
 'pc',left(e.pc,80),'version',left(COALESCE(NULLIF(e.summary->>'version',''),e.software_version),64),
 'incident',left(e.summary->>'incident',32),'component',left(e.summary->>'component',32),
 'observer',left(e.summary->>'observer',32),'state',left(e.summary->>'state',16),'code',left(e.summary->>'code',64),
 'at',left(e.summary->>'at',40),'last_at',left(e.summary->>'last_at',40),
 'occurrences',left(e.summary->>'occurrences',24),'native_code',left(e.summary->>'native_code',16),
 'event_number',left(e.summary->>'event_id',16),
 'provider_state',left(e.summary->>'provider_state',16),'operation',left(e.summary->>'operation',64),
 'record_number',left(e.summary->>'record_id',24),'port',left(e.summary->>'port',8),'lost',left(e.summary->>'lost',24),
 'process_verified',e.summary->'process_verified','pid',left(e.summary->>'pid',16),'birth',left(e.summary->>'birth',24),
 'app',left(e.summary->>'app',64),
 'club_link',CASE WHEN e.summary ? 'club_link' THEN jsonb_build_object(
 'kind',left(e.summary #>> '{{club_link,kind}}',16),'link_id',left(e.summary #>> '{{club_link,link_id}}',32),
 'peer_id',left(e.summary #>> '{{club_link,peer_id}}',32),'protocol',left(e.summary #>> '{{club_link,protocol}}',8),
 'event',left(e.summary #>> '{{club_link,event}}',32),'previous',left(e.summary #>> '{{club_link,previous}}',16),
 'current',left(e.summary #>> '{{club_link,current}}',16),
 'last_established_at',left(e.summary #>> '{{club_link,last_established_at}}',40)) ELSE NULL END,
 {extra_fields}'context',{context_sql}) AS value,
 e.received_at,md5(e.device_id) AS device_key,e.event_id
 FROM page e
)
SELECT jsonb_build_object('schema13_present',EXISTS(SELECT 1 FROM schema_migrations WHERE version=13),
 'observed_at',to_char(b.observed_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
 'scan_until',to_char(b.scan_until AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
 'rows',COALESCE((SELECT jsonb_agg(value ORDER BY received_at {order},device_key {order},event_id {order}) FROM projected),'[]'))::text FROM bounds b;
ROLLBACK;
"""


def number(value, default=0, maximum=(1 << 32)-1):
    if value in (None, ""):
        return default
    if isinstance(value, bool) or not isinstance(value, (str, int)) or not re.fullmatch(r"[0-9]{1,20}", str(value)):
        raise ValueError("INVALID_NUMBER")
    result = int(value)
    if result > maximum:
        raise ValueError("INVALID_NUMBER")
    return result


def event_time(value):
    if not isinstance(value, str) or len(value) > 40:
        raise ValueError("INVALID_EVENT_TIME")
    result = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.tzinfo is None:
        raise ValueError("INVALID_EVENT_TIME")
    return result.timestamp()


def event_time_nanos(value):
    if not isinstance(value, str):
        raise ValueError("INVALID_EVENT_TIME")
    match = re.fullmatch(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:[.]([0-9]{1,9}))?(Z|[+-][0-9]{2}:[0-9]{2})",value)
    if match is None:
        raise ValueError("INVALID_EVENT_TIME")
    base = dt.datetime.fromisoformat(match[1]+match[3].replace("Z","+00:00"))
    return int(base.timestamp())*1_000_000_000 + int((match[2] or "0").ljust(9,"0"))


def evidence(row, context_rows):
    observer = row.get("observer")
    if observer not in ("SCM_QUERY", "WINDOWS_EVENT_LOG", "PASSIVE_TCP_TABLE"):
        observer = "UNKNOWN"
    facts = [{"kind": "EVENT_SOURCE", "value": observer}, {"kind": "INCIDENT_STATE", "value": row["state"]}]
    if row["component"] == "LANGAME" and observer == "SCM_QUERY":
        facts.append({"kind": "SCM_STATE", "value": row["code"]})
    if row["component"] == "LANGAME" and observer == "WINDOWS_EVENT_LOG":
        facts.append({"kind": "WINDOWS_FAULT", "value": row["operation"]})
    if row["component"] == "CLUB_LINK":
        facts.extend([{"kind": "CLUB_LINK_EVENT", "value": row["code"]},
                      {"kind": "TCP_STATE", "value": row["club_link"]["current"]},
                      {"kind": "OWNER_VERIFIED", "value": True}])
    if row.get("native_code") not in (None, ""):
        facts.append({"kind": "NATIVE_CODE", "value": number(row["native_code"])})
    if row.get("event_number") not in (None, ""):
        facts.append({"kind": "WINDOWS_EVENT_ID", "value": number(row["event_number"])})
    # Generic capture/Internet/storage/network events are context, never a causal verdict.
    for context in context_rows:
        if context.get("component") == "CAPTURE" and (context.get("code"), context.get("state")) in (("CAPTURE_READY", "ready"), ("CAPTURE_FAILED", "failed")):
            facts.append({"kind": "CAPTURE_ACTIVE", "value": context["code"] == "CAPTURE_READY"})
            break
    return facts


def safe_context(rows, incident_at):
    out = []
    if not isinstance(rows, list):
        return out
    for context in rows[:12]:
        if not isinstance(context, dict) or not isinstance(context.get("component"), str) or context.get("component") not in CONTEXT_COMPONENTS:
            continue
        try:
            first = event_time(context.get("at"))
            count = number(context.get("occurrences"), default=1, maximum=(1 << 63)-1) or 1
            last = context.get("last_at")
            at = event_time(last) if last not in (None, "", "0001-01-01T00:00:00Z") else first
            if at < first or count == 1 and at != first or count > 1 and last in (None, "", "0001-01-01T00:00:00Z"):
                continue
            if not incident_at - 30 <= at <= incident_at:
                continue
            state = context.get("state")
            if state not in ("failed", "recovered", "observed", "unknown", "ready"):
                continue
            out.append({"at": at, "first_at": first, "repeat_count": count, "component": context["component"],
                        "observer": context["observer"] if context.get("observer") in CONTEXT_OBSERVERS else "UNKNOWN_OBSERVER",
                        "state": state, "code": context["code"] if context.get("code") in CONTEXT_CODES else "OTHER_CODE",
                        "native_code": number(context.get("native_code"))})
        except (ValueError, TypeError, OverflowError):
            continue
    return sorted(out, key=lambda item: item["at"], reverse=True)[:8]


def normalize(row, observed_at):
    device, event = row.get("device_key"), row.get("event_id")
    if not isinstance(device, str) or not HEX32.fullmatch(device) or not isinstance(event, str) or not HEX32.fullmatch(event):
        raise ValueError("INVALID_EVENT_ID")
    component, code, state = row.get("component"), row.get("code"), row.get("state")
    if component == "CLUB_LINK":
        if (code, state) not in (("CONNECTION_LOST", "failed"), ("CONNECTION_RESTORED", "recovered")):
            raise ValueError("NOT_LINK_TRANSITION")
        detail = row.get("club_link")
        previous, current = ("ESTABLISHED", "ABSENT") if code == "CONNECTION_LOST" else ("ABSENT", "ESTABLISHED")
        if not isinstance(detail, dict) or detail.get("kind") != "LANGAME" or detail.get("event") != code or detail.get("previous") != previous or detail.get("current") != current or detail.get("protocol") not in ("TCP4", "TCP6"):
            raise ValueError("INVALID_LINK_EVIDENCE")
        if not isinstance(detail.get("link_id"), str) or not HEX32.fullmatch(detail["link_id"]) or not isinstance(detail.get("peer_id"), str) or not HEX32.fullmatch(detail["peer_id"]):
            raise ValueError("INVALID_LINK_EVIDENCE")
        if row.get("observer") != "PASSIVE_TCP_TABLE" or row.get("process_verified") is not True or row.get("app") != "langameservice.exe" or number(row.get("pid")) == 0 or number(row.get("birth"), maximum=(1 << 64)-1) == 0:
            raise ValueError("UNVERIFIED_LINK_OWNER")
        if row.get("incident") != detail["link_id"] or number(row.get("occurrences"),maximum=(1 << 63)-1) != 0 or row.get("last_at") not in (None,"","0001-01-01T00:00:00Z"):
            raise ValueError("INVALID_LINK_EVENT_METADATA")
        zero_fields = {"native_code":(1<<32)-1,"provider_state":(1<<32)-1,"event_number":(1<<32)-1,"record_number":(1<<64)-1,"port":65535,"lost":(1<<64)-1}
        if any(number(row.get(field),maximum=maximum)!=0 for field,maximum in zero_fields.items()) or row.get("operation") not in (None,""):
            raise ValueError("INVALID_LINK_EVENT_METADATA")
        established = event_time_nanos(detail.get("last_established_at"))
        observed = event_time_nanos(row.get("at"))
        if not observed-14*86400*1_000_000_000 <= established <= observed or code == "CONNECTION_RESTORED" and established != observed:
            raise ValueError("INVALID_LINK_EVIDENCE")
        category = "CLUB_CONNECTIVITY"
    elif component == "LANGAME":
        if row.get("club_link") is not None:
            raise ValueError("INVALID_LINK_EVENT_METADATA")
        if code not in ("SCM_NOT_RUNNING", "SCM_RUNNING", "LANGAME_CRASH", "LANGAME_START_FAILED", "LANGAME_ERROR") or state not in ("failed", "recovered", "observed"):
            raise ValueError("NOT_LANGAME_FAULT")
        observer = row.get("observer")
        if observer == "SCM_QUERY":
            if (code, state) not in (("SCM_NOT_RUNNING", "failed"), ("SCM_RUNNING", "recovered")):
                raise ValueError("INVALID_SCM_TRANSITION")
            if state == "failed" and number(row.get("native_code")) == 0:
                return None  # Stopped normally is not evidence of a failure.
        elif observer == "WINDOWS_EVENT_LOG":
            event_number = number(row.get("event_number"))
            operation = row.get("operation")
            confirmed = (code == "LANGAME_CRASH" and (
                event_number == 1000 and operation == "APPLICATION_FAULT" or
                event_number in (7031, 7034) and operation == "SERVICE_TERMINATION")) or (
                code == "LANGAME_START_FAILED" and event_number == 7000 and operation == "SERVICE_START_FAILURE")
            if not confirmed:
                return None  # WER1001/provider errors remain in the original audit.
            if number(row.get("record_number"), maximum=(1 << 64)-1) == 0 or state != "observed":
                raise ValueError("INVALID_WINDOWS_FAULT")
        else:
            raise ValueError("UNVERIFIED_LANGAME_OBSERVER")
        category = "LANGAME"
    else:
        raise ValueError("NOT_CLUB_INCIDENT")
    at = event_time(row.get("at"))
    last = event_time(row["last_at"]) if row.get("last_at") not in (None, "", "0001-01-01T00:00:00Z") else at
    if not math.isfinite(at) or not at <= last <= observed_at + 60:
        raise ValueError("INVALID_EVENT_TIME")
    count = number(row.get("occurrences"), default=1, maximum=(1 << 63)-1) or 1
    pc = row.get("pc", "")
    pc = pc.upper() if isinstance(pc, str) and re.fullmatch(r"(?i)PC[0-9]{1,3}", pc) else "DEVICE"
    version = row.get("version", "")
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]{1,4}(?:\.[0-9]{1,8}){1,3}", version):
        version = "UNKNOWN"
    incident = row.get("incident") or event
    if not isinstance(incident, str) or not HEX32.fullmatch(incident):
        raise ValueError("INVALID_INCIDENT_ID")
    context = safe_context(row.get("context", []), at)
    if component == "LANGAME" and row.get("observer") == "WINDOWS_EVENT_LOG":
        # Stable across uploader sessions, report UUIDs, retries and restart.
        # Record number plus exact event time also separates reused log records.
        incident = "windows-v1:%s:%s:%d:%d:%d" % (component, row["operation"],
            number(row["event_number"]), number(row["record_number"], maximum=(1 << 64)-1), event_time_nanos(row["at"]))
    return {"id": hashlib.sha256((device+":"+incident).encode()).hexdigest(),
            "device_label": pc+"-"+device[:6], "version": version, "component": component, "code": code,
            "native_code": number(row.get("native_code")), "first_seen": at, "last_seen": last,
            "repeat_count": count, "recovered": state == "recovered", "category": category,
            "cause_verdict": "UNKNOWN", "evidence": evidence(row, context), "context": context}


def smart_record(row, observed):
    device, event = row["device_key"], row["event_id"]
    if not HEX32.fullmatch(device) or not HEX32.fullmatch(event):
        raise ValueError("INVALID_EVENT_ID")
    component, code = row["component"], row["code"]
    if row.get("boot_noise") and (component in ("LANGAME", "CLUB_LINK") or code=="VELIQ_CRASH"):
        return None
    if component in ("LANGAME", "CLUB_LINK"):
        fact = normalize(row, observed)
        if fact is None:
            return None
        incident = fact["id"]
    else:
        network = (component in ("NETWORK", "INTERNET", "CONTROL_PLANE", "RELAY") and row["state"] == "failed"
                   or component == "NETWORK" and code == "NETWORK_ERROR" and row["observer"] == "WINDOWS_EVENT_LOG")
        allowed = {"CAPTURE_FAILED":"CAPTURE", "VELIQ_PANIC":"SERVICE", "VELIQ_CRASH":"SERVICE", "HIGH_CPU_SUSTAINED":"SERVICE",
                   "HIGH_RAM_SUSTAINED":"SERVICE", "DRIVER_STOP_UNCONFIRMED":"WINDIVERT", "UPDATE_ROLLBACK":"UPDATER"}
        if code == "CAPTURE_FAILED" and (row["observer"] != "CAPTURE_BACKEND" or row["state"] != "failed"):
            return None
        if code in allowed and allowed[code] != component:
            return None
        if allowed.get(code) != component and not network:
            return None
        if not re.fullmatch(r"[A-Z0-9_]{1,64}", code):
            return None
        if network and code not in CONTEXT_CODES:
            code = "NETWORK_ERROR"
        incident = hashlib.sha256((device+":"+event).encode()).hexdigest()
    cpu = number(row.get("cpu"), maximum=10000)
    ram = number(row.get("ram"), maximum=1 << 60)
    if code in ("HIGH_CPU_SUSTAINED", "HIGH_RAM_SUSTAINED") and (
            row.get("observer") != "RESOURCE_WATCHDOG" or row["state"] != "failed"
            or (code == "HIGH_CPU_SUSTAINED" and not cpu) or (code == "HIGH_RAM_SUSTAINED" and not ram)):
        return None
    pc = row.get("pc") or ""
    version = row.get("version") or ""
    return {"device":device, "id":incident, "pc":pc.upper() if re.fullmatch(r"(?i)PC[0-9]{1,6}",pc) else "DEVICE",
            "version": version if re.fullmatch(r"[0-9]{1,4}(?:\.[0-9]{1,8}){1,3}",version) else "UNKNOWN",
            "component":component, "code":code, "cpu":cpu, "ram":ram}


class CPSource:
    def __init__(self, owner_account_id, expected_hostname, runner=run_local_postgres, clock=time.time, *, smart=False):
        if not isinstance(owner_account_id, str) or not HEX32.fullmatch(owner_account_id):
            raise SourceUnavailable("CONFIRMED_OWNER_SCOPE_REQUIRED")
        if not isinstance(expected_hostname, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,252}", expected_hostname):
            raise SourceUnavailable("HOSTNAME_REQUIRED")
        self.smart = smart
        self.owner = owner_account_id
        self.expected_hostname = expected_hostname
        self.runner, self.clock = runner, clock

    def poll(self, cursor=None):
        if socket.gethostname() != self.expected_hostname:
            raise SourceUnavailable("WRONG_HOST")
        validate_cursor(cursor, self.clock())
        try:
            raw = self.runner(sql_projection(self.owner, cursor, self.clock(), smart=self.smart))
            if not isinstance(raw, bytes) or len(raw) > MAX_BYTES:
                raise SourceUnavailable("DB_RESPONSE_LIMIT")
            result = json.loads(raw)
        except SourceUnavailable:
            raise
        except (ValueError, OSError, TypeError):
            raise SourceUnavailable("CP_PROJECTION_UNAVAILABLE") from None
        if not isinstance(result, dict) or result.get("schema13_present") is not True or not isinstance(result.get("rows"), list) or len(result["rows"]) > MAX_ROWS+1:
            raise SourceUnavailable("CP_PROJECTION_SCHEMA")
        observed = epoch(result.get("observed_at"))
        until = result.get("scan_until")
        end = epoch(until)
        if abs(observed-self.clock()) > 30 or end > observed or cursor is not None and end < epoch(cursor["watermark"]):
            raise SourceUnavailable("SOURCE_CLOCK_INVALID")
        rows = result["rows"]
        baseline, truncated = cursor is None, len(rows) > MAX_ROWS
        selected = rows[:MAX_ROWS]
        incidents, skipped, context_incomplete, audit_only = [], 0, 0, 0
        unsafe_ids = []
        keys = []
        for row in selected:
            if not isinstance(row, dict):
                raise SourceUnavailable("CP_PROJECTION_SCHEMA")
            try:
                key = [row["received_at"], row["device_key"], row["event_id"]]
                key_at = epoch(key[0])
                if key_at > end or not HEX32.fullmatch(key[1]) or not HEX32.fullmatch(key[2]):
                    raise ValueError("INVALID_ROW_CURSOR")
                keys.append(key)
                item = smart_record(row, observed) if self.smart else normalize(row, observed)
                if item is None:
                    audit_only += 1
                    continue
                incidents.append(item)
                if self.smart:
                    continue
                contexts = row.get("context", [])
                if not isinstance(contexts, list) or len(contexts) > len(item["context"]) or any(entry["code"] == "OTHER_CODE" or entry["observer"] == "UNKNOWN_OBSERVER" for entry in item["context"]):
                    context_incomplete += 1
            except (ValueError, TypeError, KeyError):
                skipped += 1
                unsafe_ids.append(hashlib.sha256(json.dumps({key:row.get(key) for key in ("device_key","event_id","received_at")},sort_keys=True).encode()).hexdigest())
        if skipped:
            raise SourceUnavailable("CP_PROJECTION_RECORD_UNSAFE", unsafe_count=skipped,
                                    record_digest=hashlib.sha256("".join(sorted(unsafe_ids)).encode()).hexdigest())
        if keys != sorted(keys, reverse=baseline) or len({tuple(v) for v in keys}) != len(keys):
            raise SourceUnavailable("CP_PROJECTION_ORDER")
        if baseline:
            next_cursor = {"baseline_at": until, "watermark": until}
        elif truncated:
            if len(keys) != len(selected):
                raise SourceUnavailable("CP_PROJECTION_CURSOR_UNSAFE")
            next_cursor = {"baseline_at": cursor["baseline_at"], "watermark": cursor["watermark"], "until": until, "after": keys[-1]}
        else:
            next_cursor = {"baseline_at": cursor["baseline_at"], "watermark": until}
        validate_cursor(next_cursor, observed)
        return {"schema": 1, "source": "cp_schema13_smart_v1" if self.smart else "cp_schema13_langame", "source_ok": True, "observed_at": observed,
                "scope": hashlib.sha256(("club-alert-scope:v1:"+self.owner).encode()).hexdigest(),
                "input_cursor": json.loads(json.dumps(cursor)),
                "baseline": baseline, "incidents": incidents, "cursor": next_cursor,
                "truncated": truncated and not baseline, "skipped_unsafe": skipped,
                "coverage": {"overlap_seconds": OVERLAP_SECONDS, "settle_seconds": SETTLE_SECONDS,
                             "bootstrap_truncated": baseline and truncated, "query_rows": len(selected),
                             "context_incomplete_incidents": context_incomplete, "audit_only_rows": audit_only,
                             "cause_evidence": "UNKNOWN", "pc_label": "REPORTED_NAME_WITH_DEVICE_HASH_SUFFIX"}}
