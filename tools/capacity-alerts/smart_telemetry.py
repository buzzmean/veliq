"""Оконные технические уведомления. Один владелец и один последовательный Dispatcher."""
from __future__ import annotations

import hashlib
import re
from types import SimpleNamespace

CRITICAL = {"VELIQ_PANIC", "HIGH_CPU_SUSTAINED", "HIGH_RAM_SUSTAINED",
            "DRIVER_STOP_UNCONFIRMED", "UPDATE_ROLLBACK"}
MAX_MEMBERS = 32768
MAX_RECENT = 65536
MAX_BUCKETS = 512
MAX_OUTBOX = 128


def digest(*values):
    return hashlib.sha256("|".join(values).encode("ascii")).hexdigest()


def validate(row):
    patterns = {"device": "[0-9a-f]{32}", "id": "[0-9a-f]{64}",
                "pc": "PC[0-9]{1,6}|DEVICE", "version": r"[0-9]{1,4}(?:\.[0-9]{1,8}){1,3}|UNKNOWN",
                "code": "[A-Z0-9_]{1,64}", "component": "[A-Z0-9_]{1,32}"}
    for key, pattern in patterns.items():
        if not isinstance(row.get(key), str) or not re.fullmatch(pattern, row[key]):
            raise ValueError("SMART_RECORD_INVALID")
    for key, maximum in (("cpu", 10000), ("ram", 1 << 60)):
        if type(row.get(key)) is not int or not 0 <= row[key] <= maximum:
            raise ValueError("SMART_METRICS_INVALID")


class SmartAggregator:
    def __init__(self, window=300, state=None, save=None):
        self.window = window
        self.state = state if state is not None else {
            "cursor": None, "buckets": {}, "outbox": {}, "seen": {}, "lost": {}}
        self.save = save or (lambda state: None)
        self.members = sum(len(b["pcs"]) for b in self.buckets.values())
        self.members += sum(len(a["links"]) for a in self.state["outbox"].values())
        self.pruned = 0
        self.last_checkpoint = 0

    @property
    def buckets(self):
        return self.state["buckets"]

    @property
    def cursor(self):
        return self.state["cursor"]

    @property
    def initialized(self):
        return self.cursor is not None

    def prune(self, now):
        if now - self.pruned >= 30:
            for name in ("seen", "lost"):
                self.state[name] = {k: v for k, v in self.state[name].items() if v > now}
            self.pruned = now

    def observe(self, now, incidents, *, source_ok, cursor, baseline):
        # Вход уже ограничен страницей проектора. Курсор сохраняется вместе
        # с компактной сводкой, чтобы рестарт не потерял незакрытое окно.
        for row in incidents:
            validate(row)
        self.prune(now)
        blocked = False
        for row in incidents:
            code, component, version = row["code"], row["component"], row["version"]
            device, incident = row["device"], row["id"]
            key = "/".join((component, code, version))
            fingerprint = digest(device, key, "" if code in CRITICAL else incident)
            if self.state["seen"].get(fingerprint, 0) > now:
                continue
            if len(self.state["seen"]) >= MAX_RECENT:
                blocked = True
                break
            if baseline or (code == "CONNECTION_RESTORED" and
                            self.state["lost"].get(incident, 0) <= now):
                self.state["seen"][fingerprint] = now + 3600
                continue
            if key not in self.buckets and len(self.buckets) >= MAX_BUCKETS:
                blocked = True
                break
            bucket = self.buckets.setdefault(key, {"due": now if code in CRITICAL else now + self.window,
                                                    "pcs": {}, "cpu": 0, "ram": 0})
            if device not in bucket["pcs"]:
                if self.members >= MAX_MEMBERS:
                    blocked = True
                    break
                self.members += 1
            bucket["pcs"][device] = [row["pc"], incident]
            bucket["cpu"] = max(bucket["cpu"], row["cpu"])
            bucket["ram"] = max(bucket["ram"], row["ram"])
            self.state["seen"][fingerprint] = now + 3600
        if not blocked:
            self.state["cursor"] = cursor
        # Неподтверждённые страницы можно перечитать из PostgreSQL. Перед
        # доставкой и после ACK контрольная точка записывается обязательно.
        if baseline or now - self.last_checkpoint >= 60:
            self.save(self.state)
            self.last_checkpoint = now
        return SimpleNamespace(backpressure=blocked)

    def pending(self, now, *, limit):
        outbox = self.state["outbox"]
        changed = False
        for key, bucket in list(self.buckets.items()):
            if bucket["due"] > now or len(outbox) >= MAX_OUTBOX:
                continue
            component, code, version = key.split("/")
            pcs = bucket["pcs"]
            count = len(pcs)
            network = component in ("NETWORK", "INTERNET", "CONTROL_PLANE", "RELAY", "CLUB_LINK")
            if count and (not network or count >= 2 or code in CRITICAL or code == "CONNECTION_RESTORED"):
                names = sorted({v[0] for v in pcs.values()})
                labels = ", ".join(names[:8]) + (", …" if len(names) > 8 else "")
                level = "Критично" if code in CRITICAL else "Информация" if code == "CONNECTION_RESTORED" else "Предупреждение"
                text = f"{level} · {component} · {code}\nВерсия {version}\nЗатронуто: {count} ПК ({labels})"
                if code.startswith(("HIGH_CPU", "HIGH_RAM")):
                    text += f"\nCPU {bucket['cpu']/100:.2f}% · Working Set {bucket['ram']/(1<<20):.1f} МиБ"
                alert_id = digest(key, str(bucket["due"]), *sorted(v[1] for v in pcs.values()))
                links = [v[1] for v in pcs.values()] if code == "CONNECTION_LOST" else []
                self.members += len(links)
                outbox[alert_id] = {"text": text, "links": links, "critical": code in CRITICAL}
            self.members -= count
            del self.buckets[key]
            changed = True
        if changed:
            self.save(self.state)
        order = sorted(outbox, key=lambda k: not outbox[k]["critical"])
        return [SimpleNamespace(id=k, text=outbox[k]["text"]) for k in order[:limit]]

    def ack(self, alert_id, now):
        alert = self.state["outbox"].pop(alert_id)
        self.members -= len(alert["links"])
        for link in alert["links"]:
            if len(self.state["lost"]) >= MAX_MEMBERS:
                del self.state["lost"][next(iter(self.state["lost"]))]
            self.state["lost"][link] = now + 14 * 86400
        self.save(self.state)
