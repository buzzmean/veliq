"""Ограниченная отправка личных уведомлений без второго polling consumer."""
from __future__ import annotations

import json
import contextlib
import re
import threading
import time
import urllib.error
import urllib.request

EXPECTED_USERNAME = "veliq_capacity_bot"
MAX_RESPONSE = 65536
_TOKEN = re.compile(r"[0-9]{5,20}:[A-Za-z0-9_-]{20,100}\Z")


class PushError(Exception):
    """Только локальный код; содержимое удалённых ошибок здесь запрещено."""
    def __init__(self, code, *, retry_after=None, fatal=False):
        if not isinstance(code, str) or not re.fullmatch(r"[A-Z0-9_]{1,64}", code):
            code = "PUSH_INTERNAL_ERROR"
        super().__init__(code)
        self.code, self.retry_after, self.fatal = code, retry_after, bool(fatal)


def positive_int(value):
    return type(value) is int and 0 < value < 2**63


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, newurl):
        return None


class PushClient:
    METHODS = frozenset({"getMe", "getChat", "sendMessage"})

    def __init__(self, token, allowed_chats, stop, *, opener=None, clock=time.monotonic):
        if not isinstance(token, str) or not _TOKEN.fullmatch(token):
            raise PushError("TOKEN_FORMAT", fatal=True)
        try:
            chats = tuple(allowed_chats)
        except (TypeError, ValueError):
            raise PushError("PRIVATE_ACL_INVALID", fatal=True) from None
        if (not 1 <= len(chats) <= 16 or any(not positive_int(v) for v in chats)
                or len(chats) != len(set(chats))):
            raise PushError("PRIVATE_ACL_INVALID", fatal=True)
        self.allowed_chats = frozenset(chats)
        self.stop, self.clock = stop, clock
        self._token = token
        self._base = "https://api.telegram.org/bot" + token + "/"
        self._opener = opener or urllib.request.build_opener(NoRedirect())
        self._mutex = threading.Lock()
        self._not_before = 0.0
        self.bot_id = None
        self.fatal_error = None

    def _error(self, code, *, retry_after=None, fatal=False):
        error = PushError(code, retry_after=retry_after, fatal=fatal)
        if fatal:
            self.fatal_error = error
            self.bot_id = None
            self.stop.set()
        return error

    def _decode(self, raw, status):
        if type(status) is not int or not 100 <= status <= 599:
            raise self._error("TELEGRAM_RESPONSE_INVALID", fatal=True)
        if len(raw) > MAX_RESPONSE:
            raise self._error("TELEGRAM_RESPONSE_LIMIT", fatal=True)
        if 300 <= status < 400:
            raise self._error("TELEGRAM_REDIRECT", fatal=True)
        if 500 <= status <= 599:
            raise self._error("TELEGRAM_TEMPORARY")
        try:
            obj = json.loads(raw)
            if not isinstance(obj, dict) or type(obj.get("ok")) is not bool:
                raise ValueError()
            if obj["ok"] and status == 200:
                return obj["result"]
            code = obj.get("error_code", status)
            if type(code) is not int:
                raise ValueError()
        except (TypeError, ValueError, KeyError):
            raise self._error("TELEGRAM_RESPONSE_INVALID", fatal=True) from None
        if code == 429:
            parameters = obj.get("parameters")
            delay = parameters.get("retry_after") if isinstance(parameters, dict) else None
            if type(delay) is not int or not 1 <= delay <= 86400:
                raise self._error("TELEGRAM_RATE_RESPONSE_INVALID", fatal=True)
            with self._mutex:
                self._not_before = max(self._not_before, self.clock() + delay)
            raise self._error("TELEGRAM_RATE_LIMIT", retry_after=delay)
        if code in (401, 403, 409):
            reason = {401: "TOKEN_REJECTED", 403: "BOT_FORBIDDEN", 409: "PUSH_CONFLICT"}[code]
            raise self._error(reason, fatal=True)
        if 500 <= code <= 599:
            raise self._error("TELEGRAM_TEMPORARY")
        raise self._error("TELEGRAM_REJECTED", fatal=True)

    def _call(self, method, **body):
        if method not in self.METHODS:
            raise self._error("METHOD_NOT_ALLOWED", fatal=True)
        if self.stop.is_set():
            raise PushError("STOPPED")
        with self._mutex:
            delay = max(0.0, self._not_before - self.clock())
        if delay and self.stop.wait(delay):
            raise PushError("STOPPED")
        request = urllib.request.Request(
            self._base + method, data=json.dumps(body, separators=(",", ":")).encode("utf-8"),
            headers={"Content-Type": "application/json"})
        try:
            with self._opener.open(request, timeout=7) as response:
                return self._decode(response.read(MAX_RESPONSE + 1), response.status)
        except urllib.error.HTTPError as exc:
            try:
                return self._decode(exc.read(MAX_RESPONSE + 1), exc.code)
            except PushError as error:
                raise error from None
            except Exception:
                raise self._error("TELEGRAM_UNAVAILABLE") from None
            finally:
                with contextlib.suppress(Exception):
                    exc.close()
        except PushError as error:
            raise error from None
        except Exception:
            # Network libraries may include the full authenticated URL in an
            # exception. Do not propagate or chain that exception.
            raise self._error("TELEGRAM_UNAVAILABLE") from None

    def preflight(self):
        self.bot_id = None
        me = self._call("getMe")
        if (not isinstance(me, dict) or not positive_int(me.get("id"))
                or me.get("is_bot") is not True
                or not isinstance(me.get("username"), str)
                or me["username"].casefold() != EXPECTED_USERNAME):
            raise self._error("BOT_IDENTITY_MISMATCH", fatal=True)
        for chat_id in sorted(self.allowed_chats):
            chat = self._call("getChat", chat_id=chat_id)
            if (not isinstance(chat, dict) or type(chat.get("id")) is not int
                    or chat["id"] != chat_id or chat.get("type") != "private"):
                raise self._error("PRIVATE_CHAT_MISMATCH", fatal=True)
        self.bot_id = me["id"]
        return self.bot_id

    def send(self, chat_id, text):
        if not positive_int(chat_id) or chat_id not in self.allowed_chats:
            raise self._error("PRIVATE_CHAT_NOT_ALLOWED", fatal=True)
        if self.bot_id is None:
            raise self._error("PREFLIGHT_REQUIRED", fatal=True)
        try:
            valid_text = (isinstance(text, str) and bool(text.strip())
                          and len(text.encode("utf-16-le")) // 2 <= 4096
                          and "\x00" not in text and self._token not in text)
        except UnicodeError:
            valid_text = False
        if not valid_text:
            raise self._error("MESSAGE_INVALID", fatal=True)
        result = self._call("sendMessage", chat_id=chat_id, text=text,
                            link_preview_options={"is_disabled": True})
        if not isinstance(result, dict) or not positive_int(result.get("message_id")):
            raise self._error("SEND_CONFIRMATION_INVALID", fatal=True)
        chat = result.get("chat")
        if (not isinstance(chat, dict) or type(chat.get("id")) is not int
                or chat["id"] != chat_id or chat.get("type") != "private"):
            raise self._error("SEND_CONFIRMATION_CHAT_MISMATCH", fatal=True)
        return result["message_id"]
