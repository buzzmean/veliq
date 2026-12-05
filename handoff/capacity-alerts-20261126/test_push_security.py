"""Изолированные проверки транспорта и managed credential; без сети/секретов."""
from __future__ import annotations

import errno
import io
import json
import os
import pathlib
import stat
import struct
import sys
import tempfile
import threading
import time
import traceback
import types
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import credentials
from push_transport import MAX_RESPONSE, NoRedirect, PushClient, PushError

TOKEN = "123456:" + "fixture_token_" * 3
BOT = {"id": 123456, "is_bot": True, "username": "veliq_capacity_bot"}
CHAT = {"id": 42, "type": "private"}


def answer(result):
    return json.dumps({"ok": True, "result": result}).encode()


class Response(io.BytesIO):
    def __init__(self, body, status=200):
        super().__init__(body)
        self.status = status


class Opener:
    def __init__(self, *items):
        self.items, self.requests = list(items), []

    def open(self, request, *, timeout):
        self.requests.append((request, timeout))
        if not self.items:
            raise AssertionError("fixture exhausted")
        item = self.items.pop(0)
        if isinstance(item, Exception):
            raise item
        return item if isinstance(item, Response) else Response(item)


def ready_client(*extra, stop=None):
    opener = Opener(answer(BOT), answer(CHAT), *extra)
    client = PushClient(TOKEN, [42], stop or threading.Event(), opener=opener)
    client.preflight()
    return client, opener


def acl(*, directory=False, named_uid=None, named_permissions=None,
        group_permissions=0, other_permissions=0, extra=()):
    permissions = 5 if directory else 4
    entries = [(1, permissions, 0xFFFFFFFF)]
    if named_uid is not None:
        entries.append((2, permissions if named_permissions is None else named_permissions, named_uid))
    entries.extend([(4, group_permissions, 0xFFFFFFFF), (16, permissions, 0xFFFFFFFF),
                    (32, other_permissions, 0xFFFFFFFF)])
    entries.extend(extra)
    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in entries)


class PushTests(unittest.TestCase):
    def test_preflight_and_send_only_private_methods(self):
        client, opener = ready_client(answer({"message_id": 8, "chat": CHAT}))
        self.assertEqual(client.send(42, "ПК13: связь прервана, причина не установлена."), 8)
        self.assertEqual([r.full_url.rsplit("/", 1)[1] for r, _ in opener.requests],
                         ["getMe", "getChat", "sendMessage"])
        self.assertTrue(all(timeout == 7 for _, timeout in opener.requests))
        sent = json.loads(opener.requests[-1][0].data)
        self.assertEqual(sent["chat_id"], 42)
        self.assertNotIn("parse_mode", sent)
        self.assertTrue(sent["link_preview_options"]["is_disabled"])

    def test_invalid_tokens_and_acl(self):
        for token in ("", "SECRET", TOKEN + "/getUpdates", None):
            with self.subTest(token=bool(token)), self.assertRaises(PushError):
                PushClient(token, [42], threading.Event())
        for chats in ([], [-1], [True], [42, 42], [2**63], None, "42"):
            with self.subTest(chats=chats), self.assertRaises(PushError):
                PushClient(TOKEN, chats, threading.Event())

    def test_wrong_bot_cannot_send(self):
        for me in ({**BOT, "username": "wrong_bot"}, {**BOT, "is_bot": False},
                   {**BOT, "id": True}, None):
            with self.subTest(me=me):
                opener = Opener(answer(me))
                client = PushClient(TOKEN, [42], threading.Event(), opener=opener)
                with self.assertRaisesRegex(PushError, "BOT_IDENTITY_MISMATCH"):
                    client.preflight()
                self.assertEqual(len(opener.requests), 1)
                self.assertIsNone(client.bot_id)

    def test_nonprivate_or_different_chat_rejected(self):
        for chat in ({**CHAT, "type": "group"}, {**CHAT, "id": 43},
                     {**CHAT, "id": "42"}, None):
            with self.subTest(chat=chat):
                opener = Opener(answer(BOT), answer(chat))
                client = PushClient(TOKEN, [42], threading.Event(), opener=opener)
                with self.assertRaisesRegex(PushError, "PRIVATE_CHAT_MISMATCH"):
                    client.preflight()

    def test_every_allowed_chat_preflighted(self):
        opener = Opener(answer(BOT), answer(CHAT), answer({"id": 43, "type": "private"}))
        client = PushClient(TOKEN, [43, 42], threading.Event(), opener=opener)
        self.assertEqual(client.preflight(), BOT["id"])
        self.assertEqual([json.loads(r.data).get("chat_id") for r, _ in opener.requests],
                         [None, 42, 43])

    def test_preflight_required_and_foreign_send_never_posts(self):
        client = PushClient(TOKEN, [42], threading.Event(), opener=Opener())
        with self.assertRaisesRegex(PushError, "PREFLIGHT_REQUIRED"):
            client.send(42, "report")
        for chat in (43, -42, True, "42"):
            client, opener = ready_client()
            with self.subTest(chat=chat), self.assertRaises(PushError):
                client.send(chat, "report")
            self.assertEqual(len(opener.requests), 2)

    def test_polling_and_webhook_methods_refused_without_network(self):
        for method in ("getUpdates", "setWebhook", "deleteWebhook", "editMessageText", "getWebhookInfo"):
            opener = Opener()
            client = PushClient(TOKEN, [42], threading.Event(), opener=opener)
            with self.subTest(method=method), self.assertRaisesRegex(PushError, "METHOD_NOT_ALLOWED"):
                client._call(method)
            self.assertFalse(opener.requests)

    def test_ack_requires_message_and_matching_private_chat(self):
        for result in ({"message_id": 8, "chat": {**CHAT, "id": 43}},
                       {"message_id": 8, "chat": {**CHAT, "type": "channel"}},
                       {"message_id": True, "chat": CHAT}, {"message_id": 0, "chat": CHAT},
                       {"message_id": 8}, None):
            client, _ = ready_client(answer(result))
            with self.subTest(result=result), self.assertRaises(PushError) as error:
                client.send(42, "report")
            self.assertTrue(error.exception.fatal)

    def test_message_limit_counts_utf16_and_prevents_secret_echo(self):
        for text in ("", " ", "x\x00", TOKEN, "x" * 4097, "😀" * 2049, "\ud800", None):
            client, opener = ready_client()
            with self.subTest(kind=type(text).__name__), self.assertRaisesRegex(PushError, "MESSAGE_INVALID"):
                client.send(42, text)
            self.assertEqual(len(opener.requests), 2)
        client, _ = ready_client(answer({"message_id": 1, "chat": CHAT}))
        self.assertEqual(client.send(42, "😀" * 2048), 1)

    def test_429_requires_valid_delay_and_keeps_delivery_unacknowledged(self):
        body = json.dumps({"ok": False, "error_code": 429, "parameters": {"retry_after": 7},
                           "description": TOKEN}).encode()
        client, _ = ready_client(Response(body, 429))
        before = time.monotonic()
        with self.assertRaises(PushError) as error:
            client.send(42, "report")
        self.assertEqual(error.exception.code, "TELEGRAM_RATE_LIMIT")
        self.assertEqual(error.exception.retry_after, 7)
        self.assertFalse(error.exception.fatal)
        self.assertGreaterEqual(client._not_before, before + 7)
        for delay in (None, True, 0, -1, 86401, "7"):
            invalid = json.dumps({"ok": False, "error_code": 429,
                                  "parameters": {"retry_after": delay}}).encode()
            client, _ = ready_client(Response(invalid, 429))
            with self.subTest(delay=delay), self.assertRaisesRegex(PushError, "TELEGRAM_RATE_RESPONSE_INVALID"):
                client.send(42, "report")

    def test_rate_wait_is_interruptible(self):
        client, opener = ready_client()
        client._not_before = client.clock() + 500
        client.stop.set()
        before = time.monotonic()
        with self.assertRaisesRegex(PushError, "STOPPED"):
            client.send(42, "report")
        self.assertLess(time.monotonic() - before, 0.2)
        self.assertEqual(len(opener.requests), 2)

    def test_network_http_errors_never_expose_authenticated_url_or_body(self):
        secrets = "https://api.telegram.org/bot" + TOKEN + "/sendMessage SECRET"
        for remote in (urllib.error.URLError(secrets), OSError(secrets), RuntimeError(secrets),
                       urllib.error.HTTPError(secrets, 503, secrets, {}, io.BytesIO(secrets.encode()))):
            client, _ = ready_client(remote)
            try:
                client.send(42, "report")
            except PushError as error:
                rendered = "".join(traceback.format_exception(error))
                self.assertNotIn(TOKEN, rendered)
                self.assertNotIn("SECRET", rendered)
                self.assertNotIn("api.telegram.org", rendered)
                self.assertFalse(error.fatal)
            else:
                self.fail("network error accepted")

    def test_response_errors_are_bounded_and_sanitized(self):
        fixtures = [Response((TOKEN + "SECRET").encode()), Response(b"x" * (MAX_RESPONSE + 1)),
                    Response(answer(BOT), 302), Response(b'{"ok":true}'),
                    Response(b'{"ok":1,"result":{}}'), Response(b'{"ok":false,"error_code":true}')]
        for response in fixtures:
            client, _ = ready_client(response)
            with self.assertRaises(PushError) as error:
                client.send(42, "report")
            self.assertTrue(error.exception.fatal)
            self.assertNotIn(TOKEN, str(error.exception))

    def test_http_error_status_body_uses_same_decoder(self):
        for code, expected in ((401, "TOKEN_REJECTED"), (403, "BOT_FORBIDDEN"),
                               (409, "PUSH_CONFLICT"), (400, "TELEGRAM_REJECTED")):
            body = json.dumps({"ok": False, "error_code": code, "description": TOKEN}).encode()
            remote = urllib.error.HTTPError("https://invalid/" + TOKEN, code, TOKEN, {}, io.BytesIO(body))
            client, _ = ready_client(remote)
            with self.subTest(code=code), self.assertRaisesRegex(PushError, expected) as error:
                client.send(42, "report")
            self.assertTrue(error.exception.fatal)

    def test_default_transport_refuses_redirects(self):
        client = PushClient(TOKEN, [42], threading.Event())
        handlers = [h for h in client._opener.handlers if isinstance(h, NoRedirect)]
        self.assertEqual(len(handlers), 1)
        self.assertIsNone(handlers[0].redirect_request(None, None, 302, "", {}, "https://other/"))


class CredentialTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.temporary.name) / "credentials"
        self.directory = self.root / "veliq-incident-alerts.service"
        self.directory.mkdir(parents=True)
        self.file = self.directory / "telegram_token"
        self.file.write_text(TOKEN)
        self.file.chmod(0o440)
        self.directory.chmod(0o550)
        self.real_fstat = os.fstat
        self.root_patch = mock.patch.object(credentials, "_CREDENTIAL_ROOT", self.root)
        self.root_patch.start()
        self.stat_patch = mock.patch.object(credentials.os, "fstat", side_effect=self.root_stat)
        self.stat_patch.start()
        self.acl_patch = mock.patch.object(credentials.os, "getxattr", side_effect=self.readonly_acl)
        self.acl_patch.start()

    def root_stat(self, fd):
        info = self.real_fstat(fd)
        return types.SimpleNamespace(st_mode=info.st_mode, st_uid=0,
                                     st_gid=0, st_nlink=info.st_nlink)

    def readonly_acl(self, fd, name):
        self.assertEqual(name, "system.posix_acl_access")
        return acl(directory=stat.S_ISDIR(self.real_fstat(fd).st_mode), named_uid=os.geteuid())

    def tearDown(self):
        self.acl_patch.stop()
        self.stat_patch.stop()
        self.root_patch.stop()
        self.directory.chmod(0o700)
        self.temporary.cleanup()

    def test_real_fd_relative_read_with_root440_current_service_readonly_acl(self):
        self.assertEqual(credentials.load_credential(), TOKEN)

    def test_no_acl_files400_and600_supported(self):
        self.acl_patch.stop()
        with mock.patch.object(credentials.os, "getxattr", side_effect=OSError(errno.ENODATA, "no acl")):
            for mode in (0o400, 0o600):
                self.file.chmod(mode)
                self.assertEqual(credentials.load_credential(), TOKEN)

    def test_wrong_environment_role_cannot_select_another_file(self):
        with mock.patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": "/tmp/foreign-service"}):
            self.assertEqual(credentials.load_credential(), TOKEN)
        with self.assertRaises(TypeError):
            credentials.load_credential("/tmp/foreign-service")

    def test_named_foreign_user_or_group_rejected(self):
        for raw in (acl(named_uid=os.geteuid() + 1),
                    acl(named_uid=os.geteuid(), extra=((8, 4, os.getegid()),))):
            with self.subTest(raw=raw), mock.patch.object(credentials.os, "getxattr", return_value=raw):
                with self.assertRaisesRegex(PushError, "CREDENTIAL_ACL_PRINCIPAL"):
                    credentials.load_credential()

    def test_named_write_world_or_group_write_rejected(self):
        bad = (acl(named_uid=os.geteuid(), named_permissions=6),
               acl(other_permissions=4), acl(group_permissions=6))
        for raw in bad:
            with mock.patch.object(credentials.os, "getxattr", return_value=raw):
                with self.assertRaises(PushError):
                    credentials.load_credential()

    def test_acl_structure_unknown_tags_duplicates_and_missing_entries_rejected(self):
        base = acl(named_uid=os.geteuid())
        malformed = (b"", b"bad", struct.pack("<I", 3) + base[4:], base[:-8],
                     base + struct.pack("<HHI", 32, 0, 0xFFFFFFFF),
                     base + struct.pack("<HHI", 64, 4, 0xFFFFFFFF),
                     base[:4] + base[4:20] + base[28:])
        for raw in malformed:
            with self.subTest(length=len(raw)), mock.patch.object(credentials.os, "getxattr", return_value=raw):
                with self.assertRaises(PushError):
                    credentials.load_credential()

    def test_unreadable_acl_is_not_silently_ignored(self):
        with mock.patch.object(credentials.os, "getxattr", side_effect=OSError(errno.EACCES, TOKEN)):
            with self.assertRaisesRegex(PushError, "CREDENTIAL_ACL_UNAVAILABLE") as error:
                credentials.load_credential()
            self.assertNotIn(TOKEN, str(error.exception))

    def test_modes_and_owner_rejected(self):
        for mode in (0o444, 0o640, 0o660, 0o644):
            self.file.chmod(mode)
            with self.subTest(mode=oct(mode)), self.assertRaises(PushError):
                credentials.load_credential()
        self.file.chmod(0o440)
        def foreign(fd):
            info = self.root_stat(fd)
            if stat.S_ISDIR(info.st_mode):
                info.st_uid = os.geteuid() + 1
            return info
        with mock.patch.object(credentials.os, "fstat", side_effect=foreign):
            with self.assertRaises(PushError):
                credentials.load_credential()

    def test_directory_and_file_symlink_rejected(self):
        self.directory.chmod(0o700)
        self.file.unlink()
        target = self.root / "other-token"
        target.write_text(TOKEN)
        self.file.symlink_to(target)
        with self.assertRaisesRegex(PushError, "CREDENTIAL_UNAVAILABLE"):
            credentials.load_credential()
        self.file.unlink()
        self.directory.rmdir()
        actual = self.root / "foreign-unit"
        actual.mkdir()
        self.directory.symlink_to(actual, target_is_directory=True)
        with self.assertRaises(PushError):
            credentials.load_credential()
        self.directory.unlink()
        self.directory.mkdir()

    def test_hardlink_and_fifo_rejected_without_blocking(self):
        self.directory.chmod(0o700)
        os.link(self.file, self.root / "second-link")
        with self.assertRaisesRegex(PushError, "CREDENTIAL_FILE_PERMISSIONS"):
            credentials.load_credential()
        self.file.unlink()
        os.mkfifo(self.file)
        before = time.monotonic()
        with self.assertRaisesRegex(PushError, "CREDENTIAL_FILE_PERMISSIONS"):
            credentials.load_credential()
        self.assertLess(time.monotonic() - before, 0.5)

    def test_oversize_invalid_format_and_unavailable_file_are_sanitized(self):
        self.directory.chmod(0o700)
        self.file.chmod(0o600)
        for raw in (b"x" * 257, b"SECRET", b"\xff"):
            self.file.write_bytes(raw)
            with self.subTest(size=len(raw)), self.assertRaises(PushError) as error:
                credentials.load_credential()
            self.assertNotIn("SECRET", str(error.exception))
        self.file.unlink()
        with self.assertRaisesRegex(PushError, "CREDENTIAL_UNAVAILABLE"):
            credentials.load_credential()

    def test_original_source_reader_remains_strict(self):
        self.file.chmod(0o640)
        with self.assertRaisesRegex(PushError, "PRIVATE_FILE_PERMISSIONS"):
            credentials.private_read(self.file, 256)
        self.file.chmod(0o600)
        self.assertEqual(credentials.private_read(self.file, 256), TOKEN.encode())
        for limit in (0, -2, True, 2**30):
            with self.assertRaises(PushError):
                credentials.private_read(self.file, limit)

    def test_group_read_config_acl_cannot_grant_foreign_principal(self):
        self.file.chmod(0o640)
        with mock.patch.object(credentials.os, "getxattr", return_value=acl(named_uid=os.geteuid() + 1)):
            with self.assertRaisesRegex(PushError, "CREDENTIAL_ACL_PRINCIPAL"):
                credentials.private_read(self.file, 256, allow_group_read=True)


if __name__ == "__main__":
    unittest.main()
