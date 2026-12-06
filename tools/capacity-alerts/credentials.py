"""Чтение единственной штатной systemd-копии credential уведомлений."""
from __future__ import annotations

import contextlib
import errno
import os
import pathlib
import re
import stat
import struct

from push_transport import PushError

_CREDENTIAL_ROOT = pathlib.Path("/run/credentials")
_UNIT = "veliq-incident-alerts.service"
_NAME = "telegram_token"
_TOKEN = re.compile(r"[0-9]{5,20}:[A-Za-z0-9_-]{20,100}\Z")


def _parse_token(raw):
    try:
        value = raw.decode("ascii").strip()
    except (UnicodeError, AttributeError):
        raise PushError("TOKEN_FORMAT", fatal=True) from None
    if not _TOKEN.fullmatch(value):
        raise PushError("TOKEN_FORMAT", fatal=True)
    return value


def _credential_acl(fd, *, directory):
    try:
        raw = os.getxattr(fd, "system.posix_acl_access")
    except OSError as exc:
        if exc.errno in (errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP):
            return
        raise PushError("CREDENTIAL_ACL_UNAVAILABLE", fatal=True) from None
    if len(raw) < 4 or (len(raw) - 4) % 8 or len(raw) > 1028:
        raise PushError("CREDENTIAL_ACL_INVALID", fatal=True)
    if struct.unpack_from("<I", raw)[0] != 2:
        raise PushError("CREDENTIAL_ACL_INVALID", fatal=True)
    seen, required, named = set(), {1, 4, 32}, False
    allowed = 5 if directory else 4
    for tag, permissions, qualifier in struct.iter_unpack("<HHI", raw[4:]):
        if permissions & ~7 or (tag, qualifier) in seen:
            raise PushError("CREDENTIAL_ACL_INVALID", fatal=True)
        seen.add((tag, qualifier))
        if tag == 1:
            if qualifier != 0xFFFFFFFF:
                raise PushError("CREDENTIAL_ACL_INVALID", fatal=True)
        elif tag == 2:
            named = True
            if qualifier not in (0, os.geteuid()) or permissions & ~allowed:
                raise PushError("CREDENTIAL_ACL_PRINCIPAL", fatal=True)
        elif tag in (4, 16):
            if qualifier != 0xFFFFFFFF or permissions & ~allowed:
                raise PushError("CREDENTIAL_ACL_PERMISSIONS", fatal=True)
        elif tag == 32:
            if qualifier != 0xFFFFFFFF or permissions:
                raise PushError("CREDENTIAL_ACL_PERMISSIONS", fatal=True)
        else:
            raise PushError("CREDENTIAL_ACL_PRINCIPAL", fatal=True)
        required.discard(tag)
    if required or (named and (16, 0xFFFFFFFF) not in seen):
        raise PushError("CREDENTIAL_ACL_INVALID", fatal=True)


def load_credential():
    """Нет пути/имени/allowlist из argv или environment.

    Исходный root0600 не читается и не ослабляется. Исключение0440 допустимо
    только у фиксированного managed inode с проверенным readonly ACL.
    """
    root_fd = directory_fd = file_fd = None
    try:
        flags = os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW
        root_fd = os.open(_CREDENTIAL_ROOT, flags)
        info = os.fstat(root_fd)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                or info.st_mode & 0o022):
            raise PushError("CREDENTIAL_ROOT_PERMISSIONS", fatal=True)
        directory_fd = os.open(_UNIT, flags, dir_fd=root_fd)
        info = os.fstat(directory_fd)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                or info.st_gid not in (0, os.getegid())
                or info.st_mode & 0o027 or info.st_mode & 0o500 != 0o500):
            raise PushError("CREDENTIAL_DIRECTORY_PERMISSIONS", fatal=True)
        _credential_acl(directory_fd, directory=True)
        file_fd = os.open(_NAME, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                          dir_fd=directory_fd)
        info = os.fstat(file_fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid())
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) not in (0o400, 0o440, 0o600)
                or info.st_gid not in (0, os.getegid())):
            raise PushError("CREDENTIAL_FILE_PERMISSIONS", fatal=True)
        _credential_acl(file_fd, directory=False)
        raw = os.read(file_fd, 257)
        if len(raw) > 256:
            raise PushError("CREDENTIAL_FILE_LIMIT", fatal=True)
        return _parse_token(raw)
    except PushError:
        raise
    except Exception:
        raise PushError("CREDENTIAL_UNAVAILABLE", fatal=True) from None
    finally:
        for fd in (file_fd, directory_fd, root_fd):
            if fd is not None:
                with contextlib.suppress(OSError):
                    os.close(fd)


def private_read(path, limit, *, trusted_uid=0, allow_group_read=False):
    """Строгий leaf-reader защищённой конфигурации, не managed-role exception."""
    if type(limit) is not int or not 1 <= limit <= 16 * 1024 * 1024:
        raise PushError("PRIVATE_FILE_LIMIT", fatal=True)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            denied = 0o037 if allow_group_read else 0o077
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != trusted_uid
                    or info.st_mode & denied or info.st_nlink != 1
                    or info.st_gid not in (0, os.getegid())):
                raise PushError("PRIVATE_FILE_PERMISSIONS", fatal=True)
            _credential_acl(stream.fileno(), directory=False)
            raw = stream.read(limit + 1)
        if len(raw) > limit:
            raise PushError("PRIVATE_FILE_LIMIT", fatal=True)
        return raw
    except PushError:
        raise
    except Exception:
        raise PushError("PRIVATE_FILE_UNAVAILABLE", fatal=True) from None
