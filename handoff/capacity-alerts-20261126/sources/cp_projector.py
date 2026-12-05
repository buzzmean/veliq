#!/usr/bin/env python3
"""HOSTKEY root oneshot: project one authorized owner to a sanitized atomic inbox."""

import argparse
import grp
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
import tempfile

_source_path = Path(__file__).resolve().with_name("cp_source.py")
_source = sys.modules.get("cp_source")
if _source is None or Path(_source.__file__).resolve() != _source_path:
    _spec = importlib.util.spec_from_file_location("_veliq_cp_source", _source_path)
    _source = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_source)
CPSource, MAX_BYTES = _source.CPSource, _source.MAX_BYTES
SourceUnavailable, validate_cursor = _source.SourceUnavailable, _source.validate_cursor


def read_json(path, limit, *, trusted=False):
    path = Path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise SourceUnavailable("SOURCE_INPUT_FILE_INVALID")
        if trusted and (info.st_uid != 0 or info.st_mode & 0o077):
            raise SourceUnavailable("SOURCE_CONFIG_PROTECTION_REQUIRED")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(limit+1)
        if len(raw) > limit:
            raise SourceUnavailable("SOURCE_INPUT_LIMIT")
        return json.loads(raw)
    finally:
        os.close(fd)


def read_request(path):
    try:
        request = read_json(path, 4096)
    except FileNotFoundError:
        return None
    if not isinstance(request, dict) or set(request) != {"schema", "cursor"} or type(request["schema"]) is not int or request["schema"] != 1:
        raise SourceUnavailable("SOURCE_REQUEST_SCHEMA")
    return validate_cursor(request["cursor"])


def write_snapshot(path, value, group_id, *, owner_uid=0):
    path = Path(path)
    parent = path.parent
    parent_info = parent.stat()
    if parent.resolve() != parent or parent_info.st_uid != owner_uid or parent_info.st_gid != group_id or parent_info.st_mode & 0o777 != 0o750 or not stat.S_ISDIR(parent_info.st_mode):
        raise SourceUnavailable("SNAPSHOT_DIRECTORY_UNSAFE")
    try:
        previous = path.lstat()
    except FileNotFoundError:
        previous = None
    if previous is not None and (not stat.S_ISREG(previous.st_mode) or previous.st_uid != owner_uid):
        raise SourceUnavailable("SNAPSHOT_DESTINATION_UNSAFE")
    payload = (json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":"))+"\n").encode()
    if len(payload) > MAX_BYTES:
        raise SourceUnavailable("SNAPSHOT_LIMIT")
    temporary = None
    try:
        fd, temporary = tempfile.mkstemp(prefix=".snapshot-", dir=parent)
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o640)
            os.fchown(stream.fileno(), owner_uid, group_id)
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        temporary = None
        directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if temporary is not None:
            os.unlink(temporary)


def run(config_path):
    if os.geteuid() != 0:
        raise SourceUnavailable("PROJECTOR_ROOT_REQUIRED")
    config = read_json(config_path, 16384, trusted=True)
    smart = config.pop("enable_smart_telemetry_v1", False) if isinstance(config, dict) else False
    if type(smart) is not bool:
        raise SourceUnavailable("SOURCE_CONFIG_SCHEMA")
    required = {"schema", "owner_account_id", "expected_hostname", "request_file", "snapshot_file", "snapshot_group"}
    if not isinstance(config, dict) or set(config) != required or type(config["schema"]) is not int or config["schema"] != 1:
        raise SourceUnavailable("SOURCE_CONFIG_SCHEMA")
    for key in ("request_file", "snapshot_file"):
        value = config[key]
        if not isinstance(value, str) or len(value) > 512 or not Path(value).is_absolute() or ".." in Path(value).parts:
            raise SourceUnavailable("SOURCE_CONFIG_PATH")
    if config["request_file"] == config["snapshot_file"]:
        raise SourceUnavailable("SOURCE_CONFIG_PATH")
    if not isinstance(config["snapshot_group"], str) or not config["snapshot_group"] or len(config["snapshot_group"]) > 64:
        raise SourceUnavailable("SOURCE_GROUP_REQUIRED")
    group = grp.getgrnam(config["snapshot_group"]).gr_gid
    cursor = read_request(config["request_file"])
    snapshot = CPSource(config["owner_account_id"], config["expected_hostname"], smart=smart).poll(cursor)
    write_snapshot(config["snapshot_file"], snapshot, group)
    return {"ok": True, "incidents": len(snapshot["incidents"]), "baseline": snapshot["baseline"],
            "truncated": snapshot["truncated"], "skipped_unsafe": snapshot["skipped_unsafe"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(run(args.config)))
        return 0
    except SourceUnavailable as error:
        print(json.dumps({"error":str(error), **error.details}), file=sys.stderr)
    except (OSError, ValueError, TypeError, KeyError):
        print("CP_PROJECTOR_FAILED", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
