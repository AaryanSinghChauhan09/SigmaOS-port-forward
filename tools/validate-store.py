#!/usr/bin/env python3
"""Validate a SigmaOS port-forwards store file.

Mirrors the normalization rules in Service.qml::normalizeForward() and the
schema in port-forwards.schema.json. Exits 0 on success, 1 on any error.

Usage: validate-store.py <store.json> [...more stores]
"""

import json
import re
import sys

ID_RE = re.compile(r"^[A-Za-z0-9._-]*$")
KNOWN_FIELDS = {"id", "label", "localPort", "sshTarget", "remoteHost",
                "remotePort", "autostart", "extraOptions"}
STRING_FIELDS = {"label", "remoteHost", "extraOptions"}


def is_port(v):
    return isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= 65535


def validate(store_path):
    errors = []
    try:
        with open(store_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        return [f"{store_path}: cannot parse JSON: {exc}"]

    if not isinstance(data, dict):
        return [f"{store_path}: top level must be an object"]

    version = data.get("version")
    if version is not None and version != 1:
        errors.append(f"{store_path}: unsupported version {version!r} (expected 1)")

    forwards = data.get("forwards")
    if not isinstance(forwards, list):
        errors.append(f"{store_path}: 'forwards' must be an array")
        return errors

    seen_ids = set()
    for i, raw in enumerate(forwards):
        where = f"{store_path}: forwards[{i}]"
        if not isinstance(raw, dict):
            errors.append(f"{where}: must be an object")
            continue

        unknown = set(raw) - KNOWN_FIELDS
        for key in sorted(unknown):
            errors.append(f"{where}: unknown field {key!r}")

        fid = raw.get("id", "")
        if not isinstance(fid, str):
            errors.append(f"{where}: 'id' must be a string")
        else:
            if not ID_RE.match(fid):
                errors.append(
                    f"{where}: 'id' {fid!r} has unsafe characters "
                    "(allowed: A-Za-z0-9._-)")
            if fid in seen_ids:
                errors.append(f"{where}: duplicate id {fid!r}")
            seen_ids.add(fid)

        if not is_port(raw.get("localPort")):
            errors.append(f"{where}: 'localPort' must be an integer 1-65535")

        target = raw.get("sshTarget")
        if not isinstance(target, str) or not target.strip():
            errors.append(f"{where}: 'sshTarget' must be a non-empty string")

        if "remotePort" in raw and raw["remotePort"] is not None \
                and not is_port(raw["remotePort"]):
            errors.append(f"{where}: 'remotePort' must be an integer 1-65535")

        for key in STRING_FIELDS:
            if key in raw and not isinstance(raw[key], str):
                errors.append(f"{where}: '{key}' must be a string")

        if "autostart" in raw and not isinstance(raw["autostart"], bool):
            errors.append(f"{where}: 'autostart' must be a boolean")

    return errors


def main(argv):
    if len(argv) < 2:
        print("usage: validate-store.py <store.json> [...]", file=sys.stderr)
        return 2
    all_errors = []
    for path in argv[1:]:
        all_errors.extend(validate(path))
    for err in all_errors:
        print(f"ERROR: {err}", file=sys.stderr)
    if all_errors:
        print(f"{len(all_errors)} error(s)", file=sys.stderr)
        return 1
    print(f"OK: {len(argv) - 1} store file(s) valid")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
