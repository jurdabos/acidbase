"""
Reads resolved package versions from pnpm lockfiles.

The patcher checks a project's own ``pnpm-lock.yaml`` before and after a bump, and the verifier checks the copy on
origin, so both parse it through :func:`pnpm_lock_version`. A dependency counts at its lowest resolved version: pnpm
keeps every version that some dependent asks for, and any copy left below the patched release keeps the advisory open.
"""

from __future__ import annotations

from typing import Any, Optional

import yaml
from packaging.version import InvalidVersion, Version

# Using libyaml's loader when PyYAML ships it, since a lockfile can run to megabytes
_YAML_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def _uses_slash_keys(lockfile_version: Any) -> bool:
    """
    Returns True for lockfile formats before 6.0, whose package keys separate name and version with a slash.
    """
    try:
        return float(str(lockfile_version)) < 6
    except ValueError:
        return False


def _split_package_key(key: str, *, slash_keys: bool) -> Optional[tuple[str, str]]:
    """
    Returns ``(name, version)`` parsed from one key of a pnpm lockfile's ``packages`` map, or None.

    Lockfile 9.0 writes ``name@1.2.3`` and 6.0 writes ``/name@1.2.3``, both with scoped names such as
    ``@types/node@22.1.0``, and 6.0 may append peer resolutions in parentheses. Formats before 6.0 write
    ``/name/1.2.3``, with peer resolutions after an underscore. A dependency from git, a tarball or the file system
    keeps its source in the version part, which the caller then fails to parse as a version.
    """
    body = key[1:] if key.startswith("/") else key
    if slash_keys:
        parts = body.split("/")
        scoped = body.startswith("@")
        if len(parts) < (3 if scoped else 2):
            return None
        name = f"{parts[0]}/{parts[1]}" if scoped else parts[0]
        version = parts[2] if scoped else parts[1]
        return name, version.split("_", 1)[0]
    at = body.find("@", 1)
    if at <= 0:
        return None
    return body[:at], body[at + 1 :].split("(", 1)[0]


def pnpm_lock_version(content: str, dep_name: str) -> Optional[str]:
    """
    Returns the lowest resolved version of ``dep_name`` in a ``pnpm-lock.yaml`` body, or None when it is absent.

    Names compare case-insensitively, like the npm lockfile readers. Versions that do not parse, such as a git source,
    are passed over; when no version of the dependency parses, the first one found is returned as written, so the
    caller reports it and never takes it for a patched release. Every YAML document in ``content`` is read, and content
    that does not parse as YAML returns None.
    """
    try:
        documents = [doc for doc in yaml.load_all(content, Loader=_YAML_LOADER) if isinstance(doc, dict)]
    except yaml.YAMLError:
        return None
    target = dep_name.casefold()
    lowest: Optional[tuple[Version, str]] = None
    first_raw: Optional[str] = None
    for document in documents:
        packages = document.get("packages") or {}
        if not isinstance(packages, dict):
            continue
        slash_keys = _uses_slash_keys(document.get("lockfileVersion"))
        for key in packages:
            parsed = _split_package_key(str(key), slash_keys=slash_keys)
            if parsed is None or parsed[0].casefold() != target:
                continue
            raw = parsed[1]
            first_raw = first_raw or raw
            try:
                version = Version(raw)
            except InvalidVersion:
                continue
            if lowest is None or version < lowest[0]:
                lowest = (version, raw)
    return lowest[1] if lowest is not None else first_raw
