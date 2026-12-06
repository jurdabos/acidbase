"""Tests for :mod:`acidbase.security.lockfiles`."""

from __future__ import annotations

from acidbase.security.lockfiles import pnpm_lock_version

_V9 = """\
lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      yaml:
        specifier: ^2.8.1
        version: 2.8.3

packages:

  '@types/node@22.1.0':
    resolution: {integrity: sha512-a}

  yaml@1.10.2:
    resolution: {integrity: sha512-b}

  yaml@2.8.3:
    resolution: {integrity: sha512-c}

snapshots:

  yaml@1.10.2: {}

  yaml@2.8.3: {}
"""


def test_pnpm_lock_version_returns_the_lowest_resolved_copy():
    """Every copy pnpm keeps counts, so the lowest one decides whether the advisory is closed."""
    assert pnpm_lock_version(_V9, "yaml") == "1.10.2"


def test_pnpm_lock_version_reads_scoped_names_and_ignores_case():
    """Quoted scoped keys resolve, and names compare case-insensitively like the npm readers."""
    assert pnpm_lock_version(_V9, "@types/node") == "22.1.0"
    assert pnpm_lock_version(_V9, "YAML") == "1.10.2"


def test_pnpm_lock_version_returns_none_for_absent_dep_or_bad_yaml():
    """A missing dep and unparseable content both return None instead of raising."""
    assert pnpm_lock_version(_V9, "lodash") is None
    assert pnpm_lock_version("packages: [unclosed", "yaml") is None
    assert pnpm_lock_version("", "yaml") is None


def test_pnpm_lock_version_strips_lockfile_6_slashes_and_peer_suffixes():
    """Lockfile 6.0 keys start with a slash and may carry peer resolutions in parentheses."""
    content = (
        "lockfileVersion: '6.0'\n"
        "packages:\n"
        "  /react-dom@18.2.0(react@18.2.0):\n"
        "    resolution: {integrity: sha512-a}\n"
        "  /@scope/pkg@1.2.3:\n"
        "    resolution: {integrity: sha512-b}\n"
    )
    assert pnpm_lock_version(content, "react-dom") == "18.2.0"
    assert pnpm_lock_version(content, "@scope/pkg") == "1.2.3"


def test_pnpm_lock_version_reads_pre_6_slash_separated_keys():
    """Formats before 6.0 separate name and version with a slash and peers with an underscore."""
    content = (
        "lockfileVersion: 5.4\n"
        "packages:\n"
        "  /yaml/2.8.1:\n"
        "    resolution: {integrity: sha512-a}\n"
        "  /@types/node/22.1.0_typescript@5.9.3:\n"
        "    resolution: {integrity: sha512-b}\n"
    )
    assert pnpm_lock_version(content, "yaml") == "2.8.1"
    assert pnpm_lock_version(content, "@types/node") == "22.1.0"


def test_pnpm_lock_version_passes_over_git_sources():
    """A git source is no version: a registry copy wins, and alone it comes back as written, never as patched."""
    mixed = (
        "lockfileVersion: '9.0'\n"
        "packages:\n"
        "  luna@https://codeload.github.com/Inrixia/TidaLuna/tar.gz/abc:\n"
        "    resolution: {tarball: https://codeload.github.com/Inrixia/TidaLuna/tar.gz/abc}\n"
        "  luna@1.0.0:\n"
        "    resolution: {integrity: sha512-a}\n"
    )
    assert pnpm_lock_version(mixed, "luna") == "1.0.0"
    git_only = (
        "lockfileVersion: '9.0'\n"
        "packages:\n"
        "  luna@https://codeload.github.com/Inrixia/TidaLuna/tar.gz/abc:\n"
        "    resolution: {tarball: https://codeload.github.com/Inrixia/TidaLuna/tar.gz/abc}\n"
    )
    assert pnpm_lock_version(git_only, "luna") == "https://codeload.github.com/Inrixia/TidaLuna/tar.gz/abc"


def test_pnpm_lock_version_reads_every_yaml_document():
    """A lockfile written as several YAML documents is searched in full."""
    content = (
        "lockfileVersion: '9.0'\n"
        "importers: {}\n"
        "---\n"
        "lockfileVersion: '9.0'\n"
        "packages:\n"
        "  yaml@2.8.3:\n"
        "    resolution: {integrity: sha512-a}\n"
    )
    assert pnpm_lock_version(content, "yaml") == "2.8.3"
