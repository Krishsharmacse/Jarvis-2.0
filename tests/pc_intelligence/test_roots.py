"""Approved-root resolution tests."""

from __future__ import annotations

from types import SimpleNamespace

from openjarvis.pc_intelligence.config import PCIntelligenceConfig
from openjarvis.pc_intelligence.graph import identity
from openjarvis.pc_intelligence.graph.roots import resolve_roots


def _config(**security) -> PCIntelligenceConfig:
    config = PCIntelligenceConfig()
    for key, value in security.items():
        setattr(config.security, key, value)
    return config


def test_default_config_has_no_authority(tmp_path) -> None:
    config = _config()
    config.project.project_scan_dirs = [str(tmp_path)]
    root_set = resolve_roots(config)
    assert root_set.roots == ()
    assert root_set.authority == "none"
    assert any("no approved roots" in warning for warning in root_set.warnings)


def test_pc_security_roots_are_used(tmp_path) -> None:
    config = _config(allowed_roots=[str(tmp_path)])
    root_set = resolve_roots(config)
    assert root_set.authority == "pc_security"
    assert root_set.as_strings() == [str(tmp_path.resolve())]


def test_platform_roots_used_when_pc_empty(tmp_path) -> None:
    security = SimpleNamespace(allowed_dirs=[str(tmp_path)])
    root_set = resolve_roots(_config(), security_config=security)
    assert root_set.authority == "platform_security"
    assert root_set.roots == (tmp_path.resolve(),)


def test_pc_roots_must_be_inside_platform_roots(tmp_path) -> None:
    inside = tmp_path / "inside"
    inside.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    security = SimpleNamespace(allowed_dirs=[str(inside)])
    config = _config(allowed_roots=[str(outside)])

    root_set = resolve_roots(config, security_config=security)
    assert root_set.roots == ()
    assert root_set.authority == "none"
    assert any("outside" in warning for warning in root_set.warnings)


def test_extra_roots_become_authority_when_unconfigured(tmp_path) -> None:
    root_set = resolve_roots(_config(), extra_roots=[tmp_path])
    assert root_set.authority == "explicit"
    assert root_set.roots == (tmp_path.resolve(),)


def test_extra_roots_outside_authority_are_rejected(tmp_path) -> None:
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    denied = tmp_path / "denied"
    denied.mkdir()
    config = _config(allowed_roots=[str(allowed)])

    root_set = resolve_roots(config, extra_roots=[denied])
    assert root_set.roots == (allowed.resolve(),)
    assert any("outside the approved authority" in w for w in root_set.warnings)


def test_nested_roots_collapse_to_shallowest(tmp_path) -> None:
    child = tmp_path / "child"
    child.mkdir()
    config = _config(allowed_roots=[str(child), str(tmp_path)])

    root_set = resolve_roots(config)
    assert root_set.roots == (tmp_path.resolve(),)


def test_missing_roots_are_dropped(tmp_path) -> None:
    missing = tmp_path / "does-not-exist"
    config = _config(allowed_roots=[str(missing)])
    root_set = resolve_roots(config)
    assert root_set.roots == ()
    assert any("does not exist" in warning for warning in root_set.warnings)


def test_missing_roots_kept_when_not_required(tmp_path) -> None:
    missing = tmp_path / "does-not-exist"
    config = _config(allowed_roots=[str(missing)])
    root_set = resolve_roots(config, must_exist=False)
    assert root_set.roots == (missing.resolve(),)


def test_file_roots_are_dropped(tmp_path) -> None:
    target = tmp_path / "file.txt"
    target.write_text("x", encoding="utf-8")
    config = _config(allowed_roots=[str(target)])
    root_set = resolve_roots(config)
    assert root_set.roots == ()
    assert any("not a directory" in warning for warning in root_set.warnings)


def test_duplicate_roots_are_merged(tmp_path) -> None:
    config = _config(allowed_roots=[str(tmp_path), str(tmp_path)])
    root_set = resolve_roots(config)
    assert len(root_set.roots) == 1


def test_normalize_root_handles_drive_root() -> None:
    assert identity.normalize_root("C:/") == "c:\\"
