"""Policy boundary tests: containment, sensitivity, approval, audit."""

from __future__ import annotations

import pytest

from openjarvis.pc_intelligence.config import PCIntelligenceConfig
from openjarvis.pc_intelligence.graph import identity
from openjarvis.pc_intelligence.security import policy as policy_module
from openjarvis.pc_intelligence.security.policy import (
    Operation,
    PCPolicy,
    is_sensitive_path,
)


def _policy(root, **kwargs) -> PCPolicy:
    return PCPolicy([root], **kwargs)


def test_inside_root_is_allowed(tmp_path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    target = root / "src" / "app.py"
    decision = _policy(root).authorize(Operation.READ, target)
    assert decision.allowed is True
    assert decision.reason == "allowed"
    assert decision.canonical_path == identity.canonical_path(target)


def test_outside_root_is_denied(tmp_path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    other = tmp_path / "other"
    other.mkdir()
    decision = _policy(root).authorize(Operation.READ, other / "x.txt")
    assert decision.allowed is False
    assert "outside approved roots" in decision.reason


def test_sibling_prefix_is_not_inside(tmp_path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    sibling = tmp_path / "root2"
    sibling.mkdir()
    assert identity.is_within(sibling, root) is False
    assert _policy(root).authorize(Operation.READ, sibling).allowed is False


def test_parent_traversal_cannot_escape(tmp_path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("x", encoding="utf-8")
    escape = root / ".." / "outside.txt"
    assert _policy(root).authorize(Operation.READ, escape).allowed is False


def test_no_roots_denies_everything(tmp_path) -> None:
    target = tmp_path / "anything.txt"
    decision = PCPolicy([]).authorize(Operation.READ, target)
    assert decision.allowed is False
    assert "no approved roots" in decision.reason
    assert PCPolicy([]).authorize_metadata(target).allowed is False


def test_default_config_approves_no_roots() -> None:
    # project_scan_dirs defaults to home paths and must not become an
    # indexing authority.
    policy = PCPolicy.from_config(PCIntelligenceConfig())
    assert policy.allowed_roots == ()


def test_from_config_uses_explicit_roots(tmp_path) -> None:
    config = PCIntelligenceConfig()
    config.security.allowed_roots = [str(tmp_path)]
    policy = PCPolicy.from_config(config)
    assert policy.allowed_roots == (identity.normalize_root(tmp_path),)
    assert policy.authorize(Operation.READ, tmp_path / "a.txt").allowed is True


@pytest.mark.parametrize("name", [".env", ".env.local", "id_rsa", "server.pem"])
def test_sensitive_files_are_denied(tmp_path, name) -> None:
    root = tmp_path / "root"
    root.mkdir()
    decision = _policy(root).authorize(Operation.READ, root / name)
    assert decision.allowed is False
    assert "sensitive" in decision.reason


def test_sensitive_directory_component_is_denied(tmp_path) -> None:
    root = tmp_path / "root"
    (root / ".ssh").mkdir(parents=True)
    target = root / ".ssh" / "config"
    assert is_sensitive_path(target) is True
    assert _policy(root).authorize(Operation.READ, target).allowed is False


def test_reparse_point_is_denied(tmp_path, monkeypatch) -> None:
    root = tmp_path / "root"
    root.mkdir()
    monkeypatch.setattr(policy_module, "is_reparse_point", lambda path: True)
    decision = _policy(root).authorize(Operation.READ, root / "link")
    assert decision.allowed is False
    assert "reparse" in decision.reason


def test_reparse_point_allowed_when_following(tmp_path, monkeypatch) -> None:
    root = tmp_path / "root"
    root.mkdir()
    monkeypatch.setattr(policy_module, "is_reparse_point", lambda path: True)
    decision = _policy(root, follow_junctions=True).authorize(
        Operation.READ, root / "link"
    )
    assert decision.allowed is True


def test_write_and_delete_require_approval(tmp_path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    target = root / "file.txt"

    denied = _policy(root).authorize(Operation.WRITE, target)
    assert denied.allowed is False
    assert "approval" in denied.reason

    approved = _policy(root, approval=lambda op, path: True)
    assert approved.authorize(Operation.WRITE, target).allowed is True
    assert approved.authorize(Operation.DELETE, target).allowed is True


def test_approval_cannot_bypass_root_containment(tmp_path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside.txt"
    policy = _policy(root, approval=lambda op, path: True)
    assert policy.authorize(Operation.WRITE, outside).allowed is False


def test_execute_and_network_require_approval(tmp_path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    policy = _policy(root)
    assert policy.authorize(Operation.EXECUTE, root).allowed is False
    assert policy.authorize(Operation.NETWORK, root).allowed is False


def test_unknown_operation_is_denied(tmp_path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    decision = _policy(root).authorize("teleport", root / "x")
    assert decision.allowed is False
    assert "unknown operation" in decision.reason


def test_size_limits_apply_per_operation(tmp_path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    policy = _policy(root, max_read_bytes=10, max_index_bytes=5)
    target = root / "big.txt"

    assert policy.authorize(Operation.READ, target, size_bytes=11).allowed is False
    assert policy.authorize(Operation.READ, target, size_bytes=10).allowed is True
    assert policy.authorize(Operation.INDEX, target, size_bytes=6).allowed is False
    assert policy.authorize(Operation.INDEX, target, size_bytes=5).allowed is True


def test_metadata_ignores_size_limits(tmp_path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    policy = _policy(root, max_index_bytes=1)
    decision = policy.authorize_metadata(root / "huge.bin")
    assert decision.allowed is True
    assert decision.reason == "metadata allowed"


def test_metadata_denies_sensitive_and_outside(tmp_path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    policy = _policy(root)
    assert policy.authorize_metadata(root / ".env").allowed is False
    assert policy.authorize_metadata(tmp_path / "elsewhere").allowed is False


def test_index_approval_can_be_required(tmp_path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    target = root / "file.txt"

    strict = _policy(root, require_approval_for_index=True)
    assert strict.authorize(Operation.INDEX, target).allowed is False
    assert strict.authorize(Operation.READ, target).allowed is True

    approved = _policy(
        root,
        require_approval_for_index=True,
        approval=lambda op, path: True,
    )
    assert approved.authorize(Operation.INDEX, target).allowed is True


def test_audit_callback_sees_every_decision(tmp_path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    seen: list[tuple[bool, str]] = []
    policy = _policy(root, audit=lambda decision, source: seen.append(
        (decision.allowed, source)
    ))

    policy.authorize(Operation.READ, root / "ok.txt", source="tool")
    policy.authorize(Operation.READ, tmp_path / "no.txt", source="scanner")

    assert seen == [(True, "tool"), (False, "scanner")]


def test_audit_failure_never_breaks_policy(tmp_path) -> None:
    root = tmp_path / "root"
    root.mkdir()

    def broken(decision, source):
        raise RuntimeError("audit down")

    policy = _policy(root, audit=broken)
    assert policy.authorize(Operation.READ, root / "ok.txt").allowed is True
