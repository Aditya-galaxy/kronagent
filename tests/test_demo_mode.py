"""
The public demo console: everything readable, nothing changeable, and no
refused click leaves a trace in the audit log.
"""

from __future__ import annotations

import dataclasses

import pytest
from fastapi.testclient import TestClient

from kronagent import web
from kronagent.approvals import ApprovalRequest, ApprovalStore
from kronagent.audit import AuditLog
from kronagent.schemas import ActionClass


@pytest.fixture
def demo(tmp_path, monkeypatch):
    settings = dataclasses.replace(
        web.settings, demo=True, dry_run=True,
        approval_store_path=str(tmp_path / "approvals.json"),
        audit_log_path=str(tmp_path / "audit.jsonl"),
        allowlist_store_path=str(tmp_path / "allowlist.json"),
        operator_registry_path="",
    )
    store = ApprovalStore(settings.approval_store_path)
    req = ApprovalRequest(finding_id="f-1", finding_type="aws:iam_abuse", severity=8.2,
                          action_class=ActionClass.DISABLE_ACCESS_KEY, target="AKIA123",
                          rationale="r", policy_reason="p", reversible=True, blast_radius="single_resource")
    store.add(req)
    monkeypatch.setattr(web, "settings", settings)
    monkeypatch.setattr(web, "approval_store", store)
    monkeypatch.setattr(web, "audit_log", AuditLog(settings.audit_log_path))
    return TestClient(web.app), store, req, settings


def test_reading_works_and_says_it_is_a_demo(demo) -> None:
    client, _, _, _ = demo
    status = client.get("/api/status")
    assert status.status_code == 200
    assert status.json()["demo"] is True and status.json()["version"]
    assert client.get("/api/approvals").status_code == 200
    assert client.get("/").status_code == 200


@pytest.mark.parametrize("path, body", [
    ("/api/approvals/{rid}/action", {"action": "approve", "by": "anyone", "reason": "r"}),
    ("/api/allowlist", {"action_class": "block_ip", "by": "anyone", "reason": "r"}),
    ("/api/slack/interactive", None),
    ("/api/connections", {"tenant_id": "t", "account_id": "123456789012"}),
])
def test_every_write_is_refused_before_any_handler(demo, path, body) -> None:
    """Without an operator registry the console would accept a self-asserted
    approval. The demo must not depend on that being configured."""
    client, store, req, settings = demo
    res = client.post(path.format(rid=req.request_id), json=body)
    assert res.status_code == 403
    assert "read-only demo" in res.json()["detail"]
    assert store.get(req.request_id).status == "pending"
    # A refused click is not audited: a public demo must not grow its log.
    assert AuditLog.read_records(settings.audit_log_path) == []


def test_other_methods_are_refused_too(demo) -> None:
    client, _, req, _ = demo
    for method in ("put", "patch", "delete"):
        assert getattr(client, method)(f"/api/allowlist/{ActionClass.BLOCK_IP.value}").status_code == 403


def test_outside_demo_mode_nothing_changes(demo, monkeypatch) -> None:
    client, _, _, settings = demo
    monkeypatch.setattr(web, "settings", dataclasses.replace(settings, demo=False))
    assert client.get("/api/status").json()["demo"] is False
    # A write reaches its handler again (here refused for its own reasons, not the demo's).
    res = client.post("/api/slack/interactive", content=b"")
    assert res.status_code != 403 or "read-only demo" not in res.text
