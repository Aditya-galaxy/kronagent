"""
The console's Content-Security-Policy, and the markup rules that let it be strict.

Escaping every interpolation (tests/test_console_escaping.py) is the first line
of defence for a console that renders attacker-influenced strings and holds the
operator's APPROVE/PROMOTE token. The CSP is the second: with no 'unsafe-inline'
for scripts, one missed escape cannot run script.

That only holds while the console itself needs nothing inline. Inline onclick
attributes in app.js used to force 'unsafe-inline' on, both here and on the
hosted demo, so these tests pin the header and the absence of inline handlers
and inline styles together: reintroducing either breaks the console under its
own policy, and this suite says so before a browser does.
"""
# SPDX-License-Identifier: LicenseRef-PolyForm-Noncommercial-1.0.0
# Copyright (c) 2026 Aditya Kumar, trading as Kronagent · https://kronagent.com
# Source-available, not open source. Commercial use requires a licence;
# see LICENSE or contact licensing@kronagent.com

from __future__ import annotations

import dataclasses
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from kronagent import web

STATIC = Path(web.STATIC_DIR)


def _directives(header: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for part in header.split(";"):
        tokens = part.split()
        if tokens:
            out[tokens[0]] = tokens[1:]
    return out


@pytest.fixture(scope="module")
def client() -> TestClient:
    return TestClient(web.app)


@pytest.mark.parametrize("path", ["/", "/static/app.js", "/static/style.css", "/static/index.html"])
def test_every_console_response_carries_the_strict_policy(client: TestClient, path: str) -> None:
    res = client.get(path)
    assert res.status_code == 200
    csp = _directives(res.headers["content-security-policy"])

    assert csp["default-src"] == ["'self'"]
    assert csp["script-src"] == ["'self'"]
    assert csp["style-src"] == ["'self'"]
    assert csp["connect-src"] == ["'self'"]
    assert csp["frame-ancestors"] == ["'none'"]
    assert csp["object-src"] == ["'none'"]


def test_no_directive_allows_inline_or_eval(client: TestClient) -> None:
    """Named separately so a loosened policy fails with the reason, not a list diff."""
    header = client.get("/").headers["content-security-policy"]
    for weak in ("'unsafe-inline'", "'unsafe-eval'", "'unsafe-hashes'", "data:", "*"):
        assert weak not in header.split(), f"console CSP allows {weak}: {header}"


def test_api_and_demo_refusals_carry_it_too(tmp_path, monkeypatch) -> None:
    """The demo refusal is returned by a middleware before any route runs; the
    CSP middleware sits outside it, so the refusal is covered as well."""
    settings = dataclasses.replace(
        web.settings, demo=True,
        audit_log_path=str(tmp_path / "audit.jsonl"),
    )
    monkeypatch.setattr(web, "settings", settings)
    client = TestClient(web.app)

    refused = client.post("/api/allowlist/promote", json={})
    assert refused.status_code == 403
    assert refused.headers["content-security-policy"] == web.CONSOLE_CSP

    status = client.get("/api/status")
    assert status.headers["content-security-policy"] == web.CONSOLE_CSP


# --------------------------------------------------------------------------- #
# The markup side: nothing the policy above would block.
# --------------------------------------------------------------------------- #

# An HTML event-handler attribute: whitespace, then on<letters>=, as markup has
# it. Requiring the leading whitespace keeps comments that merely mention the
# word "onclick" from counting.
_INLINE_HANDLER = re.compile(r"\son[a-z]+\s*=", re.IGNORECASE)
_INLINE_STYLE = re.compile(r"\sstyle\s*=\s*[\"']", re.IGNORECASE)


def test_app_js_has_no_onclick() -> None:
    assert "onclick=" not in (STATIC / "app.js").read_text(encoding="utf-8")


@pytest.mark.parametrize("name", ["app.js", "index.html"])
def test_no_inline_event_handlers(name: str) -> None:
    text = (STATIC / name).read_text(encoding="utf-8")
    offenders = [f"{n}: {ln.strip()[:100]}" for n, ln in enumerate(text.splitlines(), 1)
                 if _INLINE_HANDLER.search(ln)]
    assert not offenders, (
        f"inline event handler in {name}; script-src 'self' blocks it. Use a data "
        "attribute and a delegated addEventListener instead:\n  " + "\n  ".join(offenders))


@pytest.mark.parametrize("name", ["app.js", "index.html"])
def test_no_inline_style_attributes(name: str) -> None:
    """style-src 'self' blocks style="" in served HTML and in markup set through
    innerHTML. Setting element.style from script is CSSOM and stays allowed."""
    text = (STATIC / name).read_text(encoding="utf-8")
    offenders = [f"{n}: {ln.strip()[:100]}" for n, ln in enumerate(text.splitlines(), 1)
                 if _INLINE_STYLE.search(ln)]
    assert not offenders, (
        f"inline style attribute in {name}; move it into style.css:\n  "
        + "\n  ".join(offenders))


def test_index_has_no_inline_script_or_style_blocks() -> None:
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    assert "<style" not in html
    assert re.findall(r"<script(?![^>]*\ssrc=)[^>]*>", html) == []


def test_the_delegated_handlers_are_wired() -> None:
    """The replacement for the onclick attributes, asserted so the buttons cannot
    quietly go dead: the data attributes are rendered and something reads them."""
    js = (STATIC / "app.js").read_text(encoding="utf-8")
    assert 'data-approval-id="${req.request_id}"' in js
    assert 'data-action-class="${ac}"' in js
    assert "btn.dataset.approvalId" in js
    assert "btn.dataset.actionClass" in js
    assert "window.openApprovalModal" not in js
    assert "window.openAllowlistModal" not in js
