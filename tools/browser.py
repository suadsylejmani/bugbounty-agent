#!/usr/bin/env python3
"""Scope-gated headless browser navigation (Playwright).

    python tools/browser.py <program> <url> [--screenshot out.png]

A browser fetches sub-resources on its own, so a raw one would bypass the
per-request pipeline entirely. This helper refuses to be that: before it opens
anything it runs the top-level URL through scope -> policy -> approval gate,
audits the decision, and only navigates if every gate passes. It is read-only
(no form submission, no clicking through), captures the rendered DOM and an
optional screenshot as evidence, and audits the navigation.

Known limitation, stated plainly: once a page loads, its own sub-resource
requests (XHR, images, scripts) are made by the browser and are not
individually gated. Use this for rendering and DOM capture on an IN_SCOPE
host; use tools/http_request.py (fully gated) for targeted requests.

Playwright is an optional dependency:  pip install 'bugbounty-agent[browser]'
then  python -m playwright install chromium
"""

from __future__ import annotations

import argparse
import asyncio
from pathlib import Path

from bugbounty_agent.core.approvals import ApprovalGate, ApprovalRequiredError, ApprovalStore
from bugbounty_agent.core.audit import AuditDecision, AuditLog
from bugbounty_agent.core.policy import PolicyEngine, RequestSpec
from bugbounty_agent.core.scope import ScopeEngine
from bugbounty_agent.core.targets import parse_target

from _common import add_config_arg, emit, fail, load_config, load_program


def _gate(config, program, url: str, method: str = "GET") -> None:
    """Run the same gates the HTTP client runs, before opening a browser."""
    scope = ScopeEngine(program.scope).evaluate(url)
    if not scope.is_allowed:
        fail(f"refusing to navigate: {url} is {scope.decision.value} ({scope.reason}).")

    verdict = PolicyEngine(program.policy, program_status=program.status).evaluate(
        RequestSpec(method=method, url=url, headers=dict(program.policy.required_headers))
    )
    if not verdict.allowed:
        fail("refusing to navigate: " + "; ".join(verdict.violations))

    ref = parse_target(url)
    gate = ApprovalGate(
        program_slug=program.slug,
        store=ApprovalStore(config.approvals_path),
        sensitive_path_patterns=program.policy.sensitive_path_patterns,
    )
    try:
        gate.check(
            method=method, host=ref.host, path=ref.path,
            scope_is_in_scope=scope.is_allowed, target=url,
        )
    except ApprovalRequiredError as exc:
        fail(str(exc))


async def _navigate(url: str, screenshot: Path | None) -> dict:
    try:
        from playwright.async_api import async_playwright  # type: ignore
    except ImportError:
        fail(
            "Playwright is not installed. Install with: "
            "pip install 'bugbounty-agent[browser]' && python -m playwright install chromium"
        )

    async with async_playwright() as pw:  # pragma: no cover - needs browser binaries
        browser = await pw.chromium.launch(headless=True)
        try:
            page = await browser.new_page()
            response = await page.goto(url, wait_until="domcontentloaded")
            html = await page.content()
            shot = None
            if screenshot is not None:
                await page.screenshot(path=str(screenshot))
                shot = str(screenshot)
            return {
                "status_code": response.status if response else None,
                "title": await page.title(),
                "html_bytes": len(html),
                "screenshot": shot,
            }
        finally:
            await browser.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    add_config_arg(parser)
    parser.add_argument("program", help="Program slug.")
    parser.add_argument("url", help="Absolute URL (must be IN_SCOPE).")
    parser.add_argument("--screenshot", type=Path, default=None, help="Write a PNG here.")
    parser.add_argument("--actor", default="tool:browser")
    args = parser.parse_args()

    config = load_config(args)
    program = load_program(config, args.program)

    # Gate BEFORE opening anything.
    _gate(config, program, args.url)

    audit = AuditLog(config.database_path, jsonl_path=config.audit_jsonl_path)
    try:
        audit.log(
            "browser.navigate", args.actor, program=program.slug, action="GET",
            target=args.url, decision=AuditDecision.ALLOWED,
            reason="scope/policy/approval passed; navigating",
            details={"tool": "browser", "note": "sub-resources not individually gated"},
        )
        result = asyncio.run(_navigate(args.url, args.screenshot))
        audit.log(
            "browser.result", args.actor, program=program.slug, target=args.url,
            decision=AuditDecision.INFO, status_code=result.get("status_code"),
            reason="navigation complete", details={"tool": "browser"},
        )
    finally:
        audit.close()

    emit({"ok": True, "program": program.slug, "url": args.url, **result})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
