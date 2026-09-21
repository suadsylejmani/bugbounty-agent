"""Report-draft generation.

A draft is generated only from a ``VALIDATED`` finding, into
``reports/drafts/<finding-id>.md``, with a fixed section structure. The one
rule that overrides tidiness: **never invent missing information.** Any field
the finding does not carry is rendered as an explicit placeholder, so a gap
reads as a gap a human must fill, never as a fact.

After a draft is written the finding moves to ``READY_FOR_MANUAL_REVIEW``.
Nothing here submits or discloses anything.
"""

from __future__ import annotations

from .findings import Finding, FindingState
from .store import EngagementStore, StateError

MISSING = "_Not recorded — must be completed before submission._"

REPORT_FINAL_STATE = FindingState.READY_FOR_MANUAL_REVIEW


def _text(value: str | None) -> str:
    value = (value or "").strip()
    return value if value else MISSING


def _lines(items: list[str], *, numbered: bool = False) -> str:
    kept = [item.strip() for item in items if item.strip()]
    if not kept:
        return MISSING
    if numbered:
        return "\n".join(f"{i}. {item}" for i, item in enumerate(kept, 1))
    return "\n".join(f"- {item}" for item in kept)


def _fenced(value: str | None, *, lang: str = "") -> str:
    value = (value or "").strip()
    if not value:
        return MISSING
    return f"```{lang}\n{value}\n```"


def render_report(finding: Finding) -> str:
    """Render a finding as a Markdown report draft.

    Requires the finding to be ``VALIDATED``; callers should use
    :func:`generate_report_draft`, which also enforces that and persists.
    """
    asset = finding.endpoint or finding.target or MISSING
    scope_note = f" (scope: {finding.scope_status.value})" if finding.target else ""

    poc = finding.payload or finding.request
    evidence = _lines(
        [f"`evidence/{ref}`" for ref in finding.evidence_refs]
    )

    sections = [
        f"# {_text(finding.title)}",
        "",
        f"> Draft for manual review — finding `{finding.id}`, program "
        f"`{finding.program}`. Generated from a VALIDATED finding. "
        f"Review every section; complete anything marked *not recorded*. "
        f"**Do not submit automatically.**",
        "",
        "## Asset",
        f"{asset}{scope_note}",
        "",
        "## Weakness / CWE",
        _text(finding.weakness_cwe),
        "",
        "## Severity",
        finding.severity.value,
        "",
        "## Summary",
        _text(finding.summary),
        "",
        "## Prerequisites",
        _lines(finding.prerequisites),
        "",
        "## Steps to Reproduce",
        _lines(finding.reproduction_steps, numbered=True),
        "",
        "## PoC",
        _fenced(poc, lang="http"),
        "",
        "## Observed Result",
        _text(finding.observed_result),
        "",
        "## Expected Result",
        _text(finding.expected_result),
        "",
        "## Impact",
        _text(finding.demonstrated_impact),
    ]

    if finding.theoretical_impact and finding.theoretical_impact.strip():
        sections += [
            "",
            "_Theoretical (not demonstrated):_ " + finding.theoretical_impact.strip(),
        ]

    sections += [
        "",
        "## Evidence",
        evidence,
        "",
        "## Optional Remediation",
        _text(finding.remediation),
        "",
        "---",
        "",
        f"State: **{REPORT_FINAL_STATE.value}** — awaiting human review. "
        f"A person decides whether, and how, to submit.",
        "",
    ]
    if finding.account_role:
        sections.insert(6, f"Tested as role: {finding.account_role}")
    return "\n".join(sections) + "\n"


def generate_report_draft(store: EngagementStore, finding: Finding) -> tuple[str, str]:
    """Generate and persist a draft for a VALIDATED finding.

    Returns ``(report_path, markdown)``. Raises if the finding is not
    VALIDATED -- drafts come only from validated findings.
    """
    if finding.state not in (
        FindingState.VALIDATED,
        FindingState.READY_FOR_MANUAL_REVIEW,
    ):
        raise StateError(
            f"{finding.id} is {finding.state.value}; report drafts are generated only "
            "from VALIDATED findings"
        )

    markdown = render_report(finding)
    path = store.config.reports_drafts_dir / f"{finding.id}.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(markdown, encoding="utf-8")

    finding.report_path = str(path.relative_to(store.config.root)) \
        if _is_relative(path, store.config.root) else str(path)
    if finding.state is FindingState.VALIDATED:
        store.set_finding_state(finding, FindingState.READY_FOR_MANUAL_REVIEW)
    finding.touch()
    return finding.report_path, markdown


def _is_relative(path, base) -> bool:
    try:
        path.relative_to(base)
        return True
    except ValueError:
        return False
