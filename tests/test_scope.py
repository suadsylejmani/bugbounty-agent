"""Scope engine: the three decisions, and which of them permits traffic."""

from __future__ import annotations

import pytest

from bugbounty_agent.core.scope import ScopeConfig, ScopeDecision, ScopeEngine


# --------------------------------------------------------------------------
# UNKNOWN targets are blocked
# --------------------------------------------------------------------------

@pytest.mark.parametrize(
    "target",
    [
        "https://totally-unrelated.test/",        # no rule mentions it at all
        "unrelated.test",
        "https://example.org/",                   # neighbouring TLD, not listed
        "https://notexample.com/",                # suffix-confusion attempt
        "https://example.com.evil.test/",         # domain-confusion attempt
        "https://sub.api.example.net/",           # different apex
        "203.0.113.9",                            # IP outside every CIDR rule
        "https://[2001:db8::1]/",                 # IPv6 literal, not listed
    ],
)
def test_unknown_targets_are_unknown_and_blocked(scope_engine: ScopeEngine, target: str) -> None:
    evaluation = scope_engine.evaluate(target)
    assert evaluation.decision is ScopeDecision.UNKNOWN
    assert evaluation.is_allowed is False
    assert scope_engine.is_allowed(target) is False
    assert evaluation.matched_rule is None


def test_unparseable_target_is_unknown_not_an_error(scope_engine: ScopeEngine) -> None:
    for junk in ("", "   ", "://", "http://"):
        evaluation = scope_engine.evaluate(junk)
        assert evaluation.decision is ScopeDecision.UNKNOWN
        assert evaluation.is_allowed is False


def test_empty_scope_blocks_everything() -> None:
    """A program with no rules permits nothing -- default deny."""
    engine = ScopeEngine(ScopeConfig())
    for target in ("https://example.com/", "example.com", "198.51.100.1"):
        assert engine.evaluate(target).decision is ScopeDecision.UNKNOWN
        assert engine.is_allowed(target) is False


# --------------------------------------------------------------------------
# OUT_OF_SCOPE targets are blocked
# --------------------------------------------------------------------------

@pytest.mark.parametrize(
    "target",
    [
        "https://status.example.com/",            # exact out-of-scope domain
        "status.example.com",
        "https://vpn.corp.example.com/",          # out-of-scope wildcard
        "https://a.b.corp.example.com/health",
        "https://www.example.com/admin/",         # out-of-scope URL prefix
        "https://www.example.com/admin/users?id=1",
    ],
)
def test_out_of_scope_targets_are_blocked(scope_engine: ScopeEngine, target: str) -> None:
    evaluation = scope_engine.evaluate(target)
    assert evaluation.decision is ScopeDecision.OUT_OF_SCOPE
    assert evaluation.is_allowed is False
    assert scope_engine.is_allowed(target) is False
    assert evaluation.matched_rule is not None


def test_out_of_scope_beats_a_matching_in_scope_rule(scope_engine: ScopeEngine) -> None:
    """`*.example.com` is in scope, yet the exclusions still win."""
    assert scope_engine.evaluate("https://sub.example.com/").decision is ScopeDecision.IN_SCOPE
    assert (
        scope_engine.evaluate("https://status.example.com/").decision
        is ScopeDecision.OUT_OF_SCOPE
    )
    assert (
        scope_engine.evaluate("https://x.corp.example.com/").decision
        is ScopeDecision.OUT_OF_SCOPE
    )


def test_out_of_scope_url_rule_is_path_scoped(scope_engine: ScopeEngine) -> None:
    """Excluding /admin/ must not exclude the rest of the host."""
    assert (
        scope_engine.evaluate("https://www.example.com/admin/").decision
        is ScopeDecision.OUT_OF_SCOPE
    )
    assert scope_engine.evaluate("https://www.example.com/login").decision is ScopeDecision.IN_SCOPE


# --------------------------------------------------------------------------
# IN_SCOPE targets are allowed
# --------------------------------------------------------------------------

@pytest.mark.parametrize(
    "target",
    [
        "https://example.com/",                   # apex, explicit domain rule
        "example.com",
        "EXAMPLE.COM",                            # case-insensitive
        "example.com.",                           # trailing root dot
        "https://www.example.com/",               # wildcard
        "https://deep.nested.example.com/x/y",
        "https://api.example.com/v1/users",       # url rule
        "198.51.100.1",                           # inside the CIDR rule
        "https://198.51.100.200/health",
    ],
)
def test_in_scope_targets_are_allowed(scope_engine: ScopeEngine, target: str) -> None:
    evaluation = scope_engine.evaluate(target)
    assert evaluation.decision is ScopeDecision.IN_SCOPE
    assert evaluation.is_allowed is True
    assert scope_engine.is_allowed(target) is True
    assert evaluation.matched_rule is not None


def test_only_in_scope_is_allowed() -> None:
    """Exhaustive: of the three decisions, exactly one permits traffic."""
    allowed = {decision for decision in ScopeDecision if decision.is_allowed}
    assert allowed == {ScopeDecision.IN_SCOPE}


# --------------------------------------------------------------------------
# Rule semantics
# --------------------------------------------------------------------------

def test_wildcard_does_not_match_the_apex() -> None:
    engine = ScopeEngine(ScopeConfig(in_scope=({"type": "wildcard", "value": "*.example.com"},)))
    assert engine.evaluate("https://a.example.com/").decision is ScopeDecision.IN_SCOPE
    assert engine.evaluate("https://example.com/").decision is ScopeDecision.UNKNOWN


def test_url_rule_requires_matching_scheme_and_path_prefix() -> None:
    engine = ScopeEngine(
        ScopeConfig(in_scope=({"type": "url", "value": "https://api.example.com/v1/"},))
    )
    assert engine.evaluate("https://api.example.com/v1/x").decision is ScopeDecision.IN_SCOPE
    assert engine.evaluate("https://api.example.com/v2/x").decision is ScopeDecision.UNKNOWN
    assert engine.evaluate("http://api.example.com/v1/x").decision is ScopeDecision.UNKNOWN


def test_invalid_rules_are_rejected_at_load_time() -> None:
    with pytest.raises(Exception):
        ScopeConfig(in_scope=({"type": "wildcard", "value": "example.com"},))
    with pytest.raises(Exception):
        ScopeConfig(in_scope=({"type": "url", "value": "example.com/path"},))
    with pytest.raises(Exception):
        ScopeConfig(in_scope=({"type": "cidr", "value": "not-a-network"},))
