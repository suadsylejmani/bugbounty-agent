"""NBA program profile: does the declared policy actually hold?

These tests read the real ``programs/nba/`` profile and drive it through the
generic engines. They assert behaviour, not file contents -- a rule that is
declared but not enforced should fail here.
"""

from __future__ import annotations

import csv
import re
import shutil
from collections.abc import Callable
from pathlib import Path

import pydantic
import pytest
import yaml

from bugbounty_agent.core.audit import AuditDecision, AuditLog
from bugbounty_agent.core.config import AppConfig
from bugbounty_agent.core.errors import (
    PolicyViolationError,
    RateLimitExceededError,
    ScopeViolationError,
)
from bugbounty_agent.core.halt import HaltCondition, SessionHalt, SessionHaltedError
from bugbounty_agent.core.policy import PolicyEngine
from bugbounty_agent.core.program import Program, ScopeModel, load_program_dir
from bugbounty_agent.core.ratelimit import RateLimitConfig, RateLimiter
from bugbounty_agent.core.rules import RuleEnforcement
from bugbounty_agent.core.scope import ScopeDecision, ScopeEngine
from bugbounty_agent.tools.http_client import ControlledHTTPClient

from .conftest import ExplodingTransport, FakeClock, RecordingTransport

REPO_ROOT = Path(__file__).resolve().parents[1]
PROFILE_DIR = REPO_ROOT / "programs" / "nba"

# Counts taken from the HackerOne export the profile was generated from.
EXPECTED_IN_SCOPE = 426
EXPECTED_EXCLUSIONS = 29
EXPECTED_EXTERNAL_ASSETS = 2

# The platform export the profile was generated from, archived alongside it.
# Sorted, so the most recent timestamped export wins.
SOURCE_EXPORTS = sorted(PROFILE_DIR.glob("scopes_for_*.csv"))


@pytest.fixture(scope="module")
def nba() -> Program:
    return load_program_dir(PROFILE_DIR)


@pytest.fixture(scope="module")
def nba_scope(nba: Program) -> ScopeEngine:
    return ScopeEngine(nba.scope)


@pytest.fixture(scope="module")
def declared_in_scope() -> list[str]:
    doc = yaml.safe_load((PROFILE_DIR / "scope.yaml").read_text(encoding="utf-8"))
    return list(doc["in_scope"])


@pytest.fixture(scope="module")
def declared_exclusions() -> list[str]:
    doc = yaml.safe_load((PROFILE_DIR / "exclusions.yaml").read_text(encoding="utf-8"))
    return list(doc["out_of_scope"])


@pytest.fixture
def nba_client(
    nba: Program, audit: AuditLog
) -> Callable[..., ControlledHTTPClient]:
    def factory(
        *,
        transport: object | None = None,
        limiter: RateLimiter | None = None,
        halt: SessionHalt | None = None,
        program: Program | None = None,
    ) -> ControlledHTTPClient:
        active = program or nba
        return ControlledHTTPClient(
            program=active,
            scope_engine=ScopeEngine(active.scope),
            policy_engine=PolicyEngine(active.policy, program_status=active.status),
            rate_limiter=limiter or RateLimiter(active.rate_limit),
            audit=audit,
            halt=halt,
            transport=transport or RecordingTransport(),  # type: ignore[arg-type]
            store_evidence=False,
        )

    return factory


# ==========================================================================
# Profile integrity -- the profile still matches the export it came from
# ==========================================================================

def test_profile_has_all_five_files() -> None:
    for name in ("program.yaml", "scope.yaml", "rules.yaml", "exclusions.yaml", "policy.md"):
        assert (PROFILE_DIR / name).is_file(), f"missing {name}"


def test_profile_loads_with_the_expected_shape(nba: Program) -> None:
    assert nba.slug == "nba"
    assert nba.platform == "hackerone"
    assert nba.is_active
    assert nba.rule_count == (EXPECTED_IN_SCOPE, EXPECTED_EXCLUSIONS)
    assert len(nba.external_assets) == EXPECTED_EXTERNAL_ASSETS
    assert nba.policy_document is not None and nba.policy_document.is_file()


def test_the_source_export_is_archived_with_the_profile() -> None:
    """Provenance: the profile must be regenerable from inside the repo."""
    assert SOURCE_EXPORTS, (
        "no scope export archived in programs/nba/; the allowlist would not be "
        "reproducible without going back to the platform"
    )


def test_scope_matches_the_source_export(
    declared_in_scope: list[str], declared_exclusions: list[str]
) -> None:
    """The allowlist must still be exactly what the export says.

    This is the test that catches a hand-edited scope.yaml drifting away from
    the export it claims to come from.
    """
    csv_path = SOURCE_EXPORTS[-1]
    rows = list(csv.DictReader(csv_path.open(encoding="utf-8")))
    urls = [row for row in rows if row["asset_type"] == "URL"]
    eligible = {r["identifier"].lower() for r in urls if r["eligible_for_submission"] == "true"}
    ineligible = {r["identifier"].lower() for r in urls if r["eligible_for_submission"] != "true"}

    assert set(declared_in_scope) == eligible
    assert set(declared_exclusions) == ineligible


def test_no_asset_is_both_in_scope_and_excluded(
    declared_in_scope: list[str], declared_exclusions: list[str]
) -> None:
    assert not (set(declared_in_scope) & set(declared_exclusions))


def test_mobile_apps_are_recorded_but_not_scope_rules(nba: Program) -> None:
    """A mobile app ID is in scope for the program, not for this harness."""
    identifiers = {asset.identifier for asset in nba.external_assets}
    exported = {
        row["identifier"]
        for row in csv.DictReader(SOURCE_EXPORTS[-1].open(encoding="utf-8"))
        if row["asset_type"] != "URL"
    }
    assert identifiers == exported
    rule_values = {rule.value for rule in nba.scope.in_scope}
    assert not (identifiers & rule_values)


# ==========================================================================
# Closed scope
# ==========================================================================

def test_the_apex_is_listed_explicitly(nba_scope: ScopeEngine) -> None:
    """The export lists nba.com itself, so it is in scope on its own line.

    Worth pinning: with no wildcard rules, apex coverage is not implied by
    anything -- it is in scope only because the export named it.
    """
    assert nba_scope.evaluate("nba.com").decision is ScopeDecision.IN_SCOPE
    assert nba_scope.evaluate("wnba.com").decision is ScopeDecision.UNKNOWN


def test_scope_model_is_closed(nba: Program) -> None:
    assert nba.scope_model is ScopeModel.CLOSED


def test_open_scope_is_rejected_outright(nba: Program) -> None:
    with pytest.raises(pydantic.ValidationError, match="only closed scope"):
        Program(slug="x", name="X", scope_model=ScopeModel.OPEN)


def test_every_declared_asset_is_in_scope(
    nba_scope: ScopeEngine, declared_in_scope: list[str]
) -> None:
    """All 426, not a sample."""
    wrong = [
        host for host in declared_in_scope
        if nba_scope.evaluate(host).decision is not ScopeDecision.IN_SCOPE
    ]
    assert wrong == []


def test_every_declared_exclusion_is_out_of_scope(
    nba_scope: ScopeEngine, declared_exclusions: list[str]
) -> None:
    """All 29, and they beat any in-scope rule."""
    wrong = [
        host for host in declared_exclusions
        if nba_scope.evaluate(host).decision is not ScopeDecision.OUT_OF_SCOPE
    ]
    assert wrong == []


@pytest.mark.parametrize(
    "target",
    [
        # Plausible NBA-shaped hosts that the export does not list. Each of
        # these is exactly the kind of asset a researcher might assume is
        # covered -- and each must stay UNKNOWN.
        "https://shop.nba.com/",
        "https://tickets.nba.com/",
        "https://staging.nba.com/",
        "https://internal.nba.com/",
        "wnba.com",
        "https://store.wnba.com/",
        "https://nbaentertainment.com/",
        # Confusion attacks
        "https://nba.com.attacker.test/",
        "https://www-nba.com/",
        "https://wwwnba.com/",
        "https://www.nba.com.evil.test/",
        # Non-NBA entirely
        "https://example.com/",
        "203.0.113.10",
    ],
)
def test_unlisted_assets_are_unknown_and_blocked(
    nba_scope: ScopeEngine, target: str
) -> None:
    evaluation = nba_scope.evaluate(target)
    assert evaluation.decision is ScopeDecision.UNKNOWN
    assert evaluation.is_allowed is False
    assert nba_scope.is_allowed(target) is False


def test_there_are_no_wildcard_rules_in_the_nba_scope(nba: Program) -> None:
    """Closed scope means enumerated assets, not a wildcard standing in."""
    kinds = {rule.type for rule in nba.scope.in_scope}
    assert kinds == {"hostname"}, f"unexpected rule types in a closed scope: {kinds}"


async def test_unlisted_asset_never_reaches_the_network(
    nba_client: Callable[..., ControlledHTTPClient], audit: AuditLog
) -> None:
    client = nba_client(transport=ExplodingTransport())
    async with client:
        with pytest.raises(ScopeViolationError):
            await client.get("https://shop.nba.com/checkout", actor="test")
    row = audit.recent(1)[0]
    assert row["decision"] == AuditDecision.BLOCKED_UNKNOWN


async def test_excluded_asset_never_reaches_the_network(
    nba_client: Callable[..., ControlledHTTPClient], audit: AuditLog
) -> None:
    client = nba_client(transport=ExplodingTransport())
    async with client:
        with pytest.raises(ScopeViolationError):
            await client.get("https://cms.nba.com/", actor="test")
    row = audit.recent(1)[0]
    assert row["decision"] == AuditDecision.BLOCKED_OUT_OF_SCOPE


# ==========================================================================
# Scope engine: protocol, port and path restrictions
# ==========================================================================

def test_scope_defaults_pin_protocol_and_port(nba: Program) -> None:
    defaults = nba.scope.defaults
    assert set(defaults.schemes) == {"https", "http"}
    assert set(defaults.ports) == {80, 443}


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("www.nba.com", ScopeDecision.IN_SCOPE),               # bare host
        ("https://www.nba.com/", ScopeDecision.IN_SCOPE),      # declared scheme
        ("https://www.nba.com:443/", ScopeDecision.IN_SCOPE),  # declared port
        ("http://www.nba.com/", ScopeDecision.IN_SCOPE),       # asset, policy refuses it
        ("https://www.nba.com:8443/", ScopeDecision.UNKNOWN),  # other port is another service
        ("http://www.nba.com:8080/", ScopeDecision.UNKNOWN),
        ("WWW.NBA.COM", ScopeDecision.IN_SCOPE),               # case-insensitive
        ("www.nba.com.", ScopeDecision.IN_SCOPE),              # trailing root dot
    ],
)
def test_protocol_and_port_restrictions(
    nba_scope: ScopeEngine, target: str, expected: ScopeDecision
) -> None:
    assert nba_scope.evaluate(target).decision is expected


def test_path_restrictions_are_supported() -> None:
    """Generic capability, exercised independently of the NBA profile."""
    from bugbounty_agent.core.scope import ScopeConfig

    engine = ScopeEngine(
        ScopeConfig(
            defaults={"schemes": ["https"], "ports": [443], "paths": ["/api/"]},
            in_scope=["api.example.com"],
        )
    )
    assert engine.evaluate("https://api.example.com/api/v1").decision is ScopeDecision.IN_SCOPE
    assert engine.evaluate("https://api.example.com/admin").decision is ScopeDecision.UNKNOWN
    assert engine.evaluate("http://api.example.com/api/v1").decision is ScopeDecision.UNKNOWN


# ==========================================================================
# Rate: 2 req/s operational, 3 req/s hard maximum
# ==========================================================================

def test_declared_rate_budget(nba: Program) -> None:
    assert nba.rate_limit.requests_per_second == 2.0
    assert nba.rate_limit.hard_max_requests_per_second == 3.0
    assert nba.rate_budget is not None
    assert nba.rate_budget.operational_requests_per_second == 2.0
    assert nba.rate_budget.hard_max_requests_per_second == 3.0


def test_documented_and_enforced_rates_cannot_drift(nba: Program) -> None:
    """A profile whose prose disagrees with its limiter must not load."""
    with pytest.raises(pydantic.ValidationError, match="rate_budget says"):
        Program(
            slug="drift",
            name="Drift",
            rate_limit=RateLimitConfig(
                requests_per_second=2.5, hard_max_requests_per_second=3.0
            ),
            rate_budget={
                "operational_requests_per_second": 2.0,
                "hard_max_requests_per_second": 3.0,
            },
        )


def test_operational_rate_cannot_be_raised_past_the_hard_maximum() -> None:
    with pytest.raises(pydantic.ValidationError, match="exceeds"):
        RateLimitConfig(requests_per_second=4.0, hard_max_requests_per_second=3.0)
    with pytest.raises(pydantic.ValidationError, match="exceeds"):
        RateLimitConfig(
            requests_per_second=1.0,
            per_host_requests_per_second=5.0,
            hard_max_requests_per_second=3.0,
        )


async def test_operational_rate_is_two_per_second(nba: Program) -> None:
    """Across distinct in-scope hosts, the program budget paces at 2/s."""
    clock = FakeClock()
    limiter = RateLimiter(nba.rate_limit, clock=clock, sleep=clock.sleep)

    waits = [
        await limiter.acquire(host)
        for host in ("a.nba.com", "b.nba.com", "c.nba.com", "d.nba.com")
    ]
    assert waits[:2] == [0.0, 0.0]                  # burst of 2
    assert waits[2] == pytest.approx(0.5)           # then 2/s
    assert waits[3] == pytest.approx(0.5)
    assert clock.now == pytest.approx(1_001.0)


async def test_per_host_rate_is_one_per_second(nba: Program) -> None:
    clock = FakeClock()
    limiter = RateLimiter(nba.rate_limit, clock=clock, sleep=clock.sleep)

    waits = [await limiter.acquire("www.nba.com") for _ in range(3)]
    assert waits[0] == pytest.approx(0.0)
    assert waits[1] == pytest.approx(1.0)
    assert waits[2] == pytest.approx(1.0)


async def test_hard_ceiling_binds_independently_of_burst() -> None:
    """Even a generous burst cannot push sustained traffic past 3/s."""
    clock = FakeClock()
    limiter = RateLimiter(
        RateLimitConfig(
            requests_per_second=3.0, burst=50, hard_max_requests_per_second=3.0
        ),
        clock=clock,
        sleep=clock.sleep,
    )

    waits = [await limiter.acquire("www.nba.com") for _ in range(8)]
    assert waits[:3] == [0.0, 0.0, 0.0]             # the ceiling's own bucket
    for wait in waits[3:]:
        assert wait == pytest.approx(1 / 3)
    assert clock.now == pytest.approx(1_000.0 + 5 / 3)


async def test_client_paces_nba_requests(
    nba: Program, nba_client: Callable[..., ControlledHTTPClient]
) -> None:
    clock = FakeClock()
    limiter = RateLimiter(nba.rate_limit, clock=clock, sleep=clock.sleep)
    transport = RecordingTransport()
    client = nba_client(transport=transport, limiter=limiter)

    async with client:
        first = await client.get("https://www.nba.com/", actor="test")
        second = await client.get("https://www.nba.com/x", actor="test")

    assert transport.call_count == 2
    assert first.waited_ms == pytest.approx(0.0)
    assert second.waited_ms == pytest.approx(1000.0)   # per-host 1/s


def test_concurrency_is_capped(nba: Program) -> None:
    """No aggressive scanning: pace and parallelism are both bounded."""
    assert nba.rate_limit.max_concurrent_requests == 2
    limiter = RateLimiter(nba.rate_limit)
    assert limiter.concurrency._value == 2


def test_daily_cap_is_set(nba: Program) -> None:
    assert nba.rate_limit.max_requests_per_day == 5000


async def test_rate_limit_rejection_is_audited_not_slept_off(
    nba: Program, nba_client: Callable[..., ControlledHTTPClient], audit: AuditLog
) -> None:
    clock = FakeClock()
    limiter = RateLimiter(
        nba.rate_limit.model_copy(update={"max_wait_seconds": 0.5}),
        clock=clock,
        sleep=clock.sleep,
    )
    transport = RecordingTransport()
    client = nba_client(transport=transport, limiter=limiter)

    async with client:
        await client.get("https://www.nba.com/", actor="test")
        with pytest.raises(RateLimitExceededError):
            await client.get("https://www.nba.com/x", actor="test")

    assert transport.call_count == 1
    assert audit.recent(1)[0]["decision"] == AuditDecision.BLOCKED_RATE_LIMIT


# ==========================================================================
# Request constraints: brute force, spraying, contact forms, DoS, data
# ==========================================================================

BLOCKED_PATHS = [
    # authentication -- brute force / password spraying
    "/login", "/logins", "/signin", "/account/log-in", "/api/auth", "/oauth2/token",
    "/sso/redirect", "/session", "/password", "/passwords", "/api/credentials",
    "/reset-password", "/forgot_password", "/mfa", "/2fa/verify", "/otp",
    "/register", "/sign-up",
    # contact-form scanning
    "/contact", "/contacts", "/contact-us", "/feedback", "/support", "/supports",
    "/enquiry", "/enquiries", "/inquiry", "/inquiries", "/helpdesk", "/ticket",
    "/subscribe", "/unsubscribe", "/newsletter",
    # data minimization
    "/export", "/exports", "/api/dump", "/backup", "/bulk",
    # destructive
    "/logout", "/signout", "/delete", "/deactivate",
]

ALLOWED_PATHS = [
    "/", "/teams", "/players/lebron-james", "/schedule/2026", "/news", "/stats",
    "/standings", "/videos", "/draft", "/games/0022600001",
    # A public ticket-buying page is content, not a support channel. The
    # contact-form rule must not swallow it.
    "/tickets",
]


def test_blocked_path_patterns_cover_plural_and_suffixed_forms(nba: Program) -> None:
    """Pattern sweep. A stem-only pattern lets /logins and /exports through."""
    patterns = nba.policy.blocked_path_patterns

    def blocked(path: str) -> bool:
        return any(re.search(pattern, path) for pattern in patterns)

    assert [path for path in BLOCKED_PATHS if not blocked(path)] == []
    assert [path for path in ALLOWED_PATHS if blocked(path)] == []


def test_read_only_methods_only(nba: Program) -> None:
    assert nba.policy.allowed_methods == ("GET", "HEAD", "OPTIONS")
    assert nba.policy.max_request_body_bytes == 0
    assert nba.policy.allowed_schemes == ("https",)
    assert nba.policy.allowed_ports == (443,)
    assert nba.policy.follow_redirects is False


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
async def test_write_methods_are_refused(
    nba_client: Callable[..., ControlledHTTPClient], method: str
) -> None:
    """No brute force or password spraying: credentials cannot be submitted."""
    client = nba_client(transport=ExplodingTransport())
    async with client:
        with pytest.raises(PolicyViolationError, match="method"):
            await client.request(method, "https://www.nba.com/", actor="test")


async def test_a_request_body_is_refused(
    nba_client: Callable[..., ControlledHTTPClient]
) -> None:
    client = nba_client(transport=ExplodingTransport())
    async with client:
        with pytest.raises(PolicyViolationError, match="body"):
            await client.request(
                "GET", "https://www.nba.com/", actor="test", content=b"user=a&pass=b"
            )


@pytest.mark.parametrize("path", BLOCKED_PATHS)
async def test_sensitive_paths_are_blocked(
    nba_client: Callable[..., ControlledHTTPClient], path: str
) -> None:
    client = nba_client(transport=ExplodingTransport())
    async with client:
        with pytest.raises(PolicyViolationError, match="blocked pattern"):
            await client.get(f"https://www.nba.com{path}", actor="test")


@pytest.mark.parametrize("path", ALLOWED_PATHS)
async def test_ordinary_content_paths_are_allowed(
    nba_client: Callable[..., ControlledHTTPClient], path: str
) -> None:
    transport = RecordingTransport()
    client = nba_client(transport=transport)
    async with client:
        result = await client.get(f"https://www.nba.com{path}", actor="test")
    assert result.status_code == 200
    assert transport.call_count == 1


async def test_plaintext_http_is_refused_by_policy(
    nba_client: Callable[..., ControlledHTTPClient]
) -> None:
    """In scope as an asset, refused as a request."""
    client = nba_client(transport=ExplodingTransport())
    async with client:
        with pytest.raises(PolicyViolationError, match="scheme"):
            await client.get("http://www.nba.com/", actor="test")


def test_data_minimization_ceiling(nba: Program) -> None:
    assert nba.policy.max_response_bytes == 2 * 1024 * 1024


async def test_oversized_response_is_flagged_in_the_audit_trail(
    nba: Program, nba_client: Callable[..., ControlledHTTPClient], audit: AuditLog
) -> None:
    small = nba.model_copy(
        update={"policy": nba.policy.model_copy(update={"max_response_bytes": 8})}
    )
    client = nba_client(transport=RecordingTransport(body=b"x" * 64), program=small)
    async with client:
        await client.get("https://www.nba.com/", actor="test")

    events = {row["event"] for row in audit.recent(10)}
    assert "policy.data_minimization" in events


def test_required_identification_header_is_declared(nba: Program) -> None:
    assert "X-Bug-Bounty" in nba.policy.required_headers


# ==========================================================================
# Rules of engagement
# ==========================================================================

REQUIRED_RULE_IDS = {
    "closed-scope",
    "no-testing-outside-scope",
    "rate-operational",
    "rate-hard-max",
    "no-dos",
    "no-aggressive-scanning",
    "no-brute-force",
    "no-password-spraying",
    "no-social-engineering",
    "no-contact-form-scanning",
    "minimize-data-access",
    "halt-on-sensitive-data",
    "halt-on-compromised-account",
    "halt-on-command-execution",
}


def test_every_required_rule_is_declared(nba: Program) -> None:
    assert {rule.id for rule in nba.rules} >= REQUIRED_RULE_IDS


def test_mechanically_enforced_rules_name_their_mechanism(nba: Program) -> None:
    """An 'automatic' rule with no mechanism is a claim, not a control."""
    unbacked = [rule.id for rule in nba.rules.mechanical if not rule.enforced_by]
    assert unbacked == []


def test_social_engineering_is_honestly_marked_advisory(nba: Program) -> None:
    """No HTTP client can enforce this, and the profile must not pretend."""
    rule = nba.rules.get("no-social-engineering")
    assert rule.enforcement is RuleEnforcement.ADVISORY
    assert rule.enforced_by == ()


def test_halt_conditions_are_declared(nba: Program) -> None:
    assert set(nba.rules.halt_conditions) == {
        HaltCondition.SENSITIVE_DATA,
        HaltCondition.COMPROMISED_ACCOUNT,
        HaltCondition.COMMAND_EXECUTION,
    }
    halt_rules = nba.rules.by_enforcement(RuleEnforcement.HALT)
    assert len(halt_rules) == len(nba.rules.halt_conditions)


# ==========================================================================
# Stop-testing switch
# ==========================================================================

async def test_halt_blocks_every_later_request(
    nba_client: Callable[..., ControlledHTTPClient], audit: AuditLog, tmp_path: Path
) -> None:
    halt = SessionHalt("nba", directory=tmp_path / "halts")
    transport = RecordingTransport()
    client = nba_client(transport=transport, halt=halt)

    async with client:
        await client.get("https://www.nba.com/", actor="test")     # fine so far
        halt.trip(
            HaltCondition.SENSITIVE_DATA,
            detail="response contained third-party personal data",
            actor="probe",
        )
        with pytest.raises(SessionHaltedError, match="sensitive data"):
            await client.get("https://www.nba.com/other", actor="test")

    assert transport.call_count == 1
    assert audit.recent(1)[0]["decision"] == AuditDecision.BLOCKED_HALTED


@pytest.mark.parametrize(
    "condition",
    [
        HaltCondition.SENSITIVE_DATA,
        HaltCondition.COMPROMISED_ACCOUNT,
        HaltCondition.COMMAND_EXECUTION,
    ],
)
async def test_each_halt_condition_stops_testing(
    nba_client: Callable[..., ControlledHTTPClient],
    tmp_path: Path,
    condition: HaltCondition,
) -> None:
    halt = SessionHalt("nba", directory=tmp_path / str(condition))
    halt.trip(condition, detail="reached during testing", actor="probe")
    client = nba_client(transport=ExplodingTransport(), halt=halt)
    async with client:
        with pytest.raises(SessionHaltedError):
            await client.get("https://www.nba.com/", actor="test")


def test_halt_survives_a_restart(tmp_path: Path) -> None:
    """A crash must not silently resume testing."""
    directory = tmp_path / "halts"
    SessionHalt("nba", directory=directory).trip(
        HaltCondition.COMMAND_EXECUTION, detail="RCE on an in-scope host", actor="probe"
    )

    reloaded = SessionHalt("nba", directory=directory)   # fresh process
    assert reloaded.tripped
    assert reloaded.record is not None
    assert reloaded.record.condition is HaltCondition.COMMAND_EXECUTION

    reloaded.clear()
    assert SessionHalt("nba", directory=directory).tripped is False


def test_an_unreadable_halt_file_fails_closed(tmp_path: Path) -> None:
    directory = tmp_path / "halts"
    directory.mkdir(parents=True)
    (directory / "nba.json").write_text("{ not json", encoding="utf-8")
    assert SessionHalt("nba", directory=directory).tripped is True


def test_the_first_trip_wins(tmp_path: Path) -> None:
    halt = SessionHalt("nba", directory=tmp_path / "halts")
    halt.trip(HaltCondition.SENSITIVE_DATA, detail="first", actor="a")
    halt.trip(HaltCondition.OPERATOR, detail="second", actor="b")
    assert halt.record is not None
    assert halt.record.detail == "first"


# ==========================================================================
# Separation of program policy from framework logic
# ==========================================================================

def test_no_program_specific_policy_leaks_into_the_framework() -> None:
    """The engines must know nothing about any particular program."""
    package = REPO_ROOT / "bugbounty_agent"
    pattern = re.compile(r"\bw?nba\b|gleague|hackerone\.com/nba", re.IGNORECASE)
    offenders = {
        path.relative_to(package).as_posix(): [
            line.strip()
            for line in path.read_text(encoding="utf-8").splitlines()
            if pattern.search(line)
        ]
        for path in sorted(package.rglob("*.py"))
        if pattern.search(path.read_text(encoding="utf-8"))
    }
    assert offenders == {}, (
        "program-specific detail belongs in programs/<slug>/, not in the framework"
    )


def test_the_profile_is_pure_data() -> None:
    """No executable code ships inside a program profile."""
    assert not list(PROFILE_DIR.rglob("*.py"))
    extensions = {path.suffix for path in PROFILE_DIR.iterdir() if path.is_file()}
    assert extensions <= {".yaml", ".md", ".csv"}


# ==========================================================================
# CLI
# ==========================================================================

@pytest.fixture
def nba_workspace(tmp_path: Path) -> Path:
    shutil.copytree(PROFILE_DIR, tmp_path / "programs" / "nba")
    (tmp_path / "bugbounty.yaml").write_text(
        "enforce_network_guard: false\ndefault_program: nba\n", encoding="utf-8"
    )
    return tmp_path


def _run(workspace: Path, *args: str):
    from typer.testing import CliRunner

    from bugbounty_agent.cli import app

    return CliRunner().invoke(
        app, ["--config", str(workspace / "bugbounty.yaml"), *args], env={"COLUMNS": "200"}
    )


def test_cli_programs_list(nba_workspace: Path) -> None:
    result = _run(nba_workspace, "programs", "list")
    assert result.exit_code == 0
    assert "nba" in result.stdout


def test_cli_program_show(nba_workspace: Path) -> None:
    result = _run(nba_workspace, "program", "show", "nba")
    assert result.exit_code == 0
    assert "closed" in result.stdout
    # The unfinished-handle warning must be visible until it is filled in.
    assert "researcher_handle" in result.stdout


def test_cli_scope_check_exit_codes(nba_workspace: Path) -> None:
    assert _run(nba_workspace, "scope", "check", "www.nba.com").exit_code == 0
    assert _run(nba_workspace, "scope", "check", "cms.nba.com").exit_code == 1
    assert _run(nba_workspace, "scope", "check", "shop.nba.com").exit_code == 1
    assert _run(
        nba_workspace, "scope", "check", "www.nba.com", "shop.nba.com"
    ).exit_code == 1


def test_cli_rules_show(nba_workspace: Path) -> None:
    result = _run(nba_workspace, "rules", "show", "nba")
    assert result.exit_code == 0
    assert "no-social-engineering" in result.stdout
    assert "advisory" in result.stdout


def test_cli_halt_round_trip(nba_workspace: Path) -> None:
    assert _run(nba_workspace, "halt", "show", "nba").exit_code == 0
    assert _run(
        nba_workspace, "halt", "trip", "nba",
        "--condition", "sensitive_data", "--detail", "found PII",
    ).exit_code == 0
    assert _run(nba_workspace, "halt", "show", "nba").exit_code == 1   # halted
    assert _run(nba_workspace, "fetch", "nba", "https://www.nba.com/").exit_code == 1
    assert _run(
        nba_workspace, "halt", "clear", "nba", "--reason", "reported", "--yes"
    ).exit_code == 0
    assert _run(nba_workspace, "halt", "show", "nba").exit_code == 0
