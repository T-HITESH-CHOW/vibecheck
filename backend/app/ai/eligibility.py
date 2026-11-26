"""Keyless provider eligibility policy.

This module is deliberately the strictest gate in the AI stack. It answers one
question: *may this provider/model serve a VibeCheck workspace, for free, with no
credential of the customer's own?*

Three separate facts are often confused, and the policy keeps them apart:

1. **Keyless for the caller** — the VibeCheck user does not paste a key. This is
   always true by design; the gateway holds its own credential.
2. **Keyless for the operator** — no upstream credential exists at all.
3. **Permitted for third-party SaaS** — the provider's terms allow this
   deployment to relay other people's requests to it.

Only (2) and (3) together satisfy V1. A model marked "free" fails (3). A model
marked "NOAUTH" fails (3) until its terms say otherwise. Nothing is approved by
default, and the shipped catalogue approves nothing.

The catalogue below mirrors OmniRoute's own no-auth provider list as documented
upstream (docs/reference/PROVIDER_REFERENCE.md and
docs/getting-started/FREE-TIERS-GUIDE.md, read 2026-11-26). Every entry is
recorded, including the rejected ones, because "we looked and said no" is a
result worth keeping.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

# --------------------------------------------------------------------------- #
# Vocabulary
# --------------------------------------------------------------------------- #

AUTH_KEYLESS = "keyless"
AUTH_API_KEY = "api_key"
AUTH_OAUTH = "oauth"
AUTH_LOCAL_LOGIN = "local_account_login"

FREE_KEYLESS = "keyless_free"
FREE_TRIAL = "trial_credit"
FREE_PROMO = "promotional"
FREE_PAID = "paid"
FREE_UNKNOWN = "unknown"

TERMS_APPROVED = "approved"
TERMS_REJECTED = "rejected"
TERMS_UNREVIEWED = "unreviewed"

THIRD_PARTY_PERMITTED = "permitted"
THIRD_PARTY_PROHIBITED = "prohibited"
THIRD_PARTY_UNCLEAR = "unclear"

AVAILABILITY_AVAILABLE = "available"
AVAILABILITY_DEGRADED = "degraded"
AVAILABILITY_DISCONTINUED = "discontinued"
AVAILABILITY_UNVERIFIED = "unverified"

#: A verification older than this is treated as stale, and a stale entry is not
#: selectable. Free capacity moves weekly; a year-old "free" claim is a rumour.
MAX_VERIFICATION_AGE_DAYS = 30

STATUS_OK = "ok"
STATUS_NO_ELIGIBLE_MODEL = "NO_ELIGIBLE_MODEL"


# --------------------------------------------------------------------------- #
# Entry
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class AllowlistEntry:
    """One provider/model pair, with everything a reviewer had to decide."""

    provider: str
    model: str
    auth_requirement: str
    free_category: str
    terms_review: str
    third_party_permission: str
    capabilities: tuple[str, ...] = ()
    context_chars: int | None = None
    last_verified_at: str | None = None
    availability: str = AVAILABILITY_UNVERIFIED
    approved: bool = False
    notes: str = ""
    source_url: str = ""

    @property
    def key(self) -> str:
        return f"{self.provider}/{self.model}"

    def rejection_reasons(self, now: datetime | None = None) -> list[str]:
        """Every reason this entry may not be used. Empty means selectable."""
        reasons: list[str] = []
        if not self.approved:
            reasons.append("not approved by a human reviewer")
        if self.auth_requirement != AUTH_KEYLESS:
            reasons.append(f"authentication is {self.auth_requirement}, not keyless")
        if self.free_category != FREE_KEYLESS:
            reasons.append(f"free category is {self.free_category}")
        if self.terms_review != TERMS_APPROVED:
            reasons.append(f"terms review is {self.terms_review}")
        if self.third_party_permission != THIRD_PARTY_PERMITTED:
            reasons.append(f"third-party SaaS use is {self.third_party_permission}")
        if self.availability != AVAILABILITY_AVAILABLE:
            reasons.append(f"availability is {self.availability}")
        if not self.capabilities:
            reasons.append("no declared capability")
        stale = self._staleness(now)
        if stale is not None and stale > MAX_VERIFICATION_AGE_DAYS:
            reasons.append(
                f"last verified {stale} days ago (limit {MAX_VERIFICATION_AGE_DAYS})"
            )
        if self.last_verified_at is None:
            reasons.append("never verified")
        return reasons

    def _staleness(self, now: datetime | None) -> int | None:
        if not self.last_verified_at:
            return None
        try:
            verified = datetime.fromisoformat(
                self.last_verified_at.replace("Z", "+00:00")
            )
        except ValueError:
            return None
        if verified.tzinfo is None:
            verified = verified.replace(tzinfo=timezone.utc)
        reference = now or datetime.now(timezone.utc)
        return max(0, (reference - verified).days)

    def supports(self, task: str) -> bool:
        return task in self.capabilities

    def as_public(self) -> dict[str, Any]:
        """Safe for a workspace owner. Never includes a credential or endpoint."""
        reasons = self.rejection_reasons()
        return {
            "provider": self.provider,
            "model": self.model,
            "key": self.key,
            "capabilities": list(self.capabilities),
            "context_chars": self.context_chars,
            "free_category": self.free_category,
            "auth_requirement": self.auth_requirement,
            "availability": self.availability,
            "last_verified_at": self.last_verified_at,
            "approved": bool(self.approved) and not reasons,
            "notes": self.notes,
        }


# --------------------------------------------------------------------------- #
# Shipped catalogue
# --------------------------------------------------------------------------- #
#
# OmniRoute's own documentation is the source. Read 2026-11-26 from
# cheaper-inference/OmniRoute release/v3.8.55. Every one of these is REJECTED and
# none may be re-approved without a fresh terms review recorded here.

DEFAULT_CATALOGUE: tuple[AllowlistEntry, ...] = (
    AllowlistEntry(
        provider="duckduckgo",
        model="ddgw",
        auth_requirement=AUTH_KEYLESS,
        free_category=FREE_KEYLESS,
        terms_review=TERMS_REJECTED,
        third_party_permission=THIRD_PARTY_PROHIBITED,
        capabilities=("finding_explanation",),
        availability=AVAILABILITY_DEGRADED,
        approved=False,
        notes=(
            "OmniRoute reaches DuckDuckGo AI Chat anonymously, but through the "
            "consumer web endpoint. Automated/relayed use is not permitted by "
            "DuckDuckGo's terms, so a SaaS cannot put other people's security "
            "findings through it."
        ),
        source_url="https://github.com/cheaper-inference/OmniRoute/blob/release/v3.8.55/docs/reference/PROVIDER_REFERENCE.md",
    ),
    AllowlistEntry(
        provider="cloudflare-playground",
        model="cfp",
        auth_requirement=AUTH_KEYLESS,
        free_category=FREE_KEYLESS,
        terms_review=TERMS_REJECTED,
        third_party_permission=THIRD_PARTY_PROHIBITED,
        capabilities=("finding_explanation",),
        availability=AVAILABILITY_DEGRADED,
        approved=False,
        notes=(
            "Upstream describes an anonymous session over a reverse-engineered "
            "cf_agent WebSocket protocol with a Playwright transport. "
            "Reverse-engineered transport is not a lawful integration path and "
            "would be brittle in production."
        ),
        source_url="https://github.com/cheaper-inference/OmniRoute/blob/release/v3.8.55/docs/reference/PROVIDER_REFERENCE.md",
    ),
    AllowlistEntry(
        provider="uncloseai",
        model="unc",
        auth_requirement=AUTH_KEYLESS,
        free_category=FREE_UNKNOWN,
        terms_review=TERMS_UNREVIEWED,
        third_party_permission=THIRD_PARTY_UNCLEAR,
        capabilities=("finding_explanation",),
        availability=AVAILABILITY_UNVERIFIED,
        approved=False,
        notes=(
            "Accepts any non-empty string as a key. A hobby service with no "
            "published terms permitting relay for a commercial product, and no "
            "availability guarantee."
        ),
        source_url="https://github.com/cheaper-inference/OmniRoute/blob/release/v3.8.55/docs/reference/PROVIDER_REFERENCE.md",
    ),
    AllowlistEntry(
        provider="aihorde",
        model="horde",
        auth_requirement=AUTH_KEYLESS,
        free_category=FREE_KEYLESS,
        terms_review=TERMS_UNREVIEWED,
        third_party_permission=THIRD_PARTY_UNCLEAR,
        capabilities=("finding_explanation",),
        availability=AVAILABILITY_UNVERIFIED,
        approved=False,
        notes=(
            "Crowdsourced volunteer compute with a documented anonymous key. "
            "Queue times are unbounded and the terms do not grant relay rights "
            "for a commercial security product."
        ),
        source_url="https://github.com/cheaper-inference/OmniRoute/blob/release/v3.8.55/docs/reference/PROVIDER_REFERENCE.md",
    ),
    AllowlistEntry(
        provider="auggie",
        model="aug",
        auth_requirement=AUTH_LOCAL_LOGIN,
        free_category=FREE_KEYLESS,
        terms_review=TERMS_REJECTED,
        third_party_permission=THIRD_PARTY_PROHIBITED,
        capabilities=(),
        availability=AVAILABILITY_UNVERIFIED,
        approved=False,
        notes=(
            "Requires the Augment CLI to be installed and logged in on the host. "
            "That is an external account, and it cannot be run per-tenant."
        ),
        source_url="https://github.com/cheaper-inference/OmniRoute/blob/release/v3.8.55/docs/reference/PROVIDER_REFERENCE.md",
    ),
    AllowlistEntry(
        provider="codex-app-server",
        model="cxa",
        auth_requirement=AUTH_LOCAL_LOGIN,
        free_category=FREE_KEYLESS,
        terms_review=TERMS_REJECTED,
        third_party_permission=THIRD_PARTY_PROHIBITED,
        capabilities=(),
        availability=AVAILABILITY_UNVERIFIED,
        approved=False,
        notes=(
            "Uses a ChatGPT sign-in held by the Codex CLI (~/.codex/auth.json). "
            "An account is required, so this fails the keyless rule outright."
        ),
        source_url="https://github.com/cheaper-inference/OmniRoute/blob/release/v3.8.55/docs/reference/PROVIDER_REFERENCE.md",
    ),
    AllowlistEntry(
        provider="devin-cli-agentic",
        model="dva",
        auth_requirement=AUTH_LOCAL_LOGIN,
        free_category=FREE_PAID,
        terms_review=TERMS_REJECTED,
        third_party_permission=THIRD_PARTY_PROHIBITED,
        capabilities=(),
        availability=AVAILABILITY_UNVERIFIED,
        approved=False,
        notes="Authentication owned by the Devin CLI; a paid product.",
        source_url="https://github.com/cheaper-inference/OmniRoute/blob/release/v3.8.55/docs/reference/PROVIDER_REFERENCE.md",
    ),
    AllowlistEntry(
        provider="zcode",
        model="zc",
        auth_requirement=AUTH_LOCAL_LOGIN,
        free_category=FREE_PAID,
        terms_review=TERMS_REJECTED,
        third_party_permission=THIRD_PARTY_PROHIBITED,
        capabilities=(),
        availability=AVAILABILITY_UNVERIFIED,
        approved=False,
        notes="Uses an existing GLM coding-plan login. Account and plan required.",
        source_url="https://github.com/cheaper-inference/OmniRoute/blob/release/v3.8.55/docs/reference/PROVIDER_REFERENCE.md",
    ),
    AllowlistEntry(
        provider="pollinations",
        model="pol",
        auth_requirement=AUTH_KEYLESS,
        free_category=FREE_KEYLESS,
        terms_review=TERMS_UNREVIEWED,
        third_party_permission=THIRD_PARTY_UNCLEAR,
        capabilities=("finding_explanation",),
        availability=AVAILABILITY_DEGRADED,
        approved=False,
        notes=(
            "The most-cited keyless option. Upstream records anonymous access as "
            "'best-effort' and reports 401 plus Cloudflare 1010 on direct probes "
            "(v3.8.50, 2026-07-31). Unreliable for a product that must not fail "
            "silently, and paid tiers exist alongside it."
        ),
        source_url="https://github.com/cheaper-inference/OmniRoute/blob/release/v3.8.55/docs/getting-started/FREE-TIERS-GUIDE.md",
    ),
)


# --------------------------------------------------------------------------- #
# Loading and selection
# --------------------------------------------------------------------------- #


@dataclass
class Allowlist:
    entries: tuple[AllowlistEntry, ...] = ()
    problems: list[str] = field(default_factory=list)

    def approved(self, now: datetime | None = None) -> list[AllowlistEntry]:
        return [e for e in self.entries if not e.rejection_reasons(now)]

    def rejected(self, now: datetime | None = None) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for entry in self.entries:
            reasons = entry.rejection_reasons(now)
            if reasons:
                out.append(
                    {
                        "provider": entry.provider,
                        "model": entry.model,
                        "key": entry.key,
                        "reasons": reasons,
                    }
                )
        return out

    def as_public(self, now: datetime | None = None) -> dict[str, Any]:
        approved = self.approved(now)
        return {
            "approved": [entry.as_public() for entry in approved],
            "approved_count": len(approved),
            "catalogue_size": len(self.entries),
            "problems": list(self.problems),
        }


def _parse_capabilities(raw: Any) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        return tuple(part.strip() for part in raw.split(",") if part.strip())
    if isinstance(raw, list):
        return tuple(str(item).strip() for item in raw if str(item).strip())
    return ()


def parse_entries(payload: str) -> tuple[tuple[AllowlistEntry, ...], list[str]]:
    """Parse `AI_KEYLESS_ALLOWLIST` (a JSON array). Malformed entries are reported."""
    problems: list[str] = []
    if not payload.strip():
        return (), problems
    try:
        parsed = json.loads(payload)
    except json.JSONDecodeError:
        return (), ["AI_KEYLESS_ALLOWLIST is not valid JSON; no models are approved"]
    if not isinstance(parsed, list):
        return (), ["AI_KEYLESS_ALLOWLIST must be a JSON array"]

    entries: list[AllowlistEntry] = []
    for index, item in enumerate(parsed):
        if not isinstance(item, dict):
            problems.append(f"entry {index}: not an object")
            continue
        provider = str(item.get("provider", "")).strip()
        model = str(item.get("model", "")).strip()
        if not provider or not model:
            problems.append(f"entry {index}: provider and model are required")
            continue
        entries.append(
            AllowlistEntry(
                provider=provider,
                model=model,
                auth_requirement=str(item.get("auth_requirement", AUTH_API_KEY)),
                free_category=str(item.get("free_category", FREE_UNKNOWN)),
                terms_review=str(item.get("terms_review", TERMS_UNREVIEWED)),
                third_party_permission=str(
                    item.get("third_party_permission", THIRD_PARTY_UNCLEAR)
                ),
                capabilities=_parse_capabilities(item.get("capabilities")),
                context_chars=(
                    int(item["context_chars"])
                    if isinstance(item.get("context_chars"), (int, float))
                    else None
                ),
                last_verified_at=(
                    str(item["last_verified_at"])
                    if item.get("last_verified_at")
                    else None
                ),
                availability=str(item.get("availability", AVAILABILITY_UNVERIFIED)),
                approved=bool(item.get("approved", False)),
                notes=str(item.get("notes", ""))[:600],
                source_url=str(item.get("source_url", ""))[:400],
            )
        )
    return tuple(entries), problems


def load_allowlist(raw: str | None = None) -> Allowlist:
    """The catalogue plus any operator-added entries.

    Operator entries are merged by key, so a deployment can approve a provider
    without editing code — but it still has to pass every gate above.
    """
    from app.config import settings  # imported late so tests can patch settings

    configured, problems = parse_entries(
        settings.ai_keyless_allowlist if raw is None else raw
    )
    merged: dict[str, AllowlistEntry] = {entry.key: entry for entry in DEFAULT_CATALOGUE}
    for entry in configured:
        merged[entry.key] = entry
    return Allowlist(entries=tuple(merged.values()), problems=problems)


@dataclass
class Selection:
    status: str
    entries: list[AllowlistEntry] = field(default_factory=list)
    rejected: list[dict[str, Any]] = field(default_factory=list)
    task: str = ""

    @property
    def ok(self) -> bool:
        return self.status == STATUS_OK and bool(self.entries)

    def as_public(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "task": self.task,
            "selected": [entry.key for entry in self.entries],
            "rejected": self.rejected,
            "detail": (
                None
                if self.ok
                else "No approved keyless model supports this task. This is not a "
                "temporary error: an operator must complete a provider terms review "
                "before AI can be enabled."
            ),
        }


def select_for_task(
    task: str,
    *,
    allowlist: Allowlist | None = None,
    now: datetime | None = None,
    limit: int = 4,
) -> Selection:
    """Approved, capable entries for one task, best first.

    Ordering prefers a verified entry with the largest declared context window,
    then the key, so the choice is deterministic and explainable.
    """
    allowlist = allowlist or load_allowlist()
    approved = [entry for entry in allowlist.approved(now) if entry.supports(task)]
    approved.sort(key=lambda entry: (-(entry.context_chars or 0), entry.key))
    rejected = [
        {
            "key": entry.key,
            "reasons": entry.rejection_reasons(now),
        }
        for entry in allowlist.entries
        if entry.rejection_reasons(now)
    ]
    if not approved:
        return Selection(
            status=STATUS_NO_ELIGIBLE_MODEL, rejected=rejected, task=task
        )
    return Selection(
        status=STATUS_OK,
        entries=approved[:limit],
        rejected=rejected,
        task=task,
    )


def verification_deadline(now: datetime | None = None) -> str:
    """The date by which a stored verification must be renewed."""
    reference = now or datetime.now(timezone.utc)
    return (reference + timedelta(days=MAX_VERIFICATION_AGE_DAYS)).isoformat()
