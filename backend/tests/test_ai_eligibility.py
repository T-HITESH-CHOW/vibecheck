"""Eligibility policy tests.

These are the tests that protect the product's central promise: no paid model,
no keyed model, no unreviewed provider, ever, even if a router is misconfigured.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app.ai import eligibility


def _entry(**overrides):
    base = dict(
        provider="demo",
        model="free-model",
        auth_requirement=eligibility.AUTH_KEYLESS,
        free_category=eligibility.FREE_KEYLESS,
        terms_review=eligibility.TERMS_APPROVED,
        third_party_permission=eligibility.THIRD_PARTY_PERMITTED,
        capabilities=("finding_explanation",),
        context_chars=16000,
        last_verified_at=datetime.now(timezone.utc).isoformat(),
        availability=eligibility.AVAILABILITY_AVAILABLE,
        approved=True,
    )
    base.update(overrides)
    return eligibility.AllowlistEntry(**base)


def test_shipped_catalogue_approves_nothing():
    allowlist = eligibility.load_allowlist("")
    assert allowlist.approved() == []
    # Every shipped entry is rejected, with at least one stated reason.
    rejected = allowlist.rejected()
    assert len(rejected) == len(eligibility.DEFAULT_CATALOGUE)
    assert all(item["reasons"] for item in rejected)


def test_no_eligible_model_is_a_clear_status():
    result = eligibility.select_for_task(
        "finding_explanation", allowlist=eligibility.load_allowlist("")
    )
    assert result.status == eligibility.STATUS_NO_ELIGIBLE_MODEL
    assert result.ok is False
    assert result.as_public()["status"] == "NO_ELIGIBLE_MODEL"


def test_api_key_model_is_rejected():
    result = eligibility.select_for_task(
        "finding_explanation",
        allowlist=eligibility.Allowlist(
            entries=(_entry(auth_requirement=eligibility.AUTH_API_KEY),)
        ),
    )
    assert result.ok is False


def test_oauth_model_is_rejected():
    result = eligibility.select_for_task(
        "finding_explanation",
        allowlist=eligibility.Allowlist(
            entries=(_entry(auth_requirement=eligibility.AUTH_OAUTH),)
        ),
    )
    assert result.ok is False


def test_paid_model_is_rejected():
    result = eligibility.select_for_task(
        "finding_explanation",
        allowlist=eligibility.Allowlist(
            entries=(_entry(free_category=eligibility.FREE_PAID),)
        ),
    )
    assert result.ok is False


def test_trial_credit_is_rejected():
    result = eligibility.select_for_task(
        "finding_explanation",
        allowlist=eligibility.Allowlist(
            entries=(_entry(free_category=eligibility.FREE_TRIAL),)
        ),
    )
    assert result.ok is False


def test_unreviewed_provider_is_rejected():
    result = eligibility.select_for_task(
        "finding_explanation",
        allowlist=eligibility.Allowlist(
            entries=(_entry(terms_review=eligibility.TERMS_UNREVIEWED),)
        ),
    )
    assert result.ok is False


def test_prohibited_third_party_terms_are_rejected():
    result = eligibility.select_for_task(
        "finding_explanation",
        allowlist=eligibility.Allowlist(
            entries=(
                _entry(third_party_permission=eligibility.THIRD_PARTY_PROHIBITED),
            )
        ),
    )
    assert result.ok is False


def test_discontinued_model_is_rejected():
    result = eligibility.select_for_task(
        "finding_explanation",
        allowlist=eligibility.Allowlist(
            entries=(_entry(availability=eligibility.AVAILABILITY_DISCONTINUED),)
        ),
    )
    assert result.ok is False


def test_stale_verification_is_rejected():
    old = (datetime.now(timezone.utc) - timedelta(days=45)).isoformat()
    entry = _entry(last_verified_at=old)
    assert any("days ago" in reason for reason in entry.rejection_reasons())
    result = eligibility.select_for_task(
        "finding_explanation", allowlist=eligibility.Allowlist(entries=(entry,))
    )
    assert result.ok is False


def test_never_verified_is_rejected():
    entry = _entry(last_verified_at=None)
    assert "never verified" in entry.rejection_reasons()


def test_unapproved_entry_is_rejected_even_if_everything_else_passes():
    result = eligibility.select_for_task(
        "finding_explanation",
        allowlist=eligibility.Allowlist(entries=(_entry(approved=False),)),
    )
    assert result.ok is False


def test_approved_keyless_entry_is_selected():
    result = eligibility.select_for_task(
        "finding_explanation",
        allowlist=eligibility.Allowlist(entries=(_entry(),)),
    )
    assert result.ok is True
    assert result.entries[0].key == "demo/free-model"


def test_capability_matching_is_required():
    result = eligibility.select_for_task(
        "code_review",
        allowlist=eligibility.Allowlist(entries=(_entry(),)),
    )
    assert result.ok is False
    assert result.status == eligibility.STATUS_NO_ELIGIBLE_MODEL


def test_largest_context_is_preferred():
    small = _entry(model="small", context_chars=4000)
    large = _entry(model="large", context_chars=32000)
    result = eligibility.select_for_task(
        "finding_explanation",
        allowlist=eligibility.Allowlist(entries=(small, large)),
    )
    assert [entry.model for entry in result.entries] == ["large", "small"]


def test_operator_can_approve_via_configuration_but_gates_still_apply():
    payload = (
        '[{"provider":"demo","model":"free-model","auth_requirement":"keyless",'
        '"free_category":"keyless_free","terms_review":"approved",'
        '"third_party_permission":"permitted","capabilities":["finding_explanation"],'
        '"last_verified_at":"'
        + datetime.now(timezone.utc).isoformat()
        + '","availability":"available","approved":true}]'
    )
    allowlist = eligibility.load_allowlist(payload)
    result = eligibility.select_for_task("finding_explanation", allowlist=allowlist)
    assert result.ok is True

    # The same config without the terms review still fails.
    bad = payload.replace('"terms_review":"approved"', '"terms_review":"unreviewed"')
    assert (
        eligibility.select_for_task(
            "finding_explanation", allowlist=eligibility.load_allowlist(bad)
        ).ok
        is False
    )


def test_malformed_configuration_is_reported_not_ignored():
    allowlist = eligibility.load_allowlist("{not json")
    assert allowlist.problems
    assert allowlist.approved() == []


def test_public_view_never_exposes_credentials():
    entry = _entry()
    public = entry.as_public()
    for forbidden in ("api_key", "base_url", "token", "secret"):
        assert forbidden not in public
