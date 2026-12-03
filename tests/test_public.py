"""Public contract tests for CI provenance checks."""

from __future__ import annotations

import pytest

from ciprov import (
    advance_check,
    open_check,
    parse_attestation,
    parse_builder,
    parse_digest,
    parse_policy,
    run_check,
    verify_chain,
    verify_subject,
)

DIGEST = "sha256:" + "a1" * 32
MATERIAL = "sha256:" + "b2" * 32
ATT = {
    "subject": DIGEST,
    "builder": "acme/runner",
    "materials": [MATERIAL],
    "built_at": 1000,
    "level": 2,
    "signature": "c3" * 32,
}
POLICY = {"builders": ["acme/runner"], "min_level": 2, "max_age": 50}


def test_digest_and_builder_text() -> None:
    assert parse_digest(DIGEST) == DIGEST
    for bad in (DIGEST[:-2], "sha256:" + "zz" * 32, "sha256:" + "AB" * 32, "sha1:" + "a1" * 20):
        with pytest.raises(ValueError):
            parse_digest(bad)
    assert parse_builder("acme/runner") == {"vendor": "acme", "tool": "runner", "builder": "acme/runner"}
    for bad_builder in ("acme/ru", "acme/runner-", "acme.runner", "acme/runner/extra", "Acme/runner", "ac/runner"):
        with pytest.raises(ValueError):
            parse_builder(bad_builder)


def test_attestation_and_policy_text() -> None:
    assert parse_attestation(ATT) == ATT
    for bad in (
        dict(ATT, level=5),
        dict(ATT, level=0),
        dict(ATT, materials=[MATERIAL, MATERIAL]),
        dict(ATT, subject="sha256:" + "a1" * 31),
        dict(ATT, built_at=0),
        dict(ATT, signature="c3" * 31),
        dict(ATT, signature="C3" * 32),
        dict(ATT, extra=1),
    ):
        with pytest.raises(ValueError):
            parse_attestation(bad)
    policy = parse_policy(POLICY)
    assert policy["builders"] == ["acme/runner"]
    for bad_policy in (
        {"builders": ["acme/runner", "acme/runner"], "min_level": 2, "max_age": 50},
        {"builders": [], "min_level": 2, "max_age": 50},
        {"builders": ["acme/runner"], "min_level": 5, "max_age": 50},
        {"builders": ["acme/runner"], "min_level": 2, "max_age": 86401},
        {"builders": ["acme/runner"], "min_level": True, "max_age": 50},
    ):
        with pytest.raises(ValueError):
            parse_policy(bad_policy)


def test_linking_and_chain_reasons() -> None:
    attestation = parse_attestation(ATT)
    assert verify_subject(attestation, DIGEST) is True
    assert verify_subject(attestation, "sha256:" + "d4" * 32) is False
    policy = parse_policy(POLICY)
    assert verify_chain(policy, attestation, DIGEST, 1050) == {"valid": True, "reason": "ok"}
    assert verify_chain(policy, attestation, DIGEST, 1051)["reason"] == "age"
    assert verify_chain(policy, attestation, "sha256:" + "d4" * 32, 1050)["reason"] == "subject"
    other = parse_policy(dict(POLICY, builders=["other/runner"]))
    assert verify_chain(other, attestation, DIGEST, 1050)["reason"] == "builder"
    level = parse_policy(dict(POLICY, min_level=3))
    assert verify_chain(level, attestation, DIGEST, 1050)["reason"] == "level"
    self_ref = parse_attestation(dict(ATT, materials=[DIGEST]))
    assert verify_chain(policy, self_ref, DIGEST, 1050)["reason"] == "materials"


def test_boundaries_are_inclusive() -> None:
    policy = parse_policy(POLICY)
    attestation = parse_attestation(ATT)
    assert verify_chain(policy, attestation, DIGEST, 1050)["valid"] is True
    assert verify_chain(parse_policy(dict(POLICY, min_level=2)), attestation, DIGEST, 1050)["valid"] is True
    assert verify_chain(policy, attestation, DIGEST, 1000)["valid"] is True


def test_check_stages() -> None:
    report = run_check(POLICY, ATT, DIGEST, 1050)
    assert report == {
        "subject": DIGEST,
        "builder": "acme/runner",
        "level": 2,
        "linked": True,
        "valid": True,
        "reason": "ok",
    }
    session = open_check(POLICY, ATT, DIGEST, 1050)
    with pytest.raises(ValueError):
        advance_check(session, "linked")
    parsed = advance_check(session, "parsed")
    with pytest.raises(ValueError):
        advance_check(parsed, "parsed")
    linked = advance_check(parsed, "linked")
    verified = advance_check(linked, "verified")
    reported = advance_check(verified, "reported")
    with pytest.raises(ValueError):
        advance_check(reported, "parsed")
    assert session["attestation"] is None
    assert reported["report"]["valid"] is True