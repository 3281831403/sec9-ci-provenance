"""CI provenance: digests, builders, attestations, policy checks and the staged
verification.

A check walks ``received -> parsed -> linked -> verified -> reported``.
"""

from __future__ import annotations

import copy
import string

STAGES = ("received", "parsed", "linked", "verified", "reported")
MAX_MATERIALS = 4
MAX_BUILDERS = 4
MAX_AGE = 86400
DIGEST_BYTES = 64
MAX_LEVEL = 4

_LOWER = set(string.ascii_lowercase)
_DIGITS = set(string.digits)
_HEX = set("0123456789abcdef")
_ID = set(string.ascii_lowercase + string.digits + "-")


def _digest(text):
    if not isinstance(text, str) or not text.startswith("sha256:"):
        raise ValueError("digests use sha256")
    body = text[len("sha256:") :]
    if len(body) != DIGEST_BYTES:
        raise ValueError("sha256 digests are sixty-four characters")
    if any(char not in _HEX for char in body):
        raise ValueError("digests must be lowercase hex")
    return {"algorithm": "sha256", "body": body, "digest": text}


def parse_digest(text):
    """Validate one content digest."""
    return _digest(text)["digest"]


def _part(text, what):
    if not isinstance(text, str) or not 3 <= len(text) <= 16:
        raise ValueError("%s must be three to sixteen characters" % what)
    if text[0] not in _LOWER:
        raise ValueError("%s must start with a letter" % what)
    if text[-1] == "-":
        raise ValueError("%s may not end with a dash" % what)
    if any(char not in _ID for char in text):
        raise ValueError("%s characters are not allowed" % what)
    return text


def parse_builder(text):
    """Validate one builder written as vendor and tool."""
    if not isinstance(text, str):
        raise ValueError("builders are strings")
    parts = text.split("/")
    if len(parts) != 2:
        raise ValueError("builders are a vendor and a tool")
    vendor = _part(parts[0], "builder vendor")
    tool = _part(parts[1], "builder tool")
    return {"vendor": vendor, "tool": tool, "builder": vendor + "/" + tool}


def parse_attestation(raw):
    """Validate one provenance attestation."""
    if not isinstance(raw, dict):
        raise ValueError("attestation must be a mapping")
    if set(raw) - {"subject", "builder", "materials", "built_at", "level", "signature"}:
        raise ValueError("attestation has unknown fields")
    subject = _digest(raw.get("subject"))["digest"]
    builder = parse_builder(raw.get("builder"))["builder"]
    raw_materials = raw.get("materials", [])
    if not isinstance(raw_materials, (list, tuple)) or len(raw_materials) > MAX_MATERIALS:
        raise ValueError("at most four materials are allowed")
    materials = []
    for item in raw_materials:
        digest = _digest(item)["digest"]
        if digest in materials:
            raise ValueError("materials must not repeat")
        materials.append(digest)
    built_at = raw.get("built_at")
    if isinstance(built_at, bool) or not isinstance(built_at, int) or not 1 <= built_at:
        raise ValueError("build time must be a positive timestamp")
    level = raw.get("level")
    if isinstance(level, bool) or not isinstance(level, int) or not 1 <= level <= MAX_LEVEL:
        raise ValueError("levels run from one to four")
    signature = raw.get("signature")
    if not isinstance(signature, str) or len(signature) != 64:
        raise ValueError("signatures are sixty-four characters")
    if any(char not in _HEX for char in signature):
        raise ValueError("signatures must be lowercase hex")
    return {
        "subject": subject,
        "builder": builder,
        "materials": materials,
        "built_at": built_at,
        "level": level,
        "signature": signature,
    }


def parse_policy(raw):
    """Validate a provenance acceptance policy."""
    if not isinstance(raw, dict):
        raise ValueError("policy must be a mapping")
    if set(raw) - {"builders", "min_level", "max_age"}:
        raise ValueError("policy has unknown fields")
    raw_builders = raw.get("builders")
    if not isinstance(raw_builders, (list, tuple)) or not 1 <= len(raw_builders) <= MAX_BUILDERS:
        raise ValueError("a policy trusts one to four builders")
    builders = []
    for item in raw_builders:
        builder = parse_builder(item)["builder"]
        if builder in builders:
            raise ValueError("policy builders must not repeat")
        builders.append(builder)
    min_level = raw.get("min_level")
    if isinstance(min_level, bool) or not isinstance(min_level, int) or not 1 <= min_level <= MAX_LEVEL:
        raise ValueError("minimum level must run from one to four")
    max_age = raw.get("max_age")
    if isinstance(max_age, bool) or not isinstance(max_age, int) or not 1 <= max_age <= MAX_AGE:
        raise ValueError("maximum age must be a short window")
    return {"builders": builders, "min_level": min_level, "max_age": max_age}


def verify_subject(attestation, digest):
    """Return whether an attestation names the expected digest."""
    if not isinstance(attestation, dict) or "subject" not in attestation:
        raise ValueError("attestations must be parsed before linking")
    expected = _digest(digest)["digest"]
    return attestation["subject"] == expected


def verify_chain(policy, attestation, digest, now):
    """Check one attestation against a policy from builder to subject."""
    if not isinstance(policy, dict) or "builders" not in policy:
        raise ValueError("policies must be parsed before verification")
    if not isinstance(attestation, dict) or "subject" not in attestation:
        raise ValueError("attestations must be parsed before verification")
    expected = _digest(digest)["digest"]
    if isinstance(now, bool) or not isinstance(now, int) or not 1 <= now:
        raise ValueError("now must be a positive timestamp")
    if attestation["builder"] not in policy["builders"]:
        return {"valid": False, "reason": "builder"}
    if attestation["level"] < policy["min_level"]:
        return {"valid": False, "reason": "level"}
    if attestation["built_at"] > now or now - attestation["built_at"] > policy["max_age"]:
        return {"valid": False, "reason": "age"}
    if attestation["subject"] != expected:
        return {"valid": False, "reason": "subject"}
    if attestation["subject"] in attestation["materials"]:
        return {"valid": False, "reason": "materials"}
    return {"valid": True, "reason": "ok"}


def open_check(policy, attestation, digest, now):
    """Open a check in the received stage."""
    if not isinstance(policy, dict):
        raise ValueError("policy must be a mapping")
    if not isinstance(attestation, dict):
        raise ValueError("attestation must be a mapping")
    return {
        "stage": "received",
        "input_policy": copy.deepcopy(policy),
        "input_attestation": copy.deepcopy(attestation),
        "digest": digest,
        "now": now,
        "policy": None,
        "attestation": None,
        "link": None,
        "verdict": None,
        "report": None,
    }


def advance_check(session, stage, payload=None):
    """Move a check session exactly one stage forward."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live check")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError("check stages advance one step at a time")
    state = copy.deepcopy(session)
    if payload is not None:
        raise ValueError("check stages take no payload")
    if stage == "parsed":
        state["policy"] = parse_policy(state["input_policy"])
        state["attestation"] = parse_attestation(state["input_attestation"])
        _digest(state["digest"])
        if isinstance(state["now"], bool) or not isinstance(state["now"], int) or not 1 <= state["now"]:
            raise ValueError("now must be a positive timestamp")
    elif stage == "linked":
        if state["attestation"] is None:
            raise ValueError("the attestation must be parsed first")
        state["link"] = {
            "subject": state["attestation"]["subject"],
            "digest": state["digest"],
            "linked": verify_subject(state["attestation"], state["digest"]),
        }
    elif stage == "verified":
        if state["link"] is None:
            raise ValueError("the subject must be linked first")
        state["verdict"] = verify_chain(state["policy"], state["attestation"], state["digest"], state["now"])
    else:
        if state["verdict"] is None:
            raise ValueError("the chain must be verified first")
        state["report"] = {
            "subject": state["attestation"]["subject"],
            "builder": state["attestation"]["builder"],
            "level": state["attestation"]["level"],
            "linked": state["link"]["linked"],
            "valid": state["verdict"]["valid"],
            "reason": state["verdict"]["reason"],
        }
    state["stage"] = stage
    return state


def run_check(policy, attestation, digest, now):
    """Parse, link, verify and report in one call."""
    session = open_check(policy, attestation, digest, now)
    session = advance_check(session, "parsed")
    session = advance_check(session, "linked")
    session = advance_check(session, "verified")
    session = advance_check(session, "reported")
    return dict(session["report"])