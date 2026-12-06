"""Public acceptance tests for JWT status list revocation."""

from __future__ import annotations

import base64
import json

import pytest

from jwtstatus import (
    STAGES,
    check_claims,
    check_header,
    check_list,
    check_status,
    compile_policy,
    decide,
    parse_token,
    profile,
    run_status,
)

ISSUER = "https://issuer.example"
AUD = "urn:status:client"
STATUS_AUD = "urn:status:list"
SIG = "c2lnbmF0dXJlLTAwMDAx"
DATA = bytes([2, 0, 0, 0])


def b64u(obj):
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def b64raw(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def document(**over):
    raw = {
        "issuer": ISSUER,
        "audience": AUD,
        "status_audience": STATUS_AUD,
        "algorithms": ["ES256"],
        "bits": 1,
        "skew": 2,
        "max_age": 3600,
    }
    raw.update(over)
    return {"status": raw}


HEADER = {"alg": "ES256", "typ": "JWT", "kid": "signing-key-01"}
CLAIMS = {
    "iss": ISSUER,
    "aud": AUD,
    "sub": "device-0001",
    "iat": 900,
    "exp": 2000,
    "nbf": 800,
    "jti": "token-0001",
    "status_index": 0,
}


def make_token(headers=None, claims=None, signature=SIG):
    return ".".join([b64u(headers or HEADER), b64u(claims or CLAIMS), signature])


def status_list(**over):
    raw = {"iss": ISSUER, "aud": STATUS_AUD, "bits": 1, "list": b64raw(DATA), "exp": 3000}
    raw.update(over)
    return raw


def ready(**over):
    return compile_policy(document(**over))


def parsed(token=None, now=1000):
    return parse_token(ready(), token or make_token(), now)


def headed(headers=None, claims=None):
    return check_header(parsed(make_token(headers, claims)))


def claimed(claims=None, now=1000):
    return check_claims(check_header(parsed(make_token(None, claims), now)))


def listed(entry=None, claims=None, now=1000):
    return check_list(check_claims(check_header(parsed(make_token(None, claims), now))), entry or status_list())


def test_token_segments_and_header_vocabulary():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["algorithms"] == ["ES256", "RS256"]
    assert front["bits"] == [1, 2, 4, 8]
    assert front["values"] == ["valid", "revoked", "suspended", "invalid"]
    assert parsed()["state"] == "parsed"

    with pytest.raises(ValueError):
        parse_token(ready(), "only.two", 1000)

    with pytest.raises(ValueError):
        check_header(parsed(make_token({"alg": "none", "typ": "JWT", "kid": "signing-key-01"})))
    with pytest.raises(ValueError):
        check_header(parsed(make_token({"alg": "ES256", "typ": "JWE", "kid": "signing-key-01"})))
    assert headed()["state"] == "headed"


def test_audience_must_match_exactly():
    state = check_claims(check_header(parsed(make_token(None, dict(CLAIMS, aud=AUD + "-extra")))))
    assert state["state"] == "skipped" and state["reason"] == "audience"
    assert claimed()["subject"] == "device-0001"


def test_claims_window_edges():
    assert claimed(now=2000)["reason"] == "expired"
    assert claimed(now=798)["state"] == "claimed"
    assert claimed(now=797)["reason"] == "not_yet"


def test_status_list_bits_and_expiry():
    mismatched = listed({"iss": ISSUER, "aud": STATUS_AUD, "bits": 2, "list": b64raw(DATA), "exp": 3000})
    assert mismatched["state"] == "skipped" and mismatched["reason"] == "bits"

    stale = listed({"iss": ISSUER, "aud": STATUS_AUD, "bits": 1, "list": b64raw(DATA), "exp": 1000})
    assert stale["state"] == "skipped" and stale["reason"] == "expired"
    assert listed()["state"] == "listed"


def test_packed_bits_and_bounds():
    revoked = check_status(listed(None, dict(CLAIMS, status_index=1)))
    assert revoked["state"] == "checked" and revoked["label"] == "revoked"

    beyond = check_status(listed(None, dict(CLAIMS, status_index=32)))
    assert beyond["state"] == "skipped" and beyond["reason"] == "range"

    done = run_status(document(), make_token(), status_list(), 1000)
    assert done["state"] == "decided" and done["stages"] == list(STAGES)
    assert done["allowed"] is True and done["status"] == "valid"
    assert done == run_status(document(), make_token(), status_list(), 1000)