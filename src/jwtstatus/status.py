"""JWT status list revocation checks.

Six ordered stages: token, header, claims, status list, status lookup and
the revocation decision.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re

ERROR = "invalid status token"
STAGES = ("token", "header", "claims", "list", "status", "decision")
ALGORITHMS = ("ES256", "RS256")
BITS = (1, 2, 4, 8)
INDEX_MAX = 65535
SKEW_MAX = 5
SEGMENT = re.compile(r"^[A-Za-z0-9_-]+$")
IDENT = re.compile(r"^[A-Za-z0-9._:-]{4,64}$")
HTTP = "https://"
VALUES = ("valid", "revoked", "suspended", "invalid")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _unique(values, allowed, limit):
    if not isinstance(values, list) or not 1 <= len(values) <= limit:
        _fail()
    seen = []
    for item in values:
        text = _text(item, 32)
        if text not in allowed or text in seen:
            _fail()
        seen.append(text)
    return seen


def _decode_url(segment, limit):
    text = _text(segment, limit)
    if SEGMENT.match(text) is None:
        _fail()
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (ValueError, TypeError, binascii.Error):
        _fail()
    return raw


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def profile():
    """Report stage order, bit widths and the accepted vocabularies."""
    return {
        "stages": list(STAGES),
        "algorithms": list(ALGORITHMS),
        "bits": list(BITS),
        "values": list(VALUES),
        "index": INDEX_MAX,
    }


def compile_policy(document):
    """Validate the relying party policy and its status audience."""
    if not isinstance(document, dict) or set(document) != {"status"}:
        _fail()
    raw = _exact(
        document["status"],
        ("issuer", "audience", "status_audience", "algorithms", "bits", "skew", "max_age"),
    )
    issuer = _text(raw["issuer"], 96)
    if not issuer.startswith(HTTP):
        _fail()
    audience = _text(raw["audience"], 64)
    if IDENT.match(audience) is None:
        _fail()
    status_audience = _text(raw["status_audience"], 64)
    if IDENT.match(status_audience) is None:
        _fail()
    algorithms = _unique(raw["algorithms"], ALGORITHMS, len(ALGORITHMS))
    bits = _int(raw["bits"], 1, 8)
    if bits not in BITS:
        _fail()
    skew = _int(raw["skew"], 0, SKEW_MAX)
    max_age = _int(raw["max_age"], 60, 86400)
    return {
        "state": "ready",
        "stage": "token",
        "stages": list(STAGES[:1]),
        "issuer": issuer,
        "audience": audience,
        "status_audience": status_audience,
        "algorithms": algorithms,
        "bits": bits,
        "skew": skew,
        "max_age": max_age,
    }


def parse_token(ready, token, now):
    """Split the compact token and decode its header and claims."""
    if ready.get("state") != "ready":
        return ready
    text = _text(token, 2048)
    parts = text.split(".")
    if len(parts) != 3:
        _fail()
    header_raw = _decode_url(parts[0], 512)
    claims_raw = _decode_url(parts[1], 1024)
    try:
        header = json.loads(header_raw.decode("utf-8"))
        claims = json.loads(claims_raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        _fail()
    if not isinstance(header, dict) or not isinstance(claims, dict):
        _fail()
    signature = _text(parts[2], 128)
    if SEGMENT.match(signature) is None or len(signature) < 16:
        _fail()
    stamp = _int(now, 0, 10 ** 9)
    state = dict(ready)
    state.update(
        {
            "state": "parsed",
            "stage": "token",
            "stages": list(STAGES[:1]),
            "header": header,
            "claims": claims,
            "signature": signature,
            "now": stamp,
        }
    )
    return state


def check_header(parsed):
    """Require a signed JWT header with an allowed algorithm and a key id."""
    if parsed.get("state") != "parsed":
        return parsed
    header = _exact(parsed["header"], ("alg", "typ", "kid"))
    alg = _text(header["alg"], 16)
    if alg not in parsed["algorithms"]:
        _fail()
    typ = _text(header["typ"], 8)
    if typ != "JWT":
        _fail()
    kid = _text(header["kid"], 32)
    if IDENT.match(kid) is None:
        _fail()
    state = dict(parsed)
    state.update({"state": "headed", "stage": "header", "stages": list(STAGES[:2]), "alg": alg, "kid": kid})
    return state


def check_claims(headed):
    """Check issuer, audience and the validity window of the token."""
    if headed.get("state") != "headed":
        return headed
    claims = _exact(
        headed["claims"],
        ("iss", "aud", "sub", "iat", "exp", "nbf", "jti", "status_index"),
    )
    issuer = _text(claims["iss"], 96)
    if issuer != headed["issuer"]:
        return _skip("claims", "issuer")
    audience = _text(claims["aud"], 64)
    if audience != headed["audience"]:
        return _skip("claims", "audience")
    subject = _text(claims["sub"], 64)
    if IDENT.match(subject) is None:
        _fail()
    jti = _text(claims["jti"], 64)
    if IDENT.match(jti) is None:
        _fail()
    not_before = _int(claims["nbf"], 0, 10 ** 9)
    expires = _int(claims["exp"], 0, 10 ** 9)
    issued = _int(claims["iat"], 0, 10 ** 9)
    index = _int(claims["status_index"], 0, INDEX_MAX)
    if expires <= not_before:
        _fail()
    if issued < not_before or issued >= expires:
        _fail()
    if headed["now"] + headed["skew"] < not_before:
        return _skip("claims", "not_yet")
    if headed["now"] >= expires:
        return _skip("claims", "expired")
    state = dict(headed)
    state.update(
        {
            "state": "claimed",
            "stage": "claims",
            "stages": list(STAGES[:3]),
            "subject": subject,
            "expires": expires,
            "not_before": not_before,
            "status_index": index,
            "jti": jti,
        }
    )
    return state


def check_list(claimed, status_list):
    """Validate the referenced status list and its own validity."""
    if claimed.get("state") != "claimed":
        return claimed
    body = _exact(status_list, ("iss", "aud", "bits", "list", "exp"))
    issuer = _text(body["iss"], 96)
    if issuer != claimed["issuer"]:
        return _skip("list", "issuer")
    audience = _text(body["aud"], 64)
    if audience != claimed["status_audience"]:
        return _skip("list", "audience")
    bits = _int(body["bits"], 1, 8)
    if bits not in BITS:
        _fail()
    if bits != claimed["bits"]:
        return _skip("list", "bits")
    expires = _int(body["exp"], 0, 10 ** 9)
    if expires <= claimed["now"]:
        return _skip("list", "expired")
    try:
        data = _decode_url(body["list"], 4096)
    except ValueError:
        _fail()
    if not data:
        _fail()
    state = dict(claimed)
    state.update(
        {
            "state": "listed",
            "stage": "list",
            "stages": list(STAGES[:4]),
            "bits": bits,
            "data": data,
            "list_expires": expires,
        }
    )
    return state


def check_status(listed):
    """Extract the packed status value for the claimed index."""
    if listed.get("state") != "listed":
        return listed
    bits = listed["bits"]
    data = listed["data"]
    index = listed["status_index"]
    per_byte = 8 // bits
    capacity = len(data) * per_byte
    if index >= capacity:
        return _skip("status", "range")
    byte = data[index // per_byte]
    shift = (index % per_byte) * bits
    value = (byte >> shift) & ((1 << bits) - 1)
    label = VALUES[value] if value < len(VALUES) else "invalid"
    state = dict(listed)
    state.update(
        {
            "state": "checked",
            "stage": "status",
            "stages": list(STAGES[:5]),
            "value": value,
            "label": label,
        }
    )
    return state


def decide(checked):
    """Allow the token only when the status list says it is valid."""
    if checked.get("state") != "checked":
        return checked
    material = "{}:{}:{}:{}".format(checked["subject"], checked["jti"], checked["value"], checked["now"])
    digest = hashlib.sha256(material.encode("ascii")).hexdigest()[:24]
    return {
        "state": "decided",
        "stage": "decision",
        "stages": list(STAGES),
        "allowed": checked["value"] == 0,
        "status": checked["label"],
        "subject": checked["subject"],
        "audience": checked["audience"],
        "evidence": "sts_" + digest,
    }


def run_status(document, token, status_list, now):
    """Drive token, header, claims, list, status and decision."""
    try:
        ready = compile_policy(document)
    except (ValueError, TypeError):
        return _rejected("token", "malformed_policy")
    try:
        parsed = parse_token(ready, token, now)
    except (ValueError, TypeError, KeyError):
        return _rejected("token", "malformed_token")
    if parsed["state"] != "parsed":
        return parsed
    try:
        headed = check_header(parsed)
    except (ValueError, TypeError, KeyError):
        return _rejected("header", "malformed_header")
    if headed["state"] != "headed":
        return headed
    try:
        claimed = check_claims(headed)
    except (ValueError, TypeError, KeyError):
        return _rejected("claims", "malformed_claims")
    if claimed["state"] != "claimed":
        return claimed
    try:
        listed = check_list(claimed, status_list)
    except (ValueError, TypeError, KeyError):
        return _rejected("list", "malformed_list")
    if listed["state"] != "listed":
        return listed
    try:
        checked = check_status(listed)
    except (ValueError, TypeError, KeyError):
        return _rejected("status", "malformed_status")
    if checked["state"] != "checked":
        return checked
    return decide(checked)