"""Huawei Cloud SDK-HMAC-SHA256 signer, PKCE(SHA-256), and ES256 DPoP helpers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping
from urllib.parse import unquote, urlsplit

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

ALGORITHM = "SDK-HMAC-SHA256"
DEFAULT_UNSIGNED = frozenset(
    {
        "authorization", "connection", "keep-alive", "proxy-authenticate",
        "proxy-authorization", "te", "trailers", "transfer-encoding",
        "upgrade", "accept-encoding", "x-language",
    }
)


def b64url_nopad(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def uri_encode(value: str) -> str:
    unreserved = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~"
    out = bytearray()
    for b in value.encode("utf-8"):
        out.append(b) if b in unreserved else out.extend(f"%{b:02X}".encode("ascii"))
    return out.decode("ascii")


def canonical_uri(path: str) -> str:
    if not path:
        return "/"
    decoded = unquote(path)
    if not decoded.startswith("/"):
        decoded = "/" + decoded
    parts: list[str] = []
    for seg in decoded.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if parts:
                parts.pop()
            continue
        parts.append(seg)
    encoded = "/" + "/".join(uri_encode(p) for p in parts)
    return encoded if encoded.endswith("/") else encoded + "/"


def canonical_query_string(query: str) -> str:
    if not query:
        return ""
    pairs: list[tuple[str, str]] = []
    for part in query.split("&"):
        if not part:
            continue
        rn, rv = part.split("=", 1) if "=" in part else (part, "")
        pairs.append((uri_encode(unquote(rn)), uri_encode(unquote(rv))))
    pairs.sort()
    return "&".join(f"{k}={v}" for k, v in pairs)


def sign_request(
    *,
    method: str,
    url: str,
    ak: str,
    sk: str,
    headers: Mapping[str, str] | None = None,
    body: bytes | str | None = None,
    security_token: str | None = None,
    project_id: str | None = None,
    sdk_date: str | None = None,
    sign_language: bool = False,
) -> dict[str, str]:
    """Compute Huawei SDK-HMAC-SHA256 headers (always trailing `/` in canonical URI)."""
    body_bytes = b"" if body is None else (body.encode("utf-8") if isinstance(body, str) else body)
    parsed = urlsplit(url)
    hdrs: dict[str, str] = {str(k): str(v) for k, v in (headers or {}).items()}
    if not any(k.lower() == "host" for k in hdrs):
        hdrs["Host"] = parsed.netloc
    if sdk_date is None:
        existing = next((v for k, v in hdrs.items() if k.lower() == "x-sdk-date"), None)
        sdk_date = existing or datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    hdrs = {k: v for k, v in hdrs.items() if k.lower() != "x-sdk-date"}
    hdrs["X-Sdk-Date"] = sdk_date
    if security_token:
        hdrs = {k: v for k, v in hdrs.items() if k.lower() != "x-security-token"}
        hdrs["X-Security-Token"] = security_token
    if project_id:
        hdrs = {k: v for k, v in hdrs.items() if k.lower() != "x-project-id"}
        hdrs["X-Project-Id"] = project_id

    unsigned = set(DEFAULT_UNSIGNED)
    if sign_language:
        unsigned.discard("x-language")

    collected = {k.lower().strip(): v.strip() for k, v in hdrs.items() if k.lower().strip() not in unsigned}
    names = sorted(collected)
    canon_headers = "".join(f"{n}:{collected[n]}\n" for n in names)
    signed_headers = ";".join(names)
    payload_hash = hashlib.sha256(body_bytes).hexdigest()
    canon_req = f"{method.upper()}\n{canonical_uri(parsed.path or '/')}\n{canonical_query_string(parsed.query)}\n{canon_headers}\n{signed_headers}\n{payload_hash}"
    str_to_sign = f"{ALGORITHM}\n{sdk_date}\n{hashlib.sha256(canon_req.encode('utf-8')).hexdigest()}"
    sig = hmac.new(sk.encode("utf-8"), str_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    hdrs["Authorization"] = f"{ALGORITHM} Access={ak}, SignedHeaders={signed_headers}, Signature={sig}"
    return hdrs


@dataclass(frozen=True, slots=True)
class PkcePair:
    code_verifier: str
    code_challenge: str
    code_challenge_method: str = "SHA-256"  # Literal "SHA-256", NOT "S256"!


def generate_pkce_pair() -> PkcePair:
    verifier = secrets.token_bytes(64).hex()
    challenge = b64url_nopad(hashlib.sha256(verifier.encode("ascii")).digest())
    return PkcePair(code_verifier=verifier, code_challenge=challenge, code_challenge_method="SHA-256")


def generate_p256_jwk_pair() -> dict[str, dict[str, str]]:
    pk = ec.generate_private_key(ec.SECP256R1())
    nums = pk.private_numbers()
    pub = nums.public_numbers
    pub_jwk = {
        "kty": "EC",
        "crv": "P-256",
        "x": b64url_nopad(pub.x.to_bytes(32, "big")),
        "y": b64url_nopad(pub.y.to_bytes(32, "big")),
    }
    priv_jwk = {**pub_jwk, "d": b64url_nopad(nums.private_value.to_bytes(32, "big"))}
    return {"private_jwk": priv_jwk, "public_jwk": pub_jwk}


def _b64url_to_int(text: str) -> int:
    padded = text + "=" * ((4 - len(text) % 4) % 4)
    return int.from_bytes(base64.urlsafe_b64decode(padded.encode("ascii")), "big")


def build_dpop_proof(dpop: dict[str, Any], method: str, htu: str, *, now: int | None = None) -> str:
    pub = dpop["public_jwk"]
    priv = dpop["private_jwk"]
    header = {"alg": "ES256", "typ": "dpop+jwt", "jwk": {k: pub[k] for k in ("kty", "crv", "x", "y")}}
    payload = {
        "htm": method.upper(),
        "htu": htu,
        "iat": int(time.time() if now is None else now),
        "jti": secrets.token_bytes(16).hex(),
    }
    si = (
        f"{b64url_nopad(json.dumps(header, separators=(',', ':')).encode('utf-8'))}."
        f"{b64url_nopad(json.dumps(payload, separators=(',', ':')).encode('utf-8'))}"
    )
    key = ec.EllipticCurvePrivateNumbers(
        _b64url_to_int(priv["d"]),
        ec.EllipticCurvePublicNumbers(_b64url_to_int(priv["x"]), _b64url_to_int(priv["y"]), ec.SECP256R1()),
    ).private_key()
    r, s = decode_dss_signature(key.sign(si.encode("ascii"), ec.ECDSA(hashes.SHA256())))
    raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return f"{si}.{b64url_nopad(raw)}"
