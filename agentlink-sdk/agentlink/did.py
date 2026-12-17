"""DID public-key assertion binding (SPEC v1 §12.5).

Binds an AgentLink identity document to an external DID, so a tampered
Registry / document substitution fails: the attacker would need the DID
private key (e.g. aWeb `.aw/signing.key`) to re-sign the assertion for the
current `epoch`.

Supported DID methods:
  - `did:key`  — Ed25519 multicodec 0xed01 (base58btc `z6Mk...`), self-contained.
  - `did:web`  — W3C did:web HTTPS resolution (`https://<host>/.well-known/did.json`
    or `https://<host>/<path>/did.json`), Ed25519 verification method selected
    from `verificationMethod` (constrained by `assertionMethod` when present),
    with `publicKeyMultibase` / `publicKeyJwk` / legacy `publicKeyBase58`.
  - `did:aw`   — not supported yet (needs aWeb ledger resolution).

No third-party DID library is required: base58btc, multicodec, base64url and
the small DID-document subset are implemented here. Standard library only
(`urllib` for HTTPS fetching, TLS verification always enabled).
"""
from __future__ import annotations

import base64
import copy
import json
import re
import ssl
import threading
import time
import urllib.parse
import urllib.request
from typing import Any, Callable, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from .crypto import canonical_json_bytes

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_ED25519_PUB_PREFIX = b"\xed\x01"

_DID_WEB_PREFIX = "did:web:"
_HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_FRAGMENT_RE = re.compile(r"^[A-Za-z0-9._:-]+$")
_BAD_PCT_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")
_ED25519_VM_TYPES = frozenset({
    "Ed25519VerificationKey2020", "Ed25519VerificationKey2018",
    "Multikey", "JsonWebKey2020",
})

DEFAULT_DOC_MAX_BYTES = 262144
DEFAULT_FETCH_TIMEOUT = 5.0
DEFAULT_CACHE_TTL = 300.0


class DidResolutionError(ValueError):
    """A DID cannot be parsed, resolved, or mapped to an Ed25519 key."""


def b58encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = _B58[r] + out
    for b in data:
        if b == 0:
            out = "1" + out
        else:
            break
    return out


def b58decode(text: str) -> bytes:
    if not isinstance(text, str):
        raise ValueError("base58 value must be a string")
    n = 0
    for ch in text:
        idx = _B58.find(ch)
        if idx < 0:
            raise ValueError(f"invalid base58 character: {ch!r}")
        n = n * 58 + idx
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(text) - len(text.lstrip("1"))
    return b"\x00" * pad + raw


def did_key_from_public(public: bytes) -> str:
    """Ed25519 raw public key (32 bytes) -> `did:key:z6Mk...`."""
    if len(public) != 32:
        raise ValueError("ed25519 public key must be 32 bytes")
    return "did:key:z" + b58encode(_ED25519_PUB_PREFIX + public)


def ed25519_public_from_did_key(did: str) -> bytes:
    """`did:key:z6Mk...` -> Ed25519 raw public key (32 bytes)."""
    if not isinstance(did, str) or not did.startswith("did:key:z"):
        raise ValueError("only base58btc did:key is supported")
    raw = b58decode(did[len("did:key:"):][1:])
    if len(raw) != 34 or raw[:2] != _ED25519_PUB_PREFIX:
        raise ValueError("not an Ed25519 did:key (multicodec prefix mismatch)")
    return raw[2:]


def load_aweb_signing_key(path: str) -> ed25519.Ed25519PrivateKey:
    """Load aWeb's `.aw/signing.key` (PEM-wrapped 32-byte Ed25519 seed)."""
    text = open(path, encoding="utf-8").read()
    body = "".join(line.strip() for line in text.splitlines()
                   if line.strip() and not line.startswith("-----"))
    seed = base64.b64decode(body)
    if len(seed) != 32:
        raise ValueError(f"unexpected signing.key length: {len(seed)} bytes")
    return ed25519.Ed25519PrivateKey.from_private_bytes(seed)


def did_key_of_private_key(private_key: ed25519.Ed25519PrivateKey) -> str:
    pub = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return did_key_from_public(pub)


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(value: str) -> bytes:
    return base64.b64decode(value + "=" * (-len(value) % 4), validate=True)


# --------------------------------------------------------------------------
# DID binding (payload signed by the DID's Ed25519 key)
# --------------------------------------------------------------------------

def _binding_payload(agent_id: str, epoch: int, signing_key_b64: str, did: str) -> dict[str, Any]:
    return {"agent_id": agent_id, "epoch": epoch,
            "signing_key": signing_key_b64, "did": did}


def build_did_binding(agent_id: str, epoch: int, signing_key_b64: str,
                      did_private_key: ed25519.Ed25519PrivateKey, *,
                      did: Optional[str] = None) -> dict[str, Any]:
    """Sign 'this AgentLink signing key at this epoch belongs to this DID'.

    `did` defaults to the `did:key` derived from `did_private_key`; pass an
    explicit `did:web:...` (whose DID document publishes the matching key) to
    bind to a web-hosted DID.
    """
    if did is None:
        did = did_key_of_private_key(did_private_key)
    elif not isinstance(did, str):
        raise ValueError("did must be a string")
    elif did.startswith(_DID_WEB_PREFIX):
        did_web_url(did)  # syntax check only; raises DidResolutionError if malformed
    payload = _binding_payload(agent_id, epoch, signing_key_b64, did)
    sig = did_private_key.sign(canonical_json_bytes(payload))
    return {
        "did": did,
        "payload": payload,
        "signature": {"algorithm": "Ed25519", "value": _b64e(sig)},
    }


def verify_did_binding(binding: Any, *, agent_id: str, epoch: int,
                       signing_key_b64: str,
                       resolver: Optional["DidWebResolver"] = None,
                       require_did_host_match: bool = False) -> tuple[bool, str]:
    """Verify a DID binding against the document fields it must be tied to.

    `resolver`: optional `DidWebResolver` used for `did:web` resolution (a
    default HTTPS resolver is used when omitted).
    `require_did_host_match`: for `did:web`, require the DID's web host to equal
    the domain of `agent_id` (`agentlink://<domain>/<name>`). `did:key` is
    self-contained and unaffected by this flag.
    """
    if not isinstance(binding, dict):
        return False, "did_binding must be an object"
    did = binding.get("did")
    payload = binding.get("payload")
    sig = binding.get("signature") or {}
    if not isinstance(did, str) or not isinstance(payload, dict):
        return False, "did_binding missing did/payload"
    if sig.get("algorithm") != "Ed25519" or not isinstance(sig.get("value"), str):
        return False, "did_binding signature malformed"
    try:
        if did.startswith(_DID_WEB_PREFIX):
            base, _ = _split_did_web(did)
            if require_did_host_match:
                expected = _agent_domain(agent_id)
                actual = _normalize_host(_did_web_hostport(base))
                if expected is None or actual != expected:
                    return False, (f"did:web host {actual!r} does not match "
                                   f"agent_id domain {expected!r}")
            public = (resolver or default_did_web_resolver()).resolve_public_key(did)
        else:
            public = ed25519_public_from_did_key(did)
        pub = ed25519.Ed25519PublicKey.from_public_bytes(public)
    except Exception as ex:
        return False, f"invalid DID {did[:96]!r}: {ex}"
    expected = _binding_payload(agent_id, epoch, signing_key_b64, did)
    if payload != expected:
        return False, "did_binding payload does not match document agent_id/epoch/signing_key"
    try:
        pub.verify(_b64d(sig["value"]), canonical_json_bytes(payload))
    except Exception:
        return False, "did_binding signature invalid"
    return True, ""


# --------------------------------------------------------------------------
# did:web URL derivation
# --------------------------------------------------------------------------

def _split_did_web(did: str) -> tuple[str, Optional[str]]:
    if not isinstance(did, str) or not did.startswith(_DID_WEB_PREFIX):
        raise DidResolutionError("not a did:web DID")
    base, sep, frag = did.partition("#")
    if len(base) <= len(_DID_WEB_PREFIX):
        raise DidResolutionError("did:web missing method-specific identifier")
    if not base.isascii() or any(ch in base for ch in " \t\r\n?/\\@"):
        raise DidResolutionError("did:web contains forbidden characters")
    if sep and (not frag or not _FRAGMENT_RE.match(frag)):
        raise DidResolutionError("did:web fragment is malformed")
    return base, (frag if sep else None)


def _pct_decode(text: str) -> str:
    if _BAD_PCT_RE.search(text):
        raise DidResolutionError(f"malformed percent-encoding in did:web: {text!r}")
    dec = urllib.parse.unquote(text)
    if not dec.isascii():
        raise DidResolutionError("did:web must be ASCII after percent-decoding")
    return dec


def _validate_web_host(host_raw: str) -> str:
    """Validate host[:port]; returns canonical lowercase `host` or `host:port`."""
    if not isinstance(host_raw, str) or not host_raw or len(host_raw) > 260:
        raise DidResolutionError("did:web host is empty or too long")
    if not host_raw.isascii() or any(
            ch in host_raw for ch in "/\\@?# \t\r\n%"):
        raise DidResolutionError("did:web host contains forbidden characters")
    host, port_txt = host_raw, None
    if ":" in host_raw:
        if host_raw.count(":") != 1:
            raise DidResolutionError("did:web host must be host or host%3Aport")
        host, port_txt = host_raw.rsplit(":", 1)
        if not port_txt.isdigit() or not (1 <= int(port_txt) <= 65535):
            raise DidResolutionError("did:web port is invalid")
    host = host.lower()
    if not host or len(host) > 253 or host.endswith(".") or host.startswith("."):
        raise DidResolutionError("did:web host is invalid")
    labels = host.split(".")
    if any(len(label) > 63 or not _HOST_LABEL_RE.match(label) for label in labels):
        raise DidResolutionError("did:web host is invalid")
    return f"{host}:{int(port_txt)}" if port_txt is not None else host


def _did_web_hostport(base_did: str) -> str:
    msid = base_did[len(_DID_WEB_PREFIX):]
    first = msid.split(":", 1)[0]
    return _validate_web_host(_pct_decode(first))


def did_web_url(did: str) -> str:
    """Map a `did:web` DID to its HTTPS DID-document URL (W3C did:web).

    `did:web:example.com` -> `https://example.com/.well-known/did.json`
    `did:web:example.com:u:alice` -> `https://example.com/u/alice/did.json`
    `did:web:example.com%3A8443` -> `https://example.com:8443/.well-known/did.json`
    A `#fragment` selects a verification method and is not part of the URL.
    """
    base, _ = _split_did_web(did)
    if len(base) > 2048:
        raise DidResolutionError("did:web is too long")
    msid = base[len(_DID_WEB_PREFIX):]
    parts = msid.split(":")
    if any(not p for p in parts):
        raise DidResolutionError("did:web contains an empty segment")
    host = _validate_web_host(_pct_decode(parts[0]))
    if len(parts) == 1:
        return f"https://{host}/.well-known/did.json"
    segments: list[str] = []
    for raw in parts[1:]:
        dec = _pct_decode(raw)
        if not dec or dec in (".", ".."):
            raise DidResolutionError("did:web path contains an invalid segment")
        if any(ch in dec for ch in "/\\?#") or any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in dec):
            raise DidResolutionError("did:web path segment contains forbidden characters")
        segments.append(urllib.parse.quote(dec, safe="-._~"))
    return f"https://{host}/" + "/".join(segments) + "/did.json"


def _normalize_host(hostport: str) -> str:
    value = hostport.strip().lower()
    if value.endswith(":443"):
        value = value[:-4]
    return value


def _agent_domain(agent_id: str) -> Optional[str]:
    if not isinstance(agent_id, str) or "://" not in agent_id:
        return None
    authority = agent_id.split("://", 1)[1].split("/", 1)[0]
    if "@" in authority:
        authority = authority.rsplit("@", 1)[1]
    if not authority:
        return None
    return _normalize_host(authority)


# --------------------------------------------------------------------------
# did:web DID-document parsing
# --------------------------------------------------------------------------

def _b64url_decode(value: Any) -> bytes:
    if not isinstance(value, str) or not value:
        raise DidResolutionError("empty base64url value")
    if not re.fullmatch(r"[A-Za-z0-9_-]+={0,2}", value):
        raise DidResolutionError("malformed base64url value")
    s = value.rstrip("=").replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
    except Exception as ex:
        raise DidResolutionError("malformed base64url value") from ex


def _public_from_multibase(value: Any) -> bytes:
    if not isinstance(value, str) or len(value) < 2:
        raise DidResolutionError("publicKeyMultibase must be a non-empty string")
    prefix, body = value[0], value[1:]
    try:
        if prefix == "z":
            raw = b58decode(body)
        elif prefix == "u":
            raw = _b64url_decode(body)
        else:
            raise DidResolutionError(f"unsupported multibase prefix: {prefix!r}")
    except DidResolutionError:
        raise
    except Exception as ex:
        raise DidResolutionError(f"invalid publicKeyMultibase: {ex}") from ex
    if len(raw) != 34 or raw[:2] != _ED25519_PUB_PREFIX:
        raise DidResolutionError("not an Ed25519 publicKeyMultibase (multicodec 0xed01)")
    return raw[2:]


def _public_from_jwk(jwk: Any) -> bytes:
    if not isinstance(jwk, dict) or "d" in jwk:
        raise DidResolutionError("publicKeyJwk must be a public JWK object")
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519":
        raise DidResolutionError("publicKeyJwk is not an Ed25519 OKP key")
    raw = _b64url_decode(jwk.get("x"))
    if len(raw) != 32:
        raise DidResolutionError("Ed25519 JWK x must decode to 32 bytes")
    return raw


def _extract_vm_public(vm: dict[str, Any], base_did: str) -> bytes:
    vid = vm.get("id")
    if not isinstance(vid, str) or not vid.startswith(base_did + "#") or \
            len(vid) <= len(base_did) + 1:
        raise DidResolutionError(f"verification method id {vid!r} is not under {base_did}")
    controller = vm.get("controller")
    if controller is not None and controller != base_did:
        raise DidResolutionError(f"verification method {vid} controller is not {base_did}")
    vtype = vm.get("type")
    if vtype is not None:
        if not isinstance(vtype, str):
            raise DidResolutionError("verification method type must be a string")
        if vtype not in _ED25519_VM_TYPES and "ed25519" not in vtype.lower():
            raise DidResolutionError(f"unsupported verification method type: {vtype!r}")
    if "publicKeyJwk" in vm:
        return _public_from_jwk(vm["publicKeyJwk"])
    if "publicKeyMultibase" in vm:
        return _public_from_multibase(vm["publicKeyMultibase"])
    if "publicKeyBase58" in vm:
        try:
            raw = b58decode(vm["publicKeyBase58"])
        except Exception as ex:
            raise DidResolutionError(f"invalid publicKeyBase58: {ex}") from ex
        if len(raw) != 32:
            raise DidResolutionError("publicKeyBase58 must decode to 32 bytes")
        return raw
    raise DidResolutionError("verification method has no supported public key material")


def ed25519_public_from_did_web_document(doc: Any, did: str) -> bytes:
    """Select and decode the Ed25519 public key authorized by a did:web document.

    - `doc.id` must equal the DID base (without `#fragment`); deactivated
      documents are rejected.
    - When `assertionMethod` is present, only keys it authorizes (by reference
      or embedded object) are eligible.
    - When the DID carries `#fragment`, exactly that verification method is
      used and must be assertion-authorized when `assertionMethod` is present.
    - Otherwise there must be exactly one distinct Ed25519 assertion key;
      multiple keys are rejected as ambiguous (pin a fragment).
    """
    base, fragment = _split_did_web(did)
    if not isinstance(doc, dict):
        raise DidResolutionError("DID document must be a JSON object")
    if doc.get("id") != base:
        raise DidResolutionError(
            f"DID document id {doc.get('id')!r} does not match {base}")
    if doc.get("deactivated") is True:
        raise DidResolutionError("DID document is deactivated")
    methods = doc.get("verificationMethod")
    if not isinstance(methods, list) or not methods:
        raise DidResolutionError("DID document has no verificationMethod")
    by_id: dict[str, dict[str, Any]] = {}
    for vm in methods:
        if not isinstance(vm, dict) or not isinstance(vm.get("id"), str):
            raise DidResolutionError("verificationMethod entries must be objects with a string id")
        if vm["id"] in by_id:
            raise DidResolutionError(f"duplicate verificationMethod id: {vm['id']}")
        by_id[vm["id"]] = vm

    assertion = doc.get("assertionMethod")
    assertion_ids: Optional[set[str]] = None
    embedded: dict[str, dict[str, Any]] = {}
    if assertion is not None:
        if not isinstance(assertion, list) or not assertion:
            raise DidResolutionError("assertionMethod must be a non-empty array")
        assertion_ids = set()
        for ref in assertion:
            if isinstance(ref, str):
                assertion_ids.add(ref)
            elif isinstance(ref, dict) and isinstance(ref.get("id"), str):
                assertion_ids.add(ref["id"])
                embedded[ref["id"]] = ref
            else:
                raise DidResolutionError("malformed assertionMethod entry")

    def lookup(vm_id: str) -> Optional[dict[str, Any]]:
        return by_id.get(vm_id) or embedded.get(vm_id)

    if fragment:
        target_id = base + "#" + fragment
        if assertion_ids is not None and target_id not in assertion_ids:
            raise DidResolutionError(
                f"verification method {target_id} is not authorized for assertions")
        vm = lookup(target_id)
        if vm is None:
            raise DidResolutionError(f"verification method {target_id} not found")
        return _extract_vm_public(vm, base)

    if assertion_ids is not None:
        pool_ids = sorted(assertion_ids)
        pool = [lookup(i) for i in pool_ids]
    else:
        pool = list(by_id.values())
    if not pool:
        raise DidResolutionError("no assertion verification method in DID document")

    keys: dict[bytes, str] = {}
    errors: list[str] = []
    for vm in pool:
        if vm is None:
            errors.append("dangling reference")
            continue
        try:
            key = _extract_vm_public(vm, base)
        except DidResolutionError as ex:
            errors.append(f"{vm.get('id')}: {ex}")
            continue
        keys.setdefault(key, vm.get("id", ""))
    if not keys:
        raise DidResolutionError(
            "no usable Ed25519 assertion key in DID document" +
            (f" ({'; '.join(errors[:3])})" if errors else ""))
    if len(keys) > 1:
        raise DidResolutionError(
            "ambiguous DID document: multiple Ed25519 assertion keys; pin a #fragment")
    key, vm_id = next(iter(keys.items()))
    return key


# --------------------------------------------------------------------------
# did:web HTTPS fetching + caching resolver
# --------------------------------------------------------------------------

class _OriginCheckingRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, expected_netloc: str):
        super().__init__()
        self.expected_netloc = expected_netloc.lower()

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlsplit(newurl)
        if parsed.scheme != "https" or parsed.netloc.lower() != self.expected_netloc:
            raise DidResolutionError(
                f"refusing did:web redirect to a different origin: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _default_fetcher(url: str, timeout: float, max_bytes: int) -> bytes:
    """HTTPS-only fetcher with TLS verification, same-origin redirects only."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise DidResolutionError("did:web resolution requires an https URL")
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        _OriginCheckingRedirectHandler(parsed.netloc),
        urllib.request.HTTPSHandler(context=ctx),
    )
    req = urllib.request.Request(url, headers={
        "Accept": "application/did+ld+json, application/json;q=0.9, */*;q=0.1",
        "User-Agent": "agentlink-sdk-did-web/1",
    })
    try:
        with opener.open(req, timeout=timeout) as resp:
            final = urllib.parse.urlsplit(resp.geturl())
            if final.scheme != "https" or final.netloc.lower() != parsed.netloc.lower():
                raise DidResolutionError("did:web fetch left the https origin")
            status = getattr(resp, "status", 200)
            if status != 200:
                raise DidResolutionError(f"did:web fetch returned HTTP {status}")
            data = resp.read(max_bytes + 1)
    except DidResolutionError:
        raise
    except Exception as ex:
        raise DidResolutionError(f"did:web fetch failed: {ex}") from ex
    if len(data) > max_bytes:
        raise DidResolutionError("DID document exceeds size limit")
    return data


class DidWebResolver:
    """Resolve `did:web` documents over HTTPS with TTL caching and policy hooks.

    Parameters:
      fetcher: `fetcher(url, timeout, max_bytes) -> bytes | str | dict`. Defaults
        to the hardened HTTPS fetcher; inject a stub for offline tests.
      ttl: cache lifetime in seconds (0 disables caching).
      timeout / max_bytes: network timeout and response-size limit.
      allowed_domains: optional trust-anchor whitelist of hostnames (exact match
        or subdomain). When set, DIDs on other domains fail before any fetch.
      clock: monotonic clock injectable for tests.
    """

    def __init__(self, fetcher: Optional[Callable[[str, float, int], Any]] = None, *,
                 ttl: float = DEFAULT_CACHE_TTL,
                 timeout: float = DEFAULT_FETCH_TIMEOUT,
                 max_bytes: int = DEFAULT_DOC_MAX_BYTES,
                 allowed_domains: Optional[list[str]] = None,
                 clock: Optional[Callable[[], float]] = None):
        if ttl < 0 or timeout <= 0 or max_bytes <= 0:
            raise ValueError("ttl must be >= 0, timeout and max_bytes must be > 0")
        self._fetcher = fetcher or _default_fetcher
        self.ttl = float(ttl)
        self.timeout = float(timeout)
        self.max_bytes = int(max_bytes)
        if allowed_domains is not None:
            self.allowed_domains: Optional[tuple[str, ...]] = tuple(
                d.strip().lower().rstrip(".") for d in allowed_domains if d.strip())
            if not self.allowed_domains:
                raise ValueError("allowed_domains must not be empty when provided")
        else:
            self.allowed_domains = None
        self._clock = clock or time.monotonic
        self._cache: dict[str, tuple[float, dict[str, Any]]] = {}
        self._lock = threading.Lock()
        self._fetch_lock = threading.Lock()

    def _check_allowed(self, base_did: str) -> None:
        if self.allowed_domains is None:
            return
        host = _normalize_host(_did_web_hostport(base_did))
        hostname = host.rsplit(":", 1)[0] if ":" in host else host
        for domain in self.allowed_domains:
            if hostname == domain or hostname.endswith("." + domain):
                return
        raise DidResolutionError(
            f"did:web host {hostname!r} is not in allowed_domains")

    def resolve_document(self, did: str, *, force_refresh: bool = False) -> dict[str, Any]:
        base, _ = _split_did_web(did)
        self._check_allowed(base)
        if not force_refresh and self.ttl > 0:
            with self._lock:
                entry = self._cache.get(base)
                if entry is not None and self._clock() - entry[0] < self.ttl:
                    return copy.deepcopy(entry[1])
        with self._fetch_lock:
            if not force_refresh and self.ttl > 0:
                with self._lock:
                    entry = self._cache.get(base)
                    if entry is not None and self._clock() - entry[0] < self.ttl:
                        return copy.deepcopy(entry[1])
            url = did_web_url(base)
            try:
                raw = self._fetcher(url, self.timeout, self.max_bytes)
            except DidResolutionError:
                raise
            except Exception as ex:
                raise DidResolutionError(f"did:web fetch failed: {ex}") from ex
            if isinstance(raw, dict):
                doc = copy.deepcopy(raw)
            else:
                if isinstance(raw, (bytes, bytearray)):
                    if len(raw) > self.max_bytes:
                        raise DidResolutionError("DID document exceeds size limit")
                    try:
                        text = bytes(raw).decode("utf-8")
                    except UnicodeDecodeError as ex:
                        raise DidResolutionError("DID document is not valid UTF-8") from ex
                elif isinstance(raw, str):
                    text = raw
                else:
                    raise DidResolutionError("fetcher must return bytes, str, or dict")
                try:
                    doc = json.loads(text)
                except json.JSONDecodeError as ex:
                    raise DidResolutionError(f"DID document is not valid JSON: {ex}") from ex
            if not isinstance(doc, dict):
                raise DidResolutionError("DID document must be a JSON object")
            with self._lock:
                if self.ttl > 0:
                    self._cache[base] = (self._clock(), copy.deepcopy(doc))
            return doc

    def resolve_public_key(self, did: str) -> bytes:
        doc = self.resolve_document(did)
        return ed25519_public_from_did_web_document(doc, did)

    def invalidate(self, did: str) -> None:
        base, _ = _split_did_web(did)
        with self._lock:
            self._cache.pop(base, None)

    def clear(self) -> None:
        with self._lock:
            self._cache.clear()


_default_resolver: Optional[DidWebResolver] = None
_default_resolver_lock = threading.Lock()


def default_did_web_resolver() -> DidWebResolver:
    """Process-wide resolver using the hardened HTTPS fetcher."""
    global _default_resolver
    if _default_resolver is None:
        with _default_resolver_lock:
            if _default_resolver is None:
                _default_resolver = DidWebResolver()
    return _default_resolver


def resolve_did_public_key(did: str, *,
                           resolver: Optional[DidWebResolver] = None) -> bytes:
    """Resolve a DID (did:key or did:web) to its Ed25519 raw public key."""
    if not isinstance(did, str):
        raise DidResolutionError("DID must be a string")
    if did.startswith("did:key:"):
        try:
            return ed25519_public_from_did_key(did)
        except Exception as ex:
            raise DidResolutionError(str(ex)) from ex
    if did.startswith(_DID_WEB_PREFIX):
        return (resolver or default_did_web_resolver()).resolve_public_key(did)
    if did.startswith("did:aw:"):
        raise DidResolutionError("did:aw is not supported yet (requires aWeb ledger)")
    raise DidResolutionError(f"unsupported DID method: {did.split(':', 2)[:2]}")
