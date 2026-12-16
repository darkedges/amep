"""Builds keys.json and fixtures/*.json for check.py: AAuth response signing through intermediaries (section 6).
Deterministic TEST keys (seed = SHA-256 of a label); never use this derivation for real keys. Run: python3 -I gen.py"""
from __future__ import annotations

import base64
import gzip
import hashlib
import json
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = os.path.dirname(os.path.abspath(__file__))
CREATED = 1767225600
ORDER = {"order": "42", "card": "4111-1111-1111-1111", "total": "126.00", "currency": "GBP"}


def key(kid: str, roles: list[str]):
    sk = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f"aauth-test-key-v1:{kid}".encode()).digest())
    x = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return sk, {"kty": "OKP", "crv": "Ed25519", "x": base64.urlsafe_b64encode(x).decode().rstrip("="), "kid": kid, "alg": "Ed25519",
                "use": "sig", "roles": roles}


KEYS = {k: key(k, r) for k, r in [("resource-1", ["resource"]), ("resource-edge", ["resource"]), ("gw-1", ["intermediary"]),
                                  ("gw-2", ["intermediary"]), ("agent-1", ["agent"]),
                                  ("resource-old", ["resource"])]}   # rotated out: not in keys.json (13a-13d)
PUBLISHED = [k for k in KEYS if k != "resource-old"]
B64 = lambda b: base64.b64encode(b).decode()  # noqa: E731
DIGEST = lambda body: f"sha-256=:{B64(hashlib.sha256(body).digest())}:"  # noqa: E731


def signed_request(created: int, method="GET", uri="https://api.shop.example/orders/42", content: bytes | None = None) -> dict:
    """The agent's signed request. The response binds to it through "signature";req (section 3), so a signed response
    can't be presented with another request, even one with the same method and target URI (Loek Janssen). The
    signature covers @method and @target-uri, and content-digest when the request has content (14b)."""
    items, rest = ['"@method"', '"@target-uri"'], f';created={created};keyid="agent-1";alg="ed25519"'
    lines = [f'"@method": {method}', f'"@target-uri": {uri}']
    if content is not None:
        items.append('"content-digest"')
        lines.append(f'"content-digest": {DIGEST(content)}')
    b = "\n".join(lines + [f'"@signature-params": ({" ".join(items)}){rest}'])
    sig = KEYS["agent-1"][0].sign(b.encode())
    headers = [["signature-input", f"req=({' '.join(items)}){rest}"], ["signature", f"req=:{B64(sig)}:"]]
    if content is None:
        return {"method": method, "target_uri": uri, "headers": headers}
    return {"method": method, "target_uri": uri, "headers": [["content-digest", DIGEST(content)]] + headers,
            "body_b64": B64(content)}


REQUEST = signed_request(CREATED)
OTHER_REQUEST = signed_request(CREATED + 60)   # same method and URI, a minute later
# The resource covers the request's signature, not its method and target URI (section 3).
RES_ITEMS = ['"@status"', '"content-type"', '"content-digest"', '"signature";req;key="req"']


def resign_items(label: str, upstream: str) -> list[str]:
    return [f'"signature";key="{upstream}"', f'"aauth-received-digest";key="{label}"', '"content-digest"', '"content-type"', '"@status"']


class Msg:
    def __init__(self, body: bytes, ctype="application/json", status=200, extra=None):
        self.status, self.body = status, body
        self.h = {"content-type": ctype, "content-digest": DIGEST(body), **(extra or {})}
        self.inputs, self.sigs, self.rdig = [], [], []
        self.request = REQUEST

    def value(self, cid: str) -> str:
        if cid == '"@status"':
            return str(self.status)
        if cid == '"signature";req;key="req"':
            return dict(self.request["headers"])["signature"].split("=", 1)[1]
        if cid.startswith('"signature";key='):
            lab = cid.split('"')[3]
            return next(v for k, v in self.sigs if k == lab)
        if cid.startswith('"aauth-received-digest";key='):
            lab = cid.split('"')[3]
            return next(v for k, v in self.rdig if k == lab)
        return self.h[cid.strip('"')]

    def sign(self, label: str, kid: str, items: list[str]):
        rest = f';created={CREATED};keyid="{kid}";alg="ed25519"'
        base = "\n".join([f"{c}: {self.value(c)}" for c in items] + [f'"@signature-params": ({" ".join(items)}){rest}'])
        sig = KEYS[kid][0].sign(base.encode())
        self.inputs.append((label, f"({' '.join(items)}){rest}"))
        self.sigs.append((label, f":{B64(sig)}:"))

    def resign(self, label: str, kid: str, upstream: str, new_body: bytes | None = None, mod: str | None = None, status=None,
               ctype=None, record=True):
        received = self.h["content-digest"]
        if new_body is not None:
            self.body = new_body
            self.h["content-digest"] = DIGEST(new_body)
        if status is not None:
            self.status = status
        if ctype is not None:
            self.h["content-type"] = ctype
        if record:
            self.rdig.append((label, f'"{received}"' + (f";mod={mod}" if mod else "")))
        items = resign_items(label, upstream)
        if not record:   # the re-signer covers an entry it never wrote
            rest = f';created={CREATED};keyid="{kid}";alg="ed25519"'
            self.inputs.append((label, f"({' '.join(items)}){rest}"))
            self.sigs.append((label, ":" + B64(b"\x00" * 64) + ":"))
            return
        self.sign(label, kid, items)

    def fixture(self, note: str, order=None) -> dict:
        h = dict(self.h)
        if self.inputs:
            h["signature-input"] = ", ".join(f"{k}={v}" for k, v in self.inputs)
            h["signature"] = ", ".join(f"{k}={v}" for k, v in self.sigs)
        if self.rdig:
            h["aauth-received-digest"] = ", ".join(f"{k}={v}" for k, v in self.rdig)
        names = order or list(h)
        return {"note": note, "request": self.request, "response": {"status": self.status, "headers": [[n, h[n]] for n in names],
                                                               "body_b64": B64(self.body)}}


def body(o) -> bytes:
    return json.dumps(o, separators=(",", ":")).encode()


redacted = {**ORDER, "card": "****-****-****-1111"}
narrowed = {k: v for k, v in redacted.items() if k != "currency"}
F = {}

m = Msg(body(ORDER)); m.sign("res", "resource-1", RES_ITEMS); m.h["via"] = "1.1 cdn.example"
F["01-pass-through-reordered-with-via"] = m.fixture("6.1: a CDN reorders fields and adds Via; nothing covered changes.",
                                                    order=["via", "signature", "content-digest", "signature-input", "content-type"])
m = Msg(body(ORDER)); m.sign("edge", "resource-edge", RES_ITEMS)
F["02-signed-at-the-resource-edge"] = m.fixture("6.2: the resource signs at its outermost component, so its internal gateway is covered.")
m = Msg(body(ORDER)); m.sign("res", "resource-1", RES_ITEMS); m.resign("gw", "gw-1", "res", body(redacted), "redact")
F["03-one-re-signer-redacts"] = m.fixture("6.3: a gateway redacts the card number and re-signs.")
m = Msg(body(ORDER)); m.sign("res", "resource-1", RES_ITEMS)
m.sigs[0] = ("res", ":" + B64(bytes(64)) + ":")   # the upstream signature failed before the gateway
m.resign("gw", "gw-1", "res", body(redacted), "redact")
F["04-re-signer-forwards-a-failed-upstream"] = m.fixture("6.3: the gateway forwards and re-signs although the upstream signature failed.")
m = Msg(body(ORDER)); m.sign("res", "resource-1", RES_ITEMS); m.resign("gw", "gw-1", "res", body(redacted), "redact", status=203)
F["05a-re-signer-changes-status"] = m.fixture("6.3: the re-signer changes @status, which it MUST NOT.")
m = Msg(body(ORDER)); m.sign("res", "resource-1", RES_ITEMS); m.resign("gw", "gw-1", "res", body(redacted), "redact", ctype="text/plain")
F["05b-re-signer-changes-content-type"] = m.fixture("6.3: the re-signer changes content-type, which it MUST NOT.")
gz1, gz2 = gzip.compress(body(ORDER), compresslevel=1, mtime=0), gzip.compress(body(ORDER), compresslevel=9, mtime=1)
m = Msg(gz1, extra={"content-encoding": "gzip"}); m.sign("res", "resource-1", RES_ITEMS); m.resign("gw", "gw-1", "res", gz2, "none")
F["06-recompression-only"] = m.fixture("6.5: only the compression changes; content-digest changes, so the gateway re-signs with class none.")
m = Msg(body(ORDER)); m.sign("res", "resource-1", RES_ITEMS); m.resign("gw", "gw-1", "res", body(redacted), "redact", record=False)
F["07-missing-received-digest"] = m.fixture("6.3: the re-signer adds no AAuth-Received-Digest entry, so the chain can't be rebuilt.")
m = Msg(body(ORDER)); m.sign("res", "resource-1", RES_ITEMS); m.resign("gw1", "gw-1", "res", body(redacted), "redact")
m2_items = resign_items("gw2", "res")
m.rdig.append(("gw2", m.rdig[0][1])); m.sign("gw2", "gw-2", m2_items)
F["08a-two-re-signers-cover-one-upstream"] = m.fixture("Refinement 1: two signatures both cover the resource's signature.")
m = Msg(body(ORDER)); m.sign("gw", "resource-1", RES_ITEMS); m.resign("gw", "gw-1", "gw", body(redacted), "redact")
F["08b-duplicate-label"] = m.fixture("Refinement 1: two signatures share the label gw.")
m = Msg(body(ORDER)); m.sign("res", "resource-1", RES_ITEMS); m.resign("gw1", "gw-1", "res", body(redacted), "redact")
m.resign("gw2", "gw-2", "gw1", body(narrowed), "narrow")
F["09-two-hops-redact-then-narrow"] = m.fixture("6.3 twice: one gateway redacts, a second narrows; the chain verifies back to the resource.")

# 10a/10b: one signed response, one redaction, two policy inputs (section 7). Requested by Dan (AgentAction.dev) on the
# OpenID AAuth list, 14 Dec 2026, so the signature-chain finding and the policy decision can be compared independently.
m = Msg(body(ORDER)); m.sign("res", "resource-1", RES_ITEMS); m.resign("gw", "gw-1", "res", body(redacted), "redact")
REDACTION = {"signer": "gw", "field": "/card"}
for name, fields, note in [
        ("10a-redaction-policy-field-authorized", ["/card"],
         "Section 7 pair, case A (requested by Dan, AgentAction.dev): gw-1 is authorized to redact /card, the field it redacted. "
         "Signature chain verifies; policy permits."),
        ("10b-redaction-policy-other-field-only", ["/total"],
         "Section 7 pair, case B (requested by Dan, AgentAction.dev): gw-1 is authorized to redact /total only, not /card. "
         "Same signed response as 10a; signature chain verifies; policy refuses.")]:
    F[name] = {**m.fixture(note), "redaction": dict(REDACTION),
               "policy": {"authorizations": [{"keyid": "gw-1", "may": "redact", "fields": fields}]}}

# 10c-10e: the checker is given the body the gateway received, checks it against the gateway's signed received digest,
# and works out the changed fields itself, so it doesn't rest on the redaction the gateway declares. Design from
# Nicholas Irving's independent implementation (darkedges/aauth-response-signer); the digests-only twin is Dan's
# (AgentAction.dev). gw-1 is authorized to redact /card only.
CARD_ONLY = {"authorizations": [{"keyid": "gw-1", "may": "redact", "fields": ["/card"]}]}
padded = {**redacted, "total": "0.00"}   # declares a /card redaction, but also changes /total
m = Msg(body(ORDER)); m.sign("res", "resource-1", RES_ITEMS); m.resign("gw", "gw-1", "res", body(padded), "redact")
F["10c-received-body-shows-undeclared-change"] = {
    **m.fixture("10c (design: Nicholas Irving; case: Dan, AgentAction.dev): gw-1 declares a /card redaction but also "
                "changed /total. Given the body gw-1 received, the checker derives the change itself and refuses."),
    "redaction": dict(REDACTION), "policy": CARD_ONLY, "received_body_b64": B64(body(ORDER))}
F["10d-digests-only-independent-verification-required"] = {
    **m.fixture("10d (Dan, AgentAction.dev): the same response as 10c, with only digests and gw-1's declaration. The "
                "policy requires independent verification, so the change is indeterminate rather than permitted."),
    "redaction": dict(REDACTION), "policy": {**CARD_ONLY, "require_independent_verification": True}}
m = Msg(body(ORDER)); m.sign("res", "resource-1", RES_ITEMS); m.resign("gw", "gw-1", "res", body(redacted), "redact")
F["10e-received-body-matches-declared-redaction"] = {
    **m.fixture("10e (control for 10c): gw-1 changed only /card, as declared and authorized. The derived change "
                "matches, so policy permits."),
    "redaction": dict(REDACTION), "policy": CARD_ONLY, "received_body_b64": B64(body(ORDER))}

# 11: a valid signed response presented with another request to the same method and URI (Loek Janssen; section 9,
# case 2). Covering only @method and @target-uri of the request would accept it; covering the request's signature
# doesn't.
m = Msg(body(ORDER)); m.sign("res", "resource-1", RES_ITEMS); m.request = OTHER_REQUEST
F["11-response-to-another-request"] = m.fixture("Section 9 case 2 (Loek Janssen): the resource's signed response to one "
                                                "request, presented with a different request to the same URI.")

# 12a-12d: per-field salted digests (Loek Janssen, point 1; like SD-JWT). The resource signs one salted digest per
# field, keyed by JSON Pointer and marked hideable or not, in AAuth-Field-Digests; it signs no content-digest, since a
# hide legitimately changes the body. The salts of the fields present travel in AAuth-Field-Salts (not signed). A
# gateway hides by leaving a value and its salt out, and signs AAuth-Hidden, the pointers it hid. A changed value
# matches no digest; a hide the gateway didn't declare, or of a field that may not be hidden, is caught from signed
# data alone.
HIDEABLE = {"/card", "/total"}
SALT = lambda ptr: hashlib.sha256(f"aauth-test-salt-v1:{ptr}".encode()).digest()[:16]  # noqa: E731
FD_ITEMS = ['"@status"', '"content-type"', '"aauth-field-digests"', '"signature";req;key="req"']
HID_ITEMS = ['"signature";key="res"', '"aauth-hidden"', '"content-type"', '"@status"']


def field_digest(ptr: str, value) -> str:
    return B64(hashlib.sha256(SALT(ptr) + ptr.encode() + json.dumps(value, separators=(",", ":")).encode()).digest())


def field_digest_response(hide: list[str], declare: list[str], change: dict | None = None) -> dict:
    digests = {"/" + k: {"digest": field_digest("/" + k, v), "hideable": "/" + k in HIDEABLE} for k, v in ORDER.items()}
    delivered = {k: v for k, v in {**ORDER, **(change or {})}.items() if "/" + k not in hide}
    m = Msg(body(delivered), extra={"aauth-field-digests": B64(json.dumps(digests, sort_keys=True, separators=(",", ":")).encode()),
                                    "aauth-field-salts": B64(json.dumps({"/" + k: B64(SALT("/" + k)) for k in delivered},
                                                                        sort_keys=True, separators=(",", ":")).encode())})
    del m.h["content-digest"]
    m.sign("res", "resource-1", FD_ITEMS)
    if hide or change:
        m.h["aauth-hidden"] = B64(json.dumps(sorted(declare), separators=(",", ":")).encode())
        m.sign("gw", "gw-1", HID_ITEMS)
    return m


for name, hide, declare, change, note in [
        ("12a-field-digests-hide-declared", ["/card"], ["/card"], None,
         "Field digests (Loek Janssen): gw-1 hides /card and declares it; every value left matches its digest."),
        ("12b-field-digests-undeclared-hide", ["/card", "/total"], ["/card"], None,
         "Field digests: gw-1 hides /card and /total but declares only /card. /total's digest has no value beside it "
         "and gw-1's signed record doesn't name it, so the hide is refused from signed data alone."),
        ("12c-field-digests-value-changed", [], [], {"total": "0.00"},
         "Field digests: gw-1 changes /total instead of hiding anything. The new value matches no digest."),
        ("12d-field-digests-required-field-hidden", ["/card", "/currency"], ["/card", "/currency"], None,
         "Field digests: gw-1 hides /currency, which the resource didn't mark hideable, and declares it.")]:
    F[name] = {**field_digest_response(hide, declare, change).fixture(note), "profile": "field-digests",
               "policy": CARD_ONLY}

# 13a-13d: the key stored with the signature (Loek Janssen, point 3). resource-old signed the response and has since
# rotated out of the published key set (keys.json), so a check made later can't fetch it. The agent's record keeps
# either the JWK as fetched, or its RFC 7638 thumbprint plus a source of past keys.
def jkt(jwk: dict) -> str:
    m = json.dumps({k: jwk[k] for k in ("crv", "kty", "x")}, separators=(",", ":"), sort_keys=True).encode()
    return base64.urlsafe_b64encode(hashlib.sha256(m).digest()).decode().rstrip("=")


OLD = KEYS["resource-old"][1]
WRONG_PAST = {**KEYS["resource-edge"][1], "kid": "resource-old"}   # a past-keys source that serves another key under the kid
for name, record, note in [
        ("13a-rotated-key-stored-jwk", {"kid": "resource-old", "jwk": OLD},
         "The resource key rotated out of keys.json; the agent stored the JWK as fetched, so the signature still verifies."),
        ("13b-rotated-key-thumbprint-and-past-keys", {"kid": "resource-old", "jkt": jkt(OLD), "past_keys": [OLD]},
         "The agent stored the key's thumbprint; a source of past keys supplies a key that matches it."),
        ("13c-rotated-key-thumbprint-mismatch", {"kid": "resource-old", "jkt": jkt(OLD), "past_keys": [WRONG_PAST]},
         "The source of past keys serves a different key under the same kid; it doesn't match the stored thumbprint."),
        ("13d-rotated-key-nothing-stored", None,
         "The resource key rotated out of keys.json and the agent stored nothing, so the signature can't be checked.")]:
    m = Msg(body(ORDER)); m.sign("res", "resource-old", RES_ITEMS)
    F[name] = {**m.fixture(note), **({"key_record": record} if record else {})}

# 13e-13i: a transparency log for the resource's key sets (Nicholas Irving, 16 Dec: the follow-up to point 3). The resource
# appends each version of its key set to an append-only Merkle log (RFC 9162 hashing) and the agent keeps, with the
# signature, the key's thumbprint and the log's receipt: the logged entry, its inclusion proof and the signed tree head.
# An auditor brings a tree head it saw earlier and the log's consistency proof to the receipt's tree head. The log is
# simulated here so the checks can be run; its format is left to profiles.
LOG_KEYS = {k: key(k, ["transparency-log"]) for k in ("log-1", "log-2")}
CANON = lambda o: json.dumps(o, sort_keys=True, separators=(",", ":")).encode()  # noqa: E731
H = lambda b: hashlib.sha256(b).digest()  # noqa: E731


def mth(leaves: list[bytes]) -> bytes:
    """RFC 9162 2.1.1 Merkle Tree Hash over leaf entries."""
    if not leaves:
        return H(b"")
    if len(leaves) == 1:
        return H(b"\x00" + leaves[0])
    k = 1 << (len(leaves) - 1).bit_length() - 1
    return H(b"\x01" + mth(leaves[:k]) + mth(leaves[k:]))


def inclusion_path(m: int, leaves: list[bytes]) -> list[bytes]:
    """RFC 9162 2.1.3.1."""
    if len(leaves) <= 1:
        return []
    k = 1 << (len(leaves) - 1).bit_length() - 1
    return inclusion_path(m, leaves[:k]) + [mth(leaves[k:])] if m < k else inclusion_path(m - k, leaves[k:]) + [mth(leaves[:k])]


def consistency_path(m: int, leaves: list[bytes], whole=True) -> list[bytes]:
    """RFC 9162 2.1.4.1 (SUBPROOF)."""
    if m == len(leaves):
        return [] if whole else [mth(leaves)]
    k = 1 << (len(leaves) - 1).bit_length() - 1
    if m <= k:
        return consistency_path(m, leaves[:k], whole) + [mth(leaves[k:])]
    return consistency_path(m - k, leaves[k:], False) + [mth(leaves[:k])]


def log_entry(logged_at: int, version: int, kids: list[str]) -> bytes:
    return CANON({"key_set": {"keys": [KEYS[k][1] for k in kids], "version": version}, "logged_at": logged_at})


def tree_head(log_id: str, leaves: list[bytes], timestamp: int) -> tuple[bytes, str]:
    th = CANON({"log_id": log_id, "root_hash": B64(mth(leaves)), "timestamp": timestamp, "tree_size": len(leaves)})
    return th, B64(LOG_KEYS[log_id][0].sign(th))


def receipt(log_id: str, leaves: list[bytes], index: int, timestamp: int) -> dict:
    th, sig = tree_head(log_id, leaves, timestamp)
    return {"log_id": log_id, "leaf_b64": B64(leaves[index]), "leaf_index": index,
            "inclusion_path": [B64(h) for h in inclusion_path(index, leaves)], "tree_head_b64": B64(th), "tree_head_signature": sig}


def audit(log_id: str, seen: list[bytes], seen_at: int, leaves: list[bytes]) -> dict:
    """The auditor's checkpoint (a tree head over `seen`) and the log's consistency proof from it to `leaves`."""
    th, sig = tree_head(log_id, seen, seen_at)
    return {"checkpoint_b64": B64(th), "checkpoint_signature": sig,
            "consistency_path": [B64(h) for h in consistency_path(len(seen), leaves)]}


DAY = 86400
LOG1 = [log_entry(CREATED - 2 * DAY, 1, ["resource-1", "resource-old"]),
        log_entry(CREATED - DAY, 2, ["resource-1", "resource-edge", "resource-old"]),
        log_entry(CREATED + DAY, 3, ["resource-1", "resource-edge"])]          # resource-old rotated out, as in keys.json
FORKED = [log_entry(CREATED - 2 * DAY, 1, ["resource-old"])] + LOG1[1:]       # a second history log-1 signs (13h)
LOG2 = [log_entry(CREATED - DAY, 1, ["resource-1"]),
        log_entry(CREATED + 3600, 2, ["resource-1", "resource-old"])]         # resource-old first logged after the response
AUDIT1 = audit("log-1", LOG1[:2], CREATED - DAY + 60, LOG1)
LOG1_HEAD_AT, LOG2_HEAD_AT = CREATED + DAY + 60, CREATED + 3600 + 60
tampered = receipt("log-1", LOG1, 1, LOG1_HEAD_AT)
tampered["inclusion_path"][0] = B64(bytes([base64.b64decode(tampered["inclusion_path"][0])[0] ^ 1]) +
                                    base64.b64decode(tampered["inclusion_path"][0])[1:])
for name, rcpt, aud, note in [
        ("13e-transparency-log-receipt-verifies", receipt("log-1", LOG1, 1, LOG1_HEAD_AT), AUDIT1,
         "Transparency log (Nicholas Irving): resource-old rotated out of keys.json. The agent stored its thumbprint and "
         "log-1's receipt for key set version 2, which holds it and was logged a day before the signature."),
        ("13f-transparency-log-key-not-in-logged-set", receipt("log-1", LOG1, 2, LOG1_HEAD_AT), AUDIT1,
         "Transparency log: a valid receipt, but for key set version 3, which doesn't hold resource-old."),
        ("13g-transparency-log-key-logged-after-signature", receipt("log-2", LOG2, 1, LOG2_HEAD_AT),
         audit("log-2", LOG2[:1], CREATED - DAY + 60, LOG2),
         "Transparency log: log-2 first logged a key set holding resource-old an hour after the response was signed."),
        ("13h-transparency-log-consistency-proof-fails", receipt("log-1", FORKED, 1, LOG1_HEAD_AT),
         {**AUDIT1, "consistency_path": [B64(h) for h in consistency_path(2, FORKED)]},
         "Transparency log: log-1 signed a second history whose first entry differs. The receipt is valid for that history's "
         "tree head, but the auditor's earlier checkpoint isn't consistent with it."),
        ("13i-transparency-log-receipt-invalid", tampered, AUDIT1,
         "Transparency log: version 2's receipt with one inclusion-path hash changed, so the proof doesn't lead to the "
         "signed root hash.")]:
    m = Msg(body(ORDER)); m.sign("res", "resource-old", RES_ITEMS)
    F[name] = {**m.fixture(note), "key_record": {"kid": "resource-old", "jkt": jkt(OLD), "log_receipt": rcpt}, "log_audit": aud}

# 14a-14b: the request's own signature (Nicholas Irving, point 1). The response covers "signature";req;key="req", so it is
# bound to that signature's value, not to the request it arrives with. Copying the agent's signature headers onto another
# request leaves the response signature valid; only checking the request signature against the request it's matched
# with catches it.
def copied_signature(original: dict, **changes) -> dict:
    """original's signature headers on a request that differs in method, URI or content."""
    sig = [h for h in original["headers"] if h[0] in ("signature-input", "signature")]
    out = {"method": original["method"], "target_uri": original["target_uri"], **changes}
    if "body_b64" in out:
        out["headers"] = [["content-digest", DIGEST(base64.b64decode(out["body_b64"]))]] + sig
    else:
        out["headers"] = sig
    return {k: out[k] for k in ("method", "target_uri", "headers", "body_b64") if k in out}


m = Msg(body(ORDER)); m.sign("res", "resource-1", RES_ITEMS)
m.request = copied_signature(REQUEST, target_uri="https://api.shop.example/orders/43")
F["14a-request-signature-copied-to-another-uri"] = m.fixture(
    "Request binding (Nicholas Irving, point 1): the agent's signature headers for GET /orders/42, copied onto a GET for "
    "/orders/43, with the resource's response to the original. The response signature still verifies, since it covers "
    "the request signature's value; the request signature doesn't verify against this request.")
REFUND = signed_request(CREATED, "POST", "https://api.shop.example/orders/42/refund", body({"amount": "12.60"}))
REFUNDED = {"order": "42", "refunded": "12.60", "currency": "GBP"}
m = Msg(body(REFUNDED)); m.request = REFUND; m.sign("res", "resource-1", RES_ITEMS)
m.request = copied_signature(REFUND, body_b64=B64(body({"amount": "126.00"})))
F["14b-request-signature-copied-to-another-body"] = m.fixture(
    "Request binding (Nicholas Irving, point 1): the agent's signature headers for a POST refunding 12.60, copied onto "
    "the same POST with a body refunding 126.00 (and that body's own content-digest), with the resource's response to "
    "the original. The request signature covers content-digest, so it doesn't verify against this request.")

# 15a-15b: field digests and the JSON body (Nicholas Irving, point 2). A field-digest response signs no content-digest,
# so the body itself is open to anyone on the path. 15a repeats a member name: a parser that keeps the last value sees
# a body that matches every digest, one that keeps the first sees total 0.00. 15b adds a member the resource never
# signed a digest for.
def field_digest_raw(raw: bytes, present: list[str]) -> Msg:
    digests = {"/" + k: {"digest": field_digest("/" + k, v), "hideable": "/" + k in HIDEABLE} for k, v in ORDER.items()}
    m = Msg(raw, extra={"aauth-field-digests": B64(json.dumps(digests, sort_keys=True, separators=(",", ":")).encode()),
                        "aauth-field-salts": B64(json.dumps({p: B64(SALT(p)) for p in present},
                                                            sort_keys=True, separators=(",", ":")).encode())})
    del m.h["content-digest"]
    m.sign("res", "resource-1", FD_ITEMS)
    return m


dup = body(ORDER).replace(b'"total":"126.00"', b'"total":"0.00","total":"126.00"')
F["15a-field-digests-duplicate-member"] = {
    **field_digest_raw(dup, ["/" + k for k in ORDER]).fixture(
        "Field digests (Nicholas Irving, point 2): the body repeats total, first 0.00, then 126.00; the last value matches "
        "the signed digest. Duplicate member names are rejected, at any depth, before any digest is compared."),
    "profile": "field-digests", "policy": CARD_ONLY}
F["15b-field-digests-unsigned-member-added"] = {
    **field_digest_raw(body({**ORDER, "refund_to": "acct-999"}), ["/" + k for k in ORDER]).fixture(
        "Field digests (Nicholas Irving, point 2): a top-level member, refund_to, is added to the body. The resource "
        "signed no digest for it."),
    "profile": "field-digests", "policy": CARD_ONLY}

os.makedirs(os.path.join(HERE, "fixtures"), exist_ok=True)
json.dump({"keys": [KEYS[k][1] for k in PUBLISHED]}, open(os.path.join(HERE, "keys.json"), "w"), indent=1)
json.dump({"logs": [{"log_id": k, "jwk": LOG_KEYS[k][1]} for k in LOG_KEYS]}, open(os.path.join(HERE, "logs.json"), "w"), indent=1)
for n, f in F.items():
    json.dump(f, open(os.path.join(HERE, "fixtures", n + ".json"), "w"), indent=1)
print(f"wrote {len(F)} fixtures")
