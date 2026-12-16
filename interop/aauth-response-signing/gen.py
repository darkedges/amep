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
                                  ("gw-2", ["intermediary"]), ("agent-1", ["agent"])]}
B64 = lambda b: base64.b64encode(b).decode()  # noqa: E731
DIGEST = lambda body: f"sha-256=:{B64(hashlib.sha256(body).digest())}:"  # noqa: E731


def signed_request(created: int) -> dict:
    """The agent's signed request. The response binds to it through "signature";req (section 3), so a signed response
    can't be presented with another request, even one with the same method and target URI (Loek Janssen)."""
    method, uri = "GET", "https://api.shop.example/orders/42"
    items, rest = ['"@method"', '"@target-uri"'], f';created={created};keyid="agent-1";alg="ed25519"'
    b = "\n".join([f'"@method": {method}', f'"@target-uri": {uri}', f'"@signature-params": ({" ".join(items)}){rest}'])
    sig = KEYS["agent-1"][0].sign(b.encode())
    return {"method": method, "target_uri": uri,
            "headers": [["signature-input", f"req=({' '.join(items)}){rest}"], ["signature", f"req=:{B64(sig)}:"]]}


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

os.makedirs(os.path.join(HERE, "fixtures"), exist_ok=True)
json.dump({"keys": [v[1] for v in KEYS.values()]}, open(os.path.join(HERE, "keys.json"), "w"), indent=1)
for n, f in F.items():
    json.dump(f, open(os.path.join(HERE, "fixtures", n + ".json"), "w"), indent=1)
print(f"wrote {len(F)} fixtures")
