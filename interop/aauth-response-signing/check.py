"""Reference checker for AAuth response signing through intermediaries (Nicholas Irving's section 6 text, with the three
refinements proposed on openid-specs-aauth, 11 Dec 2026). It verifies an RFC 9421 response-signature chain back to the
resource and reports which party produced each version. It does not decide whether a change was permitted (Section 7),
except for the 10a/10b pair, which carries an explicit policy input and is checked by policy_check() below.

Run:  python3 -I check.py            (checks every fixture in fixtures/ against expected.json)
      python3 -I check.py FIXTURE    (one fixture, prints the result)
      python3 -I check.py --controls (negative controls: each failing case in controls.json re-run with its one rule
                                      off, or its one input put back, must give the result written there)

Rules implemented:
- 6.1  A response no intermediary modified verifies end to end.
- 6.3  A re-signer covers the upstream signature ("signature";key=...), its own AAuth-Received-Digest entry, content-digest,
       content-type and @status. Its received-digest entry holds the Content-Digest field value exactly as it received it.
- 6.4  Start at the outermost signature (the one no other signature covers) and follow each covered upstream signature
       back to the resource, rebuilding each upstream base with the next signer's received digest as content-digest.
- Refinement 1: exactly one outermost signature, each label covered at most once, no cycles, labels unique.
- Refinement 2: the received digest is the full field value, algorithm included, used byte for byte.
- Refinement 3: an optional modification class on the received-digest entry (;mod=none|redact|narrow), reported.
- Section 3: the response covers the request's signature ("signature";req;key="req"), so it is bound to that
  signature's value. The request signature is verified against the request it's matched with, and must cover @method
  and @target-uri, and content-digest when the request has content (Nicholas Irving, point 1; 14a-14b).
- Field digests: duplicate member names, at any depth, are rejected before any digest is compared (Nicholas Irving,
  point 2; 15a).
- Key set transparency log (13e-13i; not in the spec, a profile's choice): for a rotated-out key the agent stored a log
  receipt in place of the JWK. Checked in order: the log's signed tree head and the entry's inclusion proof (RFC 9162
  2.1.3; log_receipt_invalid), the consistency proof from an earlier checkpoint the agent or an auditor saw (RFC 9162
  2.1.4; log_consistency_failed), a key with that kid and stored thumbprint in the logged key set
  (key_not_in_logged_key_set), and the entry logged at or before the signature's created time
  (key_logged_after_signature). The log keys are in logs.json.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HERE = os.path.dirname(os.path.abspath(__file__))
MODS = ("none", "redact", "narrow")
# Rules switched off for a negative control (--controls only; always empty in a normal run). Names as in controls.json.
OFF: set[str] = set()


# ---- a minimal RFC 8941 reader for the shapes these fixtures use ----
def split_top(s: str) -> list[str]:
    """Split a dictionary field on top-level commas (outside strings, parentheses and byte sequences)."""
    out, cur, depth, q, b = [], "", 0, False, False
    for ch in s:
        if q:
            cur += ch
            q = ch != '"' or cur.endswith('\\"')
            continue
        if ch == '"':
            q = True
        elif ch == ":" and depth == 0:
            b = not b
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0 and not b:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def dict_members(field: str) -> list[tuple[str, str]]:
    """(key, raw member value including parameters), in order, keeping duplicates so they can be rejected."""
    out = []
    for m in split_top(field):
        k, _, v = m.partition("=")
        out.append((k.strip(), v.strip()))
    return out


def params(raw: str) -> dict:
    out = {}
    for p in re.findall(r';\s*([a-z0-9_.*-]+)(?:=("(?:[^"\\]|\\.)*"|[^;]*))?', raw):
        k, v = p
        out[k] = v.strip('"') if v else True
    return out


def inner_list(raw: str) -> tuple[list[str], str]:
    """'("a" "b";key="x");created=1' -> (['"a"', '"b";key="x"'], ';created=1')."""
    body, rest = raw[1:raw.index(")")], raw[raw.index(")") + 1:]
    items = re.findall(r'"[^"]*"(?:;[a-z]+(?:="[^"]*")?)*', body)
    return items, rest


def byte_seq(raw: str) -> bytes:
    return base64.b64decode(raw.split(":")[1])


# ---- RFC 9421 signature base ----
def component_value(cid: str, view: dict, sigs: dict, rdig: dict) -> str | None:
    name = re.match(r'"([^"]+)"', cid).group(1)
    p = params(cid[cid.index('"', 1) + 1:])
    if "req" in p:
        if name == "signature":   # section 3: the response covers the request's own signature
            req_sigs = dict(dict_members(dict(view["request"].get("headers", [])).get("signature", "")))
            return req_sigs.get(p.get("key"))
        return {"@method": view["request"]["method"], "@target-uri": view["request"]["target_uri"]}.get(name)
    if name == "@status":
        return str(view["status"])
    if name == "signature":
        return sigs.get(p.get("key"), {}).get("raw_sig")
    if name == "aauth-received-digest":
        return rdig.get(p.get("key"))
    return view["headers"].get(name)


def base(items: list[str], rest: str, view: dict, sigs: dict, rdig: dict) -> bytes | None:
    lines = []
    for cid in items:
        v = component_value(cid, view, sigs, rdig)
        if v is None:
            return None
        lines.append(f"{cid}: {v}")
    lines.append(f'"@signature-params": ({" ".join(items)}){rest}')
    return "\n".join(lines).encode()


def jkt(jwk: dict) -> str:
    """RFC 7638 thumbprint of an OKP key."""
    m = json.dumps({k: jwk[k] for k in ("crv", "kty", "x")}, separators=(",", ":"), sort_keys=True).encode()
    return base64.urlsafe_b64encode(hashlib.sha256(m).digest()).decode().rstrip("=")


def resolve_key(fx: dict, kid: str, keys: dict, created: int | None = None):
    """(jwk, source, failure reason). The published key set first; for a key that has rotated out of it, the agent's
    stored record: the JWK as fetched, or its thumbprint plus a source of past keys (Loek Janssen, point 3), or its
    thumbprint plus a receipt from a transparency log of the resource's key sets (13e-13i)."""
    if kid in keys:
        return keys[kid], "published", None
    rec = fx.get("key_record")
    if not rec or rec.get("kid") != kid:
        return None, None, "unknown_key"
    if "jwk" in rec:
        return rec["jwk"], "stored_jwk", None
    if "log_receipt" in rec:
        return logged_key(rec, fx.get("log_audit"), created)
    match = [k for k in rec.get("past_keys", []) if k.get("kid") == kid
             and ("stored_thumbprint" in OFF or jkt(k) == rec.get("jkt"))]
    return (match[0], "past_keys", None) if match else (None, None, "stored_thumbprint_mismatch")


# ---- 13e-13i: a transparency log of the resource's key sets (RFC 9162 hashing; simulated, see README) ----
LOGS: dict = {}   # log_id -> JWK, from logs.json


def leaf_hash(entry: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + entry).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def root_from_inclusion(index: int, size: int, leaf: bytes, path: list[bytes]) -> bytes | None:
    """RFC 9162 2.1.3.2: the root an inclusion proof leads to, or None if the proof does not fit the tree."""
    if index >= size:
        return None
    fn, sn, r = index, size - 1, leaf
    for p in path:
        if sn == 0:
            return None
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while fn and not fn & 1:
                    fn, sn = fn >> 1, sn >> 1
        else:
            r = node_hash(r, p)
        fn, sn = fn >> 1, sn >> 1
    return r if sn == 0 else None


def consistent(size1: int, root1: bytes, size2: int, root2: bytes, path: list[bytes]) -> bool:
    """RFC 9162 2.1.4.2: does the consistency proof show the tree of size2 extends the tree of size1."""
    if size1 > size2:
        return False
    if size1 == size2:
        return not path and root1 == root2
    if size1 == 0:
        return not path
    if size1 & (size1 - 1) == 0:   # an exact power of two: the old root is the first node of the path
        path = [root1] + path
    if not path:
        return False
    fn, sn = size1 - 1, size2 - 1
    while fn & 1:
        fn, sn = fn >> 1, sn >> 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr, sr = node_hash(c, fr), node_hash(c, sr)
            if not fn & 1:
                while fn and not fn & 1:
                    fn, sn = fn >> 1, sn >> 1
        else:
            sr = node_hash(sr, c)
        fn, sn = fn >> 1, sn >> 1
    return sn == 0 and fr == root1 and sr == root2


def signed_tree_head(log_id: str, head_b64: str, sig_b64: str) -> dict | None:
    """The tree head, if this log signed it."""
    jwk = LOGS.get(log_id)
    if jwk is None:
        return None
    head = base64.b64decode(head_b64)
    try:
        Ed25519PublicKey.from_public_bytes(base64.urlsafe_b64decode(jwk["x"] + "==")).verify(base64.b64decode(sig_b64), head)
    except (InvalidSignature, ValueError):
        return None
    th = json.loads(head)
    return th if th.get("log_id") == log_id else None


def logged_key(rec: dict, audit: dict | None, created: int | None):
    r = rec["log_receipt"]
    entry = base64.b64decode(r["leaf_b64"])
    th = signed_tree_head(r["log_id"], r["tree_head_b64"], r["tree_head_signature"])
    if "log_receipt" not in OFF:
        root = th and root_from_inclusion(r["leaf_index"], th["tree_size"], leaf_hash(entry),
                                          [base64.b64decode(h) for h in r["inclusion_path"]])
        if not th or root != base64.b64decode(th["root_hash"]):
            return None, None, "log_receipt_invalid"
    if audit and "log_consistency" not in OFF:
        cp = signed_tree_head(r["log_id"], audit["checkpoint_b64"], audit["checkpoint_signature"])
        if not th or not cp or not consistent(cp["tree_size"], base64.b64decode(cp["root_hash"]), th["tree_size"],
                                              base64.b64decode(th["root_hash"]), [base64.b64decode(h) for h in audit["consistency_path"]]):
            return None, None, "log_consistency_failed"
    logged = json.loads(entry)
    match = [k for k in logged["key_set"]["keys"] if k.get("kid") == rec["kid"] and jkt(k) == rec.get("jkt")]
    if not match:
        return None, None, "key_not_in_logged_key_set"
    if "logged_before_signature" not in OFF and (created is None or logged["logged_at"] > created):
        return None, None, "key_logged_after_signature"
    return match[0], "transparency_log", None


def check_request(req: dict, keys: dict) -> dict | None:
    """Verify the request's own signature against this request (section 3). A response that covers
    "signature";req;key="req" is bound to that signature's value only, so a signature copied onto another request
    (14a: another URI; 14b: another body) leaves the response signature valid; this check is what catches it.
    Returns None when the request signature holds, else the failure."""
    if "request_signature" in OFF:
        return None
    hdrs ={n.lower(): v for n, v in req.get("headers", [])}
    content = base64.b64decode(req["body_b64"]) if req.get("body_b64") else b""
    if content and hdrs.get("content-digest") != f"sha-256=:{base64.b64encode(hashlib.sha256(content).digest()).decode()}:":
        return {"verified": False, "reason": "request_content_digest_mismatch"}
    sigvals = dict(dict_members(hdrs.get("signature", "")))
    for label, raw in dict_members(hdrs.get("signature-input", "")):
        items, rest = inner_list(raw)
        need = {'"@method"', '"@target-uri"'} | ({'"content-digest"'} if content else set())
        if need - set(items):
            return {"verified": False, "reason": "request_signature_incomplete"}
        values = {'"@method"': req["method"], '"@target-uri"': req["target_uri"], '"content-digest"': hdrs.get("content-digest")}
        if any(values.get(c) is None for c in items) or label not in sigvals:
            return {"verified": False, "reason": "request_signature_invalid"}
        b = "\n".join([f"{c}: {values[c]}" for c in items] + [f'"@signature-params": ({" ".join(items)}){rest}']).encode()
        k = keys.get(params(rest).get("keyid"))
        try:
            Ed25519PublicKey.from_public_bytes(base64.urlsafe_b64decode(k["x"] + "==")).verify(byte_seq(sigvals[label]), b)
        except (InvalidSignature, TypeError, KeyError):
            return {"verified": False, "reason": "request_signature_invalid"}
    return None


def created_of(sig: dict) -> int | None:
    c = sig["params"].get("created")
    return int(c) if c is not None and str(c).isdigit() else None


def check(fx: dict, jwks: dict) -> dict:
    keys = {k["kid"]: k for k in jwks["keys"]}
    bad_request = check_request(fx["request"], keys)
    if bad_request:
        return bad_request
    sources = set()
    hdrs = {}
    for n, v in fx["response"]["headers"]:
        hdrs.setdefault(n.lower(), []).append(v)
    headers = {n: ", ".join(vs) for n, vs in hdrs.items()}
    inputs, sigvals = dict_members(headers.get("signature-input", "")), dict_members(headers.get("signature", ""))
    labels = [k for k, _ in inputs]
    if len(set(labels)) != len(labels) or len({k for k, _ in sigvals}) != len(sigvals):
        return {"verified": False, "reason": "duplicate_label"}
    sigs = {}
    for k, raw in inputs:
        items, rest = inner_list(raw)
        sigs[k] = {"items": items, "rest": rest, "params": params(rest)}
    for k, raw in sigvals:
        if k in sigs:
            sigs[k]["raw_sig"], sigs[k]["sig"] = raw, byte_seq(raw)
    rdig_raw = dict_members(headers.get("aauth-received-digest", ""))
    rdig = {k: v for k, v in rdig_raw}
    # refinement 1: one chain
    # a "signature";req component covers the request's signature, not an upstream response signature
    covers = {k: [params(c[c.index('"', 1) + 1:]).get("key") for c in s["items"]
                  if c.startswith('"signature"') and "req" not in params(c[c.index('"', 1) + 1:])] for k, s in sigs.items()}
    covered = [u for us in covers.values() for u in us]
    if len(set(covered)) != len(covered) or any(len(us) > 1 for us in covers.values()):
        return {"verified": False, "reason": "ambiguous_chain"}
    outer = [k for k in sigs if k not in covered]
    if len(outer) != 1:
        return {"verified": False, "reason": "ambiguous_chain"}
    chain, cur, seen = [], outer[0], set()
    view = {"request": fx["request"], "status": fx["response"]["status"], "headers": dict(headers)}
    mods = {}
    while True:
        if cur in seen or cur not in sigs:
            return {"verified": False, "reason": "ambiguous_chain"}
        seen.add(cur)
        s = sigs[cur]
        k, src, why = resolve_key(fx, s["params"].get("keyid"), keys, created_of(s))
        if why:
            return {"verified": False, "reason": why}
        if "raw_sig" not in s:
            return {"verified": False, "reason": "unknown_key"}
        sources.add(src)
        b = base(s["items"], s["rest"], view, sigs, rdig)
        if b is None:
            return {"verified": False, "reason": "missing_received_digest" if covers[cur] else "missing_component"}
        try:
            Ed25519PublicKey.from_public_bytes(base64.urlsafe_b64decode(k["x"] + "==")).verify(s["sig"], b)
        except InvalidSignature:
            return {"verified": False, "reason": "signature_invalid" if cur == outer[0] else "upstream_signature_invalid"}
        chain.append(cur)
        if not covers[cur]:
            break
        # 6.4: rebuild the upstream view with this signer's received digest as content-digest (refinement 2: byte for byte)
        entry = rdig.get(cur)
        if entry is None:
            return {"verified": False, "reason": "missing_received_digest"}
        received = re.match(r'"((?:[^"\\]|\\.)*)"', entry).group(1)
        mod = params(entry[entry.index('"', 1) + 1:]).get("mod")
        if mod is not None:
            if mod not in MODS:
                return {"verified": False, "reason": "unknown_modification_class"}
            mods[cur] = mod
        view = {**view, "headers": {**view["headers"], "content-digest": received}}
        cur = covers[cur][0]
    if "resource" not in resolve_key(fx, sigs[chain[-1]]["params"]["keyid"], keys, created_of(sigs[chain[-1]]))[0].get("roles", []):
        return {"verified": False, "reason": "chain_does_not_end_at_the_resource"}
    out = {"verified": True, "chain": chain}
    if mods:
        out["mods"] = mods
    if sources - {"published"}:
        out["key_source"] = sorted(sources - {"published"})[0]
    return out


# ---- 12a-12d: per-field salted digests (Loek Janssen, point 1) ----
def check_field_digests(fx: dict, jwks: dict) -> dict:
    """The resource signs one salted digest per field (AAuth-Field-Digests, keyed by JSON Pointer, each marked hideable
    or not); a gateway hides a field by leaving it and its salt out, and signs AAuth-Hidden. Every value present must
    match its digest, every absent field must be hideable, and every absent field must be in the gateway's record."""
    keys = {k["kid"]: k for k in jwks["keys"]}
    bad_request = check_request(fx["request"], keys)
    if bad_request:
        return bad_request
    headers = {n.lower(): v for n, v in fx["response"]["headers"]}
    sigs = {}
    for k, raw in dict_members(headers.get("signature-input", "")):
        items, rest = inner_list(raw)
        sigs[k] = {"items": items, "rest": rest, "params": params(rest)}
    for k, raw in dict_members(headers.get("signature", "")):
        sigs[k]["raw_sig"], sigs[k]["sig"] = raw, byte_seq(raw)
    view = {"request": fx["request"], "status": fx["response"]["status"], "headers": headers}
    for label in sigs:
        s = sigs[label]
        k = keys.get(s["params"].get("keyid"))
        b = base(s["items"], s["rest"], view, sigs, {})
        try:
            Ed25519PublicKey.from_public_bytes(base64.urlsafe_b64decode(k["x"] + "==")).verify(s["sig"], b)
        except (InvalidSignature, TypeError, KeyError):
            return {"verified": False, "reason": "signature_invalid", "signer": label}
    if "res" not in sigs or '"aauth-field-digests"' not in sigs["res"]["items"]:
        return {"verified": False, "reason": "field_digests_not_signed"}
    digests = json.loads(base64.b64decode(headers["aauth-field-digests"]))
    salts = json.loads(base64.b64decode(headers.get("aauth-field-salts", "e30=")))
    dups = duplicate_members(base64.b64decode(fx["response"]["body_b64"]))
    if dups and "duplicate_member_name" not in OFF:   # before any digest is compared: parsers disagree on which value a duplicate name has
        return {"verified": False, "reason": "duplicate_member_name", "fields": dups}
    delivered = json.loads(base64.b64decode(fx["response"]["body_b64"]))
    present = {"/" + k.replace("~", "~0").replace("/", "~1"): v for k, v in delivered.items()}
    unsigned = sorted(p for p in present if p not in digests)
    if unsigned and "field_signed" not in OFF:
        return {"verified": False, "reason": "field_not_signed", "fields": unsigned}
    present = {p: v for p, v in present.items() if p in digests}   # a no-op unless field_signed is off
    bad = sorted(p for p, v in present.items() if p not in salts or base64.b64encode(hashlib.sha256(
        base64.b64decode(salts[p]) + p.encode() + json.dumps(v, separators=(",", ":")).encode()).digest()).decode()
        != digests[p]["digest"])
    if bad and "field_value_match" not in OFF:
        return {"verified": False, "reason": "field_value_mismatch", "fields": bad}
    hidden = sorted(p for p in digests if p not in present)
    fixed = [p for p in hidden if not digests[p].get("hideable")]
    if fixed and "field_hideable" not in OFF:
        return {"verified": False, "reason": "field_not_hideable", "fields": fixed}
    declared = set(json.loads(base64.b64decode(headers["aauth-hidden"]))) if "aauth-hidden" in headers and "gw" in sigs else set()
    undeclared = [p for p in hidden if p not in declared]
    if undeclared and "hidden_field_declared" not in OFF:
        return {"verified": False, "reason": "hidden_field_not_declared", "fields": undeclared}
    return {"verified": True, "hidden": hidden}


class _Duplicates:
    """What duplicate_members' object_pairs_hook returns, in place of a dict, for an object that has a duplicate
    member name in it or anywhere below it: the JSON Pointers of those names, relative to the object."""
    __slots__ = ("pointers",)

    def __init__(self, pointers: list[str]):
        self.pointers = pointers


def duplicate_members(raw: bytes) -> list[str]:
    """JSON Pointers of member names that occur more than once in one object, at any depth (15a). The parser builds
    objects innermost first, so each object's hook already sees what was found below it and only adds its own prefix."""
    def ptr(k: str) -> str:
        return "/" + k.replace("~", "~0").replace("/", "~1")

    def found(v, path: str) -> list[str]:
        if isinstance(v, _Duplicates):
            return [path + p for p in v.pointers]
        if isinstance(v, list):   # arrays aren't passed to the hook, so look inside them here
            return [p for i, x in enumerate(v) for p in found(x, f"{path}/{i}")]
        return []

    def hook(pairs):
        names = [k for k, _ in pairs]
        out = [ptr(n) for n in sorted({n for n in names if names.count(n) > 1})]
        out += [p for k, v in pairs for p in found(v, ptr(k))]
        return _Duplicates(out) if out else dict(pairs)

    return sorted(set(found(json.loads(raw, object_pairs_hook=hook), "")))


def field_digest_policy(fx: dict, fd: dict) -> dict:
    allowed = {f for a in fx["policy"].get("authorizations", []) if a.get("keyid") == "gw-1" and a.get("may") == "redact"
               for f in a.get("fields", [])}
    extra = [p for p in fd["hidden"] if p not in allowed]
    return {"decision": "refuse", "reason": "redaction_not_authorized", "fields": extra} if extra else {"decision": "permit"}


# ---- 10a-10e: a minimal section 7 policy check, kept separate from the signature-chain finding ----
PAIRS = [("10a-redaction-policy-field-authorized", "10b-redaction-policy-other-field-only")]


def changed_pointers(a, b, path="") -> list[str]:
    """JSON Pointers (RFC 6901) of the members that differ between two JSON values."""
    if isinstance(a, dict) and isinstance(b, dict):
        out = []
        for k in sorted(set(a) | set(b)):
            p = path + "/" + str(k).replace("~", "~0").replace("/", "~1")
            out += [p] if (k not in a or k not in b) else changed_pointers(a[k], b[k], p)
        return out
    return [] if a == b else [path or "/"]


def policy_check(fx: dict, chain: dict) -> dict:
    """Is the change the re-signer made authorized by the policy input?

    With received_body_b64 (10c, 10e) the checker doesn't take the declared redaction on trust: it checks the body the
    re-signer received against that re-signer's signed AAuth-Received-Digest entry, and derives the changed fields by
    comparing it with the body delivered. Without it, a policy that requires independent verification can't decide
    (10d); otherwise the declared field is checked (10a, 10b)."""
    if not chain.get("verified"):
        return {"decision": "refuse", "reason": "signature_chain_not_verified"}
    red = fx["redaction"]
    if chain.get("mods", {}).get(red["signer"]) != "redact":
        return {"decision": "refuse", "reason": "redaction_not_declared"}
    hdrs = {n.lower(): v for n, v in fx["response"]["headers"]}
    kid = next(params(inner_list(raw)[1]).get("keyid") for k, raw in dict_members(hdrs["signature-input"]) if k == red["signer"])
    allowed = {f for a in fx["policy"].get("authorizations", [])
               if a.get("keyid") == kid and a.get("may") == "redact" for f in a.get("fields", [])}
    if "received_body_b64" in fx:
        received = base64.b64decode(fx["received_body_b64"])
        entry = dict(dict_members(hdrs.get("aauth-received-digest", ""))).get(red["signer"], "")
        signed = re.match(r'"((?:[^"\\]|\\.)*)"', entry)
        if not signed or signed.group(1) != f"sha-256=:{base64.b64encode(hashlib.sha256(received).digest()).decode()}:":
            return {"decision": "refuse", "reason": "received_body_digest_mismatch"}
        changed = changed_pointers(json.loads(received), json.loads(base64.b64decode(fx["response"]["body_b64"])))
        if set(changed) - allowed and "changed_fields_authorized" not in OFF:
            return {"decision": "refuse", "reason": "change_outside_authorized_fields", "changed": changed}
        return {"decision": "permit", "changed": changed}
    if fx["policy"].get("require_independent_verification"):
        return {"decision": "indeterminate", "reason": "received_body_unavailable"}
    if red["field"] in allowed or "redaction_authorized" in OFF:
        return {"decision": "permit"}
    return {"decision": "refuse", "reason": "redaction_not_authorized"}


def signed_response_sha256(fx: dict) -> str:
    """SHA-256 of the signed response (status, headers in order, body), as canonical JSON."""
    return hashlib.sha256(json.dumps(fx["response"], sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def pair_check(a: dict, b: dict) -> tuple[bool, str]:
    ha, hb = signed_response_sha256(a), signed_response_sha256(b)
    differ = sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))
    ok = ha == hb and a["request"] == b["request"] and a["redaction"] == b["redaction"] and differ == ["note", "policy"]
    return ok, f"signed response sha-256 {ha} / {hb}; fields that differ: {differ}"


def result(fx: dict, jwks: dict) -> dict:
    """The result compared with expected.json: the field-digest finding (and its policy finding when it verifies), the
    signature-chain finding and the policy finding for a fixture with a policy input, else the signature-chain finding."""
    if fx.get("profile") == "field-digests":
        fd = check_field_digests(fx, jwks)
        return {"field_digests": fd, **({"policy": field_digest_policy(fx, fd)} if fd.get("verified") else {})}
    got = check(fx, jwks)
    return {"signature_chain": got, "policy": policy_check(fx, got)} if "policy" in fx else got


def controls(jwks: dict, expected: dict, load) -> int:
    """Negative controls (controls.json). Each case must first give its expected.json result; then, with its one rule
    off (or its one input put back), it must give the control's result instead. Then, with each rule off in turn, every
    fixture that rule isn't listed for must still give its expected.json result, so the rule decides only its own cases."""
    spec = json.load(open(os.path.join(HERE, "controls.json")))
    bad = 0
    for name, c in sorted(spec["controls"].items()):
        fx, inp = load(name), c.get("input", {})
        before = result(fx, jwks)
        if "request_from" in inp:
            fx = {**fx, "request": load(inp["request_from"])["request"]}
        if "key_record_from" in inp:
            fx = {**fx, "key_record": load(inp["key_record_from"])["key_record"]}
        if "disable" in c:
            assert c["disable"] in spec["rules"], c["disable"]
            OFF.add(c["disable"])
        try:
            got = result(fx, jwks)
        finally:
            OFF.clear()
        ok = before == expected[name] and got == c["expected"] and got != before
        bad += not ok
        how = f"off: {c['disable']}" if "disable" in c else "with " + ", ".join(f"{k} {v[:3]}" for k, v in inp.items())
        print(f"{'ok  ' if ok else 'FAIL'} {name.split('-')[0]:4} {how:38} {json.dumps(got)}")
    for rule in spec["rules"]:
        own = {n for n, c in spec["controls"].items() if c.get("disable") == rule}
        OFF.add(rule)
        try:
            moved = [n for n in sorted(expected) if n not in own and result(load(n), jwks) != expected[n]]
        finally:
            OFF.clear()
        bad += bool(moved)
        print(f"{'ok  ' if not moved else 'FAIL'} off: {rule:27} the other {len(expected) - len(own)} fixtures as expected"
              + (f"; changed: {moved}" if moved else ""))
    print(f"{len(spec['controls']) + len(spec['rules']) - bad}/{len(spec['controls']) + len(spec['rules'])} controls as expected")
    return 1 if bad else 0


def main(argv: list[str]) -> int:
    jwks = json.load(open(os.path.join(HERE, "keys.json")))
    LOGS.update({lg["log_id"]: lg["jwk"] for lg in json.load(open(os.path.join(HERE, "logs.json")))["logs"]})
    load = lambda n: json.load(open(os.path.join(HERE, "fixtures", n + ".json")))  # noqa: E731
    if argv and argv[0] == "--controls":
        return controls(jwks, json.load(open(os.path.join(HERE, "expected.json"))), load)
    if argv:
        print(json.dumps(check(json.load(open(argv[0])), jwks), indent=1))
        return 0
    expected = json.load(open(os.path.join(HERE, "expected.json")))
    bad = 0
    for name in sorted(expected):
        got = result(load(name), jwks)
        if "signature_chain" in got:   # two findings, compared independently
            for part in ("signature_chain", "policy"):
                print(f"{'ok  ' if got[part] == expected[name][part] else 'FAIL'} {name + ' ' + part:42} {json.dumps(got[part])}")
        ok = got == expected[name]
        bad += not ok
        if "signature_chain" not in got:
            print(f"{'ok  ' if ok else 'FAIL'} {name:42} {json.dumps(got)}")
    print(f"{len(expected) - bad}/{len(expected)} fixtures as expected")
    pair_bad = 0
    for a, b in PAIRS:
        ok, msg = pair_check(load(a), load(b))
        pair_bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} pair {a[:3]}/{b[:3]}: {msg}")
    return 1 if bad or pair_bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
