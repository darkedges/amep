# AAuth response signing through intermediaries: test cases

Shared RFC 9421 test cases for the response-signing text Nicholas Irving proposed for AAuth (section 6, "Responses through intermediaries"), with the three refinements discussed on openid-specs-aauth: one unambiguous chain, the received digest used byte for byte, and an optional modification class on the `AAuth-Received-Digest` entry.

```
python3 -I gen.py      # rebuilds keys.json and fixtures/ (deterministic TEST keys, Ed25519)
python3 -I check.py    # checks every fixture against expected.json
```

**Committed before the run.** `expected.json` was written before any fixture or checker code. Its SHA-256 is `0cbbd8f178f35a07746fe244ce302cfc4d243114dd1ad8be26836fc6693b480d`, and the first run matched it on all 11 fixtures. Later cases were added the same way; see below.

| Fixture | What happens | Expected |
|---|---|---|
| 01 | A CDN reorders fields and adds `Via`; nothing covered changes (6.1) | verifies, chain `res` |
| 02 | The resource signs at its own edge (6.2) | verifies, chain `edge` |
| 03 | One gateway redacts the card number and re-signs (6.3) | verifies, `gw` → `res`, class `redact` |
| 04 | The gateway re-signs although the upstream signature had failed | fails, `upstream_signature_invalid` |
| 05a | The re-signer changes `@status` | fails, `upstream_signature_invalid` |
| 05b | The re-signer changes `content-type` | fails, `upstream_signature_invalid` |
| 06 | Only the compression changes (6.5) | verifies, `gw` → `res`, class `none` |
| 07 | The re-signer writes no `AAuth-Received-Digest` entry | fails, `missing_received_digest` |
| 08a | Two signatures both cover the resource's signature | fails, `ambiguous_chain` |
| 08b | Two signatures share one label | fails, `duplicate_label` |
| 09 | Two hops: one gateway redacts, a second narrows | verifies, `gw2` → `gw1` → `res` |
| 10a / 10b | Section 7 pair: the same signed response and the same redaction of `/card` by `gw-1`; in 10a the policy input authorizes `gw-1` to redact `/card`, in 10b only `/total` | chain verifies in both; policy permits in 10a, refuses in 10b (`redaction_not_authorized`) |
| 10c | `gw-1` declares a `/card` redaction but also changes `/total`. The checker gets the body `gw-1` received and derives the change itself | chain verifies; policy refuses (`change_outside_authorized_fields`, changed `/card`, `/total`) |
| 10d | The same response as 10c, with only digests and the declaration; the policy requires independent verification | chain verifies; policy `indeterminate` (`received_body_unavailable`) |
| 10e | Control for 10c: `gw-1` changed only `/card`, received body given | chain verifies; policy permits (changed `/card`) |
| 11 | A valid signed response presented with a different request to the same method and URI (section 9, case 2) | fails, `signature_invalid` |
| 12a | Field digests: `gw-1` hides `/card` and declares it | verifies, hidden `/card`; policy permits |
| 12b | Field digests: `gw-1` hides `/card` and `/total`, declares only `/card` | fails, `hidden_field_not_declared` (`/total`) |
| 12c | Field digests: `gw-1` changes `/total` instead of hiding | fails, `field_value_mismatch` (`/total`) |
| 12d | Field digests: `gw-1` hides `/currency`, which may not be hidden | fails, `field_not_hideable` (`/currency`) |
| 13a | The resource key has rotated out of `keys.json`; the agent stored the JWK as fetched | verifies, key from `stored_jwk` |
| 13b | Same, but the agent stored the key's thumbprint, and a source of past keys supplies a matching key | verifies, key from `past_keys` |
| 13c | The past-keys source serves another key under the same kid | fails, `stored_thumbprint_mismatch` |
| 13d | The key rotated out and nothing was stored | fails, `unknown_key` |
| 13e | The key rotated out; the agent stored its thumbprint and a transparency-log receipt for a key set version that holds it, logged before the signature | verifies, key from `transparency_log` |
| 13f | The receipt is valid, but for a key set version that doesn't hold the key | fails, `key_not_in_logged_key_set` |
| 13g | The receipt is valid, but the key set version that holds the key was logged after the signature's `created` time | fails, `key_logged_after_signature` |
| 13h | The receipt is valid for the log's tree head, but the auditor's earlier checkpoint isn't consistent with it (the log was rewritten) | fails, `log_consistency_failed` |
| 13i | The receipt's inclusion proof doesn't lead to its signed root hash | fails, `log_receipt_invalid` |
| 14a | The agent's request signature headers for GET `/orders/42`, copied onto a GET for `/orders/43`, with the resource's response to the original | fails, `request_signature_invalid` |
| 14b | The agent's request signature headers for a POST refunding 12.60, copied onto the same POST with a body refunding 126.00 | fails, `request_signature_invalid` |
| 15a | Field digests: the body repeats `total` (`0.00`, then `126.00`); the last value matches the signed digest | fails, `duplicate_member_name` (`/total`) |
| 15b | Field digests: a top-level `refund_to` member is added, with no signed digest | fails, `field_not_signed` (`/refund_to`) |

**The response is bound to its request's signature.** The agent signs each request (`@method`, `@target-uri`, key `agent-1`), and the resource's response signature covers that request signature, `"signature";req;key="req"`, instead of `"@method";req` and `"@target-uri";req` (section 3). Covering only the method and URI would let a signed response to one request be presented with any other request to the same URI; fixture 11 does exactly that and must fail. Loek Janssen found this on the list. Every fixture was regenerated for it, so their signatures differ from the earlier `8c03ab9`; the expected results of 01–10b didn't change. The checker also verifies the request signature against the request it's matched with, and requires it to cover `@method` and `@target-uri`, plus `content-digest` when the request has content (14a–14b, below).

**What the checker decides, and what it doesn't.** It verifies the chain back to a key with the resource role and reports which party produced each version, and the class each re-signer declared. Whether a change was *permitted* is policy (section 7), and is out of scope here.

**The section 7 pair (10a/10b).** Requested by Dan (AgentAction.dev) on the OpenID AAuth list. The signed response is byte-identical in both cases (SHA-256 `04ba0b240214bef75e6673b25ac3e56e17ebe4600fa488fd114d820c57a11df0` over the canonical JSON of `response`, the same response as 03), and so is the `redaction` entry; only `policy` (and the note) differ, and `check.py` checks that. Each case has two expected findings, `signature_chain` and `policy`, so an implementation can be compared on each independently. In 10a/10b the `redaction` entry names the field as case input, because the signed chain carries the received digest and the class, not which field changed. So a proxy that changed `/total` while declaring `/card` would still be permitted there. The expected results were committed before the fixtures (`expected.json` SHA-256 then `cae9ff2d4328ca15bad0448a85f4d100a4903ba4403caa7b98d16c8a1102c3f6`).

**Deriving the change (10c–10e).** The checker is given the body the re-signer received, checks it against that re-signer's signed `AAuth-Received-Digest` entry, and compares it with the delivered body to get the changed fields as JSON Pointers. It no longer takes the declared field on trust. The design is Nicholas Irving's, from his independent implementation; the digests-only twin (10d) is Dan's. Without the received body, a policy that requires independent verification reports `indeterminate` rather than permitting. The expected results for 10c–10e and 11 were committed before any fixture or code (`expected.json` SHA-256 then `c3c81fdb2b90eee41ec03941332aa816e0251fb7423cf2178ea81d96d9b9e1fa`), and the first run matched all 17.

**Limits.** The structured-field parsing covers the shapes these fixtures use, not all of RFC 8941. The keys are deterministic TEST keys. A second, independent implementation run on the same fixtures is the real test, and is very welcome.

**Field digests (12a–12d).** Loek Janssen's point 1, in the shape of SD-JWT. The resource signs one salted digest per field, keyed by JSON Pointer and marked hideable or not, in `AAuth-Field-Digests`. It covers no `content-digest`, since a hide legitimately changes the body. The salts of the fields present travel in `AAuth-Field-Salts`, which isn't signed. A gateway hides a field by leaving its value and salt out (it never rewrites the body), and signs `AAuth-Hidden`, the pointers it hid. So a changed value matches no digest, and a hide the gateway didn't declare, or of a field the resource didn't mark hideable, is refused from signed data alone. No second copy of the body is needed, unlike 10c. A salted digest also can't be reversed by guessing, which an unsalted whole-body digest can when the hidden value is short (a card number with a known prefix).

**The key stored with the signature (13a–13d).** Loek Janssen's point 3. `/.well-known/aauth-resource.json` will rotate, so a check made a year later can't fetch the key that signed. The agent keeps, with the signature, either the JWK as fetched (`key_record.jwk`) or its RFC 7638 thumbprint (`key_record.jkt`) plus a source of past keys. A past key counts only if its thumbprint matches the one stored. The stored record is the agent's own word about what it fetched: it shows which key was used, not that the resource published it then. A signed, timestamped key history from the resource would close that.

**A transparency log for the resource's key sets (13e–13i).** Nicholas Irving's follow-up to point 3 (list post, 16 Dec). A stored JWK, or a thumbprint plus a source of past keys, shows which key signed, not that the resource published that key when it signed: a source of past keys run by the resource can be rewritten later. Here the resource appends each version of its key set to an append-only Merkle log, in the style of Certificate Transparency (RFC 9162), and the agent keeps with the signature the key's thumbprint and the log's receipt for a key set version that holds the key. The log format is left to profiles (an RFC 9162 log or SCITT receipts would both fit); this folder simulates one so the checks can be run, and it isn't proposed wire format.

- **The simulated log.** `logs.json` holds each test log's key (Ed25519, the same derivation as `keys.json`; `keys.json` is unchanged). A leaf is one log entry, the canonical JSON of `{"key_set": {"keys": [...], "version": n}, "logged_at": t}`, where `logged_at` is the log's own time. Leaf and node hashes are RFC 9162's (SHA-256, `0x00` before a leaf, `0x01` before two child hashes). A tree head is the canonical JSON of `{"log_id", "root_hash", "timestamp", "tree_size"}`, signed with the log's key. Leaves and tree heads travel as the exact signed bytes (`leaf_b64`, `tree_head_b64`), so no verifier has to re-canonicalize them.
- **What the agent stores** (`key_record.log_receipt`): `log_id`, `leaf_b64`, `leaf_index`, `inclusion_path`, `tree_head_b64` and `tree_head_signature`, next to `kid` and `jkt`.
- **What the auditor brings** (`log_audit`): a tree head it saw earlier (`checkpoint_b64`, `checkpoint_signature`) and the log's consistency proof from it to the receipt's tree head (`consistency_path`).
- **Checks, in order:** the tree head verifies with the log's key and the inclusion proof leads to its `root_hash` (else `log_receipt_invalid`); the checkpoint verifies and is consistent with the tree head (else `log_consistency_failed`); the leaf's key set holds a key with the stored `kid` and thumbprint (else `key_not_in_logged_key_set`); and the leaf's `logged_at` is at or before the signature's `created` (else `key_logged_after_signature`). No clock skew is allowed in these fixtures.
- **Histories.** `log-1` logs version 1 (`resource-1`, `resource-old`) two days before the response, version 2 (adds `resource-edge`) one day before, and version 3 (drops `resource-old`, matching `keys.json`) one day after. 13e holds version 2's receipt, 13f version 3's, and 13i version 2's with one inclusion hash changed. In 13h `log-1` signs a second history whose first entry differs, and the auditor's checkpoint from the first history isn't consistent with it. `log-2` (13g) first logs a key set holding `resource-old` an hour after the response was signed.

Suggested informative note for section 8, so the log stays a profile matter rather than a requirement: *"A stored JWK, or a thumbprint with a source of past keys, records which key signed, not that the resource had published it at the time. A deployment that needs the latter can have the resource record each version of its key set in a transparency log, and the agent keep the log's inclusion receipt with the signature. The log format and its checks are left to profiles."*

The expected results and controls for 13e–13i were committed before any fixture or code (`expected.json` SHA-256 then `58b6de9b34023e08f31389d3f8911be0300cf5016255b601cfd66e2d0eba146c`, `controls.json` SHA-256 then `eea98bd22859789ac6a6f842c34d7ec707b07e4ca209e686e88de42a1bfdf925`). Fixtures 01–13d and 14a–15b are unchanged by these additions.

The expected results for 12a–12d and 13a–13d were committed before any fixture or code (`expected.json` SHA-256 then `fac6bc51591bc644e3bf811379eec07a34d6a382a9b888628f6e07d6e9048da1`), and the first run matched all 25. Fixtures 01–11 are unchanged by these additions.

**The request's own signature, and the JSON body under field digests (14a–15b).** Nicholas Irving's points 1 and 2, neither of which changes the wire format. A response covering `"signature";req;key="req"` is bound to that signature's value, not to the request it arrives with, so copying the agent's signature headers onto another request leaves the response signature valid. The verifier has to check the request signature against the request it's matched with: 14a moves it to another URI, 14b to the same POST with another body, and both fail with `request_signature_invalid`. A field-digest response signs no `content-digest`, so its body is open to anyone on the path. In 15a a repeated member name (`total`) would satisfy a parser that keeps the last value, so duplicate member names are rejected at any depth before any digest is compared. In 15b an added member has no signed digest. His points 3 (a JCS-based digest formula) and 4 (`AAuth-Hidden` as a Dictionary keyed by signer label) wait for agreement on the list. So the field-digest formula and the `AAuth-Hidden` encoding used here aren't settled.

The expected results for 14a–15b were committed before any fixture or code (`expected.json` SHA-256 then `57b2fdb9e748007ab28a602bea0ef40672ebe884b643dd39f1533d7238d332b5`), and the first run matched all 29. Fixtures 01–13d are byte-identical.

**Negative controls.** `python3 -I check.py --controls` shows each failing case fails because of its own rule. Each case in `controls.json` is re-run with that one rule off and must give the result written there: 14a and 14b verify (chain `res`) without the request-signature check, 15a and 15b verify without the duplicate-name and unsigned-member checks, 10b and 10c are permitted without their policy rule, and 12c verifies without the value check. Some still fail another way, which is the point of listing them: without the declared-hide check 12b verifies and is then refused by policy (`/total` isn't authorized), 12d likewise for `/currency`, and 13c, with past keys matched by kid alone, fails `signature_invalid`, so the thumbprint check isn't its only guard. 11 and 13d don't hinge on one checker rule, so their controls put the one input back instead: 11 with the request the response was signed for verifies, and 13d with 13a's stored JWK verifies. Then each rule is switched off over the whole folder, and every fixture it isn't listed for must still give its expected result, so no rule decides a case it isn't named for. `controls.json` was committed before the code (SHA-256 `989f1974aaeebb27986ee69dceaa973c08d5d3626e3f0767c35bb61b2afdbd69`), and the first run matched all 21. No fixture changed.

## Outcome words: one list, proposed

Loek Janssen's point 4: the response-signing text (section 4), AMEP's call statements and the AAuth Budgets draft each name what happened to a request in their own words, so a signed response and a later lookup can say different things about the same request. A proposed shared list, keeping "received and checked" apart from "done":

| Shared word | Meaning | Response signing, section 4 | AMEP call statement (`disposition`) | AAuth Budgets lookup |
|---|---|---|---|---|
| `received` | The request arrived and passed its checks; nothing is claimed about the effect yet | (none) | (none) | `pending` (the request's `202` also says `status: pending`) |
| `refused` | Refused before anything ran, with a reason code | `refused` | `not_executed` with `dispatched: false` | (no lookup word; the refusal is the request's own `401` with `insufficient-budget` and `required`) |
| `done` | The effect was committed; a later signed record, not the acceptance | `executed` | `completed` | `completed` once the reservation ends; `pending` until then |
| `failed` | Ran and failed; says whether effects happened before the failure | `failed` | `failed_after_effects` (effects happened) or `not_executed` (none) | `failed`, when the reservation ends; it doesn't say whether effects happened first |
| `unknown` | Sent, and the outcome isn't known to this party | (none) | `outcome_unknown` | `unknown`, provisional: the resource has no record yet, but the original request may still arrive, so it doesn't mean the request never ran |

The Budgets lookup words are `completed`, `pending` and `unknown`, from Assah Bismark's list post ([000055](https://lists.openid.net/pipermail/openid-specs-aauth/2026-December/000055.html)). Abay's reply ([000059](https://lists.openid.net/pipermail/openid-specs-aauth/2026-December/000059.html)) adds `failed`: a `pending` request ends as `completed` or `failed` when its reservation ends. The same reply says `unknown` is provisional, as in the last row. Budgets has no lookup word for `refused`, and `pending` covers both `received` and `done` until the reservation ends, so a Budgets lookup can't tell those two apart while it's open. The rows are our mapping of their words; corrections are welcome.

**Proposed: "not authorized" apart from "prohibited".** Michael Good (list post, 16 Dec) points out that 10b is refused because no authorization covers the redaction, not because a rule forbids it. Policy engines report these two differently (XACML's NotApplicable against Deny), and an audit may want "not authorized" kept apart from "explicitly prohibited". So a `refused` outcome could carry which of the two it is. 10b is the "not authorized" kind, and its `redaction_not_authorized` reason already says that; none of the fixtures has an explicit prohibition yet, and no expected result changes.
