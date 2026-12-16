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

**The response is bound to its request's signature.** The agent signs each request (`@method`, `@target-uri`, key `agent-1`), and the resource's response signature covers that request signature, `"signature";req;key="req"`, instead of `"@method";req` and `"@target-uri";req` (section 3). Covering only the method and URI would let a signed response to one request be presented with any other request to the same URI; fixture 11 does exactly that and must fail. Loek Janssen found this on the list. Every fixture was regenerated for it, so their signatures differ from the earlier `8c03ab9`; the expected results of 01–10b didn't change.

**What the checker decides, and what it doesn't.** It verifies the chain back to a key with the resource role and reports which party produced each version, and the class each re-signer declared. Whether a change was *permitted* is policy (section 7), and is out of scope here.

**The section 7 pair (10a/10b).** Requested by Dan (AgentAction.dev) on the OpenID AAuth list. The signed response is byte-identical in both cases (SHA-256 `04ba0b240214bef75e6673b25ac3e56e17ebe4600fa488fd114d820c57a11df0` over the canonical JSON of `response`, the same response as 03), and so is the `redaction` entry; only `policy` (and the note) differ, and `check.py` checks that. Each case has two expected findings, `signature_chain` and `policy`, so an implementation can be compared on each independently. In 10a/10b the `redaction` entry names the field as case input, because the signed chain carries the received digest and the class, not which field changed. So a proxy that changed `/total` while declaring `/card` would still be permitted there. The expected results were committed before the fixtures (`expected.json` SHA-256 then `cae9ff2d4328ca15bad0448a85f4d100a4903ba4403caa7b98d16c8a1102c3f6`).

**Deriving the change (10c–10e).** The checker is given the body the re-signer received, checks it against that re-signer's signed `AAuth-Received-Digest` entry, and compares it with the delivered body to get the changed fields as JSON Pointers. It no longer takes the declared field on trust. The design is Nicholas Irving's, from his independent implementation; the digests-only twin (10d) is Dan's. Without the received body, a policy that requires independent verification reports `indeterminate` rather than permitting. The expected results for 10c–10e and 11 were committed before any fixture or code (`expected.json` SHA-256 then `c3c81fdb2b90eee41ec03941332aa816e0251fb7423cf2178ea81d96d9b9e1fa`), and the first run matched all 17.

**Limits.** The structured-field parsing covers the shapes these fixtures use, not all of RFC 8941. The keys are deterministic TEST keys. A second, independent implementation run on the same fixtures is the real test, and is very welcome.
