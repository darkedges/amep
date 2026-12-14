# AAuth response signing through intermediaries: test cases

Shared RFC 9421 test cases for the response-signing text Nicholas Irving proposed for AAuth (section 6, "Responses through intermediaries"), with the three refinements discussed on openid-specs-aauth: one unambiguous chain, the received digest used byte for byte, and an optional modification class on the `AAuth-Received-Digest` entry.

```
python3 -I gen.py      # rebuilds keys.json and fixtures/ (deterministic TEST keys, Ed25519)
python3 -I check.py    # checks every fixture against expected.json
```

**Committed before the run.** `expected.json` was written before any fixture or checker code. Its SHA-256 is `0cbbd8f178f35a07746fe244ce302cfc4d243114dd1ad8be26836fc6693b480d`, and the first run matched it on all 11 fixtures.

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

**What the checker decides, and what it doesn't.** It verifies the chain back to a key with the resource role and reports which party produced each version, and the class each re-signer declared. Whether a change was *permitted* is policy (section 7), and is out of scope here.

**The section 7 pair (10a/10b).** Requested by Dan (AgentAction.dev) on the OpenID AAuth list. The signed response is byte-identical in both cases (SHA-256 `42b75a784ef4470825b7c012285d5970e585ae93621d49b7949f4ee089d812d6` over the canonical JSON of `response`, the same response as 03), and so is the `redaction` entry; only `policy` (and the note) differ, and `check.py` checks that. Each case has two expected findings, `signature_chain` and `policy`, so an implementation can be compared on each independently. The `redaction` entry names the field as case input, because the signed chain carries the received digest and the class, not which field changed. The expected results were committed before the fixtures (`expected.json` SHA-256 then `cae9ff2d4328ca15bad0448a85f4d100a4903ba4403caa7b98d16c8a1102c3f6`).

**Limits.** The structured-field parsing covers the shapes these fixtures use, not all of RFC 8941. The keys are deterministic TEST keys. A second, independent implementation run on the same fixtures is the real test, and is very welcome.
