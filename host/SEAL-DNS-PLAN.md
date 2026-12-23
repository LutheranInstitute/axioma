# seal.cli.llc · single-host DNS/TLS change (PREPARED, NOT APPLIED)

Status: **proposal only.** Nothing below has been changed. It needs Yael's separate approval of this exact change.

## Observed (public DNS, 2026-12-23)
- `cli.llc` NS: `ns45/ns46.domaincontrol.com` (GoDaddy DNS).
- `cli.llc` A: `15.197.225.128`, `3.33.251.168` (current apex/forwarding). **Unchanged by this plan.**
- `seal.cli.llc`: NXDOMAIN (does not exist). No CAA records on `cli.llc`.
- Droplet `129.212.180.252`: answers HTTP with nginx.

## The one change
| record | type | value | TTL |
| --- | --- | --- | --- |
| `seal` | A | `129.212.180.252` | 600 |

Nothing else in the zone: no apex, `www`, MX, TXT, SPF/DMARC or nameserver change. PrivateClient.ai is not touched.

## TLS and serving (on the droplet, one new nginx server block)
- `server_name seal.cli.llc;` only. Certificate for **that single name** (Let's Encrypt, HTTP-01). No wildcard, no `cli.llc` certificate.
- `proxy_pass http://127.0.0.1:8787;` to `axioma-seal`, which listens on loopback only.
- HSTS for `seal.cli.llc` only (no `includeSubDomains`).
- Private: an extra gate in front (nginx basic auth with a secret kept in the vault) so `/begin-test` and `/enroll-*` are not open to the internet. The passkey is the approval; the gate only keeps strangers out.
- `X-Robots-Tag: noindex`, `Cache-Control: no-store` (already sent by `axioma-seal`).

## What it grants
Nothing executable. `axioma-seal` has no execution, step, authorize or root endpoints (test `s12`). Approvals are TEST-only, for a harmless TEST checkpoint (no real host, zero fuel), and do not replace the HUMAN://ROOT TEST key.

## First real iPhone test (after approval)
1. Open the control room on the iPhone, enroll an isolated **TEST** passkey (attestation `none`, ES256, user verification required).
2. Prepare the harmless TEST checkpoint; approve it with Face ID.
3. Expect: one receipt in `seal-receipts.jsonl`; a second approval of the same checkpoint refused (`AlreadyConsumed`).

## Rollback
Delete the `seal` A record and the nginx server block; revoke the certificate. Nothing else depends on them.
