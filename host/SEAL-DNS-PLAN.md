# seal.cli.llc · single-host DNS/TLS change (PREPARED, NOT APPLIED)

Status: **proposal only.** Nothing below has been changed. It needs Yael's separate approval of this exact change.

## Observed (public DNS, 2026-12-23)
- `cli.llc` NS: `ns45/ns46.domaincontrol.com` (GoDaddy DNS).
- `cli.llc` A: `15.197.225.128`, `3.33.251.168` (current apex/forwarding). **Unchanged by this plan.**
- `seal.cli.llc`: NXDOMAIN (does not exist). No CAA records on `cli.llc`.
- Droplet `129.212.180.252` (nginx), measured from outside on 2026-12-23 17:17 CST, the **baseline to re-check after**:
  - `daollc.ai`, `www.daollc.ai` point here; HTTPS 301 → `https://privateclient.ai/owner`. The default HTTPS server presents the `daollc.ai` certificate (SAN daollc.ai, www.daollc.ai) and also redirects the bare IP there.
  - HTTP with no matching name: 404. `Host: llm.store` on HTTP: 502 (a server block exists; its upstream is down).
  - Open: 22, 80, 443. Closed: 3000, 8642, 8787.
  - Consequence: until a `seal.cli.llc` server block exists, that name would fall into the default HTTPS server (wrong certificate, redirect to PrivateClient.ai). So the server block goes in **before** the A record.

## The one change
| record | type | value | TTL |
| --- | --- | --- | --- |
| `seal` | A | `129.212.180.252` | 600 |

Nothing else in the zone: no apex, `www`, MX, TXT, SPF/DMARC or nameserver change. PrivateClient.ai is not touched.

## Order of work
1. On the droplet: `nginx -T > before.txt`; add **one new file** `/etc/nginx/sites-available/seal.cli.llc` (no edit to any existing file); `nginx -t`; reload; confirm the baseline above is unchanged.
2. DNS: add the one A record.
3. Certificate for `seal.cli.llc` only (`certbot certonly --webroot`), then enable the HTTPS block; `nginx -t`; reload.
4. Re-run the baseline probe and `nginx -T` diff: the only difference must be the new file.

## TLS and serving (on the droplet, one new nginx server block)
- Port 80 for `seal.cli.llc` serves **only** `/.well-known/acme-challenge/` (from a webroot); every other path returns 404. No redirect, no proxy, no app on HTTP.
- Port 443 for `seal.cli.llc`: the whole app, behind the gate below.
- `server_name seal.cli.llc;` only. Certificate for **that single name** (Let's Encrypt, HTTP-01). No wildcard, no `cli.llc` certificate.
- `proxy_pass http://127.0.0.1:8787;` to `axioma-seal`, which listens on loopback only.
- HSTS for `seal.cli.llc` only (no `includeSubDomains`).
- Private: an extra gate in front (nginx basic auth with a secret kept in the vault) so `/begin-test` and `/enroll-*` are not open to the internet. The passkey is the approval; the gate only keeps strangers out.
- `X-Robots-Tag: noindex`, `Cache-Control: no-store` (already sent by `axioma-seal`).

## What it grants
Nothing executable. `axioma-seal` has no execution, step, authorize or root endpoints (test `s12`). `/begin` refuses any checkpoint that is not TEST root, zero fuel, all-zero host and no `prev` (test `s15`). Simultaneous submissions are decided under one lock and one state-dir lock file; exactly one wins (tests `s16` store race ×50, `s17` two real sockets, `s18` second process refused). Approvals are TEST-only, for a harmless TEST checkpoint (no real host, zero fuel), and do not replace the HUMAN://ROOT TEST key.

## First real iPhone test (after approval)
1. Open the control room on the iPhone, enroll an isolated **TEST** passkey (attestation `none`, ES256, user verification required).
2. Prepare the harmless TEST checkpoint; approve it with Face ID.
3. Expect: one receipt in `seal-receipts.jsonl`; a second approval of the same checkpoint refused (`AlreadyConsumed`).

## Rollback
Delete the `seal` A record and the nginx server block; revoke the certificate. Nothing else depends on them.

## Draft nginx file (not installed)
```nginx
server {
    listen 80; listen [::]:80;
    server_name seal.cli.llc;
    location ^~ /.well-known/acme-challenge/ { root /var/www/seal-acme; default_type text/plain; }
    location / { return 404; }
}
server {
    listen 443 ssl; listen [::]:443 ssl; http2 on;
    server_name seal.cli.llc;
    ssl_certificate     /etc/letsencrypt/live/seal.cli.llc/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/seal.cli.llc/privkey.pem;
    add_header Strict-Transport-Security "max-age=300" always;   # no includeSubDomains, short until proven
    add_header X-Robots-Tag "noindex, nofollow" always;
    auth_basic "seal"; auth_basic_user_file /etc/nginx/seal.htpasswd;   # secret kept in the vault
    client_max_body_size 64k;
    location / { proxy_pass http://127.0.0.1:8787; proxy_set_header Host $host; }
}
```
