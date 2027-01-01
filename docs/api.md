<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# ASK 2.0 — HTTP API

Base URL: `http://127.0.0.1:8137` (default). `GET /api/routes` returns the machine-readable list of routes.
All JSON is UTF-8. IPv4 only.

## Conventions

### Authentication

| Situation | Behaviour |
|---|---|
| No token configured (`ASK_TOKEN` empty and no `token` key in the config file) | Every request is accepted. Only allowed when listening on `127.0.0.1` (default). |
| Token configured | Every route except `/healthz`, `/api/session` and `/api/login` requires either `Authorization: Bearer <token>` or the session cookie. |
| `serve --lan` | Listens on `0.0.0.0`; the server **refuses to start** without a token. |

- `POST /api/login` — body `token=<token>` (HTML form, answers `303` to `/` or `/?e=1`) or JSON `{"token": "…"}`
  (answers `200 {"ok":true}` / `401`). On success sets `ask_session=<random 256-bit id>; HttpOnly; SameSite=Strict`
  (`Secure` when `X-Forwarded-Proto: https`), valid 12 h. The token itself is never stored in the cookie.
- `POST /api/logout` revokes the session. `GET /api/session` → `{"auth_required", "authenticated", "version"}`.
- Unauthenticated `GET` of a page (non-`/api/`): when the web UI is embedded, its files are served (they hold no
  secret) and the UI shows its own sign-in screen (`POST /api/login` in JSON); a build without the UI returns a
  script-free HTML login form instead. Unauthenticated API calls return `401`.

### Request filtering

- `Host` must be an IP literal, `localhost`, or a name listed in `ASK_ALLOWED_HOSTS` (comma-separated) — otherwise `421`
  (DNS-rebinding protection).
- A `POST` carrying an `Origin` header must come from the served host — otherwise `403 forbidden_origin`.
- Mutating endpoints are `POST` only; JSON bodies require `Content-Type: application/json`. Body limit: 1 MiB.
- `ASK_ALLOWED_NETS` (comma-separated CIDRs) restricts every target address (ping, port, SNMP, SSH…); out-of-scope
  targets get `403 forbidden_target`.

### Messages and languages

Every text written by ASK is sent twice: field `x` holds the French text, field `x_msg` holds its identifier and values,
`{"id": "health.errors", "args": {"n": 12}}`. `x_msg` is absent when the text comes from the system or a device
(command output, device name): show `x` as is. When `x` is a list, `x_msg` is a list in the same order.
An argument is a text, a number, `{"dec": "4.1"}` (decimal number), `{"list": […], "sep": ", "}` or another `{"id", "args"}`.
The French and English sentences of every identifier are in `crates/ask-msg/src/messages.json`; the web interface picks
the language from there. This applies to JSON answers, errors (`error_msg`), `{"ok": message}` (`ok_msg`) and live
streams (`text_msg`). In the tables below, `x_msg` is not repeated.

### Errors

Every error is JSON: `{"error": "<human message, French>", "error_msg": {"id", "args"}, "code": "<code>"}`.

| HTTP | code | Meaning |
|---|---|---|
| 400 | `invalid_input` | Validation failed (host, port, CIDR, MAC, interface, …) |
| 401 | `unauthorized` | Authentication required / bad token |
| 403 | `forbidden_target`, `forbidden_origin` | Target outside `ASK_ALLOWED_NETS` / cross-site POST |
| 404 | `not_found` | Unknown route or missing resource (e.g. no `deploy/` folder) |
| 409 | `conflict` | An exclusive job of the same kind is already running (SNMP scan, loop probe, DHCP scan, DB update, deploy, network change) |
| 501 | `unsupported` | Not available on this OS (Windows-only feature on Linux, AD outside a domain controller) |
| 502 | `failed` | The operation ran and failed (tool error, SMTP refused…) |
| 503 | `busy` | Too many jobs running (32 concurrent blocking jobs) — retry |
| 504 | `timeout` | The operation exceeded its time budget |

### Security headers (all responses)

`Content-Security-Policy: default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;
font-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`,
`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
`Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `Permissions-Policy`,
`Cache-Control: no-store` (except the content-hashed UI files under `/assets/`: `public, max-age=31536000, immutable`).
The UI therefore loads scripts from files (no inline `<script>`, no `eval`); `'wasm-unsafe-eval'` only allows the
browser to compile the UI's WebAssembly module. `.wasm` files are served as `application/wasm`.

### Live streams (Server-Sent Events)

Routes marked **SSE** answer `200 text/event-stream`. Each message is `event: <name>` + `data: <JSON>`.
Every stream ends with `event: end` (`data: {}`): **close the `EventSource` on `end`**, otherwise the browser reconnects.
A failure is sent as `event: error` `{"error","code"}` followed by `end`. Validation errors happen before the stream
starts and are returned as normal JSON errors (400…). Closing the connection stops the job (the process is killed for
external tools). A client that does not read for 30 s is considered gone. `GET` streams work with `EventSource`; `POST`
streams (`/api/adfix`, `/api/deploy`, `/api/snmpscan/stream`) must be read with `fetch()` and a stream reader (same
wire format).
Generic events: `line {"text"}` (text output line).

## Routes

### General

| Method | Route | Description |
|---|---|---|
| GET | `/healthz` | `ok` (text, no auth) |
| GET | `/api/session` | Authentication state |
| POST | `/api/login`, `/api/logout` | See above |
| GET | `/api/version` | `{"name","version","license","authors","os","arch"}` |
| GET | `/api/routes` | `[{"method","path","kind","summary"}]` |
| GET | `/api/netinfo` | `{"ip","hostname","os","admin","admin_features"}` — primary IPv4 of this machine; `admin` = running as administrator/root; `admin_features` = ids of the screens that need it (`dhcp`, `iface`, `lldp`, and on Windows `partage`, `service`) when not admin |
| GET | `/api/access` | `{"lan","listen","port","token_set","token_source":"ASK_TOKEN|config|empty","session_ttl_s","session_remaining_s"|null,"allowed_hosts":[…],"allowed_nets":[…],"data_dir","config_path","admin"}` — read-only exposure settings (the token is never returned) |
| GET | `/api/update` | Update state, **no network call**: `{"current","os","arch","mode":"binary|windows-service|systemd|deb|container|manual","repo","releases_url","consent":"ask|auto|manual","last_check","latest":{"version","page","published","notes","notes_text","file","size"}|null,"available","installable","reason":"up-to-date|no-asset|no-sums|container|manual"|null,"step":"idle|checking|downloading|installing|restarting|ready|done","got","total","error":{"code","detail"}|null,"command","can_pkexec","updated_from"}`. `repo` empty = no source configured (`update_repo=` empty in the configuration file), nothing is contacted |
| POST | `/api/update/check` | `{}` → the state above, after querying `api.github.com/repos/<repo>/releases/latest` (no data sent). `error.code`: `no-source`, `no-release`, `network`, `not-found`, `bad-reply`, `download`, `too-large`, `not-listed` (file absent from `SHA256SUMS`), `mismatch` (checksum), `bad-file`, `write`, `swap`, `rollback`, `start-failed`, `no-package`, `pkexec`, `busy`, `not-installable`. 409 while a check or an install runs |
| POST | `/api/update/consent` | `{"auto": true|false}` → the state; `true` = check at startup and every 24 h, `false` = only with the button. Until this is answered (`"consent":"ask"`) nothing is checked automatically |
| POST | `/api/update/install` | `{}` → the state. Downloads the file of this platform and `SHA256SUMS` from the same release (HTTPS, redirects limited to `github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`), refuses a missing or different checksum, then by mode: `binary` = `ask.exe`/`ask` replaced (old kept as `.old`), new version started on the same port, old one put back if it does not start within 30 s; `windows-service` = detached helper (`ask update-service`) stops the service, swaps, starts it, checks `/healthz`, rolls back on failure; `deb` = package downloaded, `"step":"ready"` with `command` (`sudo apt install …`) and `can_pkexec`; `systemd` = binary swapped, `command` = `systemctl restart <unit>`. 400 if not installable, 409 if busy |
| POST | `/api/update/pkexec` | `{}` → the state; Linux with a downloaded `.deb`: `pkexec apt-get install -y <file>` (graphical password prompt) |
| GET | `/api/journal` | `{"entries":[{"id","ts","tool","target","duration_ms","result":"ok|warn|ko|run","summary","origin":"ui|scheduler","output":""}]}` — run log, 500 entries max, outputs omitted |
| GET | `/api/journal/entry?id=` | One entry with its `output` (64 KiB max) |
| POST | `/api/journal` | `{"tool","target","duration_ms","result","summary","output"}` → the stored entry (origin `ui`; the scheduler writes its own entries with origin `scheduler`). Texts are kept as sent, in the language used when the tool ran |
| POST | `/api/journal/clear` | Empties the run log → `{"ok"}` |
| GET | `/api/scheduler/status` | `{"sections":{"ping|trace|port|adrepl|diag|addiff|loop":{"last_run","problems","summary"}},"last_digest","last_digest_problems","last_alert","last_alert_subject","next_digest"}` (Unix seconds, 0 = never) |

### Network tests

| Method | Route | Parameters | Result |
|---|---|---|---|
| GET | `/api/ping` **SSE** | `host`, `count` (1–10000, default 4) or `mode=t` (continuous, max 1 h) | `start {"ip","bytes","continuous"}` → `reply {"seq","ok","rtt_ms","ttl","error"}`… → `summary {"sent","received","loss_pct","min_ms","avg_ms","max_ms"}` |
| GET | `/api/traceroute` (alias `/api/trace`) **SSE** | `host`, `max_hops` (1–64, 30), `queries` (1–10, 3), `rdns=0` to disable reverse DNS | `start {"ip","max_hops","queries","geo"}` → `hop {"ttl","ip","host","rtt":[ms…],"reached","note","country","city","lat","lon","asn"}`… → `done {"reached","hops"}` |
| GET | `/api/port` | `host`, `port` (1–65535), `timeout` (s, 0.1–30, default 3) | `{"ip","port","open","state":"open|closed|filtered|error","rtt_ms","message"}` |
| GET | `/api/resolve` | `host` | `{"host","ip"}` |
| GET | `/api/rdns` | `ip` | `{"ip","name"}` |
| GET | `/api/dns` | `q` (name or IPv4) | `{"query","kind":"name|ip","elapsed_ms","answers":[{"type":"A|AAAA|PTR","value","back","consistent"}]}` — forward + reverse lookup, `consistent` = round trip matches (`null` = not verifiable) |
| GET | `/api/blockcheck` **SSE** | `host`, `port` (default 135) | `start {"ip","port","method"}` → `hop {"ttl","ip","rtt_ms","reached","note"}`… → `verdict {"verdict":"reachable|blocked_after|unknown","last_hop","text"}` |

### Offline databases

| Method | Route | Result |
|---|---|---|
| GET | `/api/geoip/status` | `{"asn": ranges, "loc": ranges, "age": days|null}` |
| POST | `/api/geoip/update` | Downloads DB-IP Lite (CC-BY 4.0) ASN + city CSV over HTTPS → `{"ok": message}` |
| GET | `/api/oui/status` | `{"count","age"}` |
| POST | `/api/oui/update` | Downloads Wireshark `manuf` → `{"ok": message}` |
| GET | `/api/oui/lookup?mac=` | `{"mac","vendor"|null}` |

Files are read from / written to `ASK_DATA`, then the executable folder, then the current folder
(`dbip-asn-lite.csv`, `dbip-city-lite.csv` or `dbip-country-lite.csv`, `manuf`).

### Layer 2 / switches

SNMP v2c bodies: `{"ips": ["192.0.2.1", …] | "192.0.2.1,192.0.2.2", "community": "public"}` (max 64 devices,
community defaults to `public`).

| Method | Route | Parameters | Result |
|---|---|---|---|
| GET | `/api/loopcheck` | `seconds` (2–60, 5), `port` (default 50137) | Broadcast token probe: `{"verdict":"ok|warn|loop","sent","received","max_dup","dup_tokens","amplification","others","seconds","port"}` |
| GET | `/api/loop/dupping` | `host`, `count` (1–200, 10) | `{"verdict":"ok|loop|unreach","target","probes","replies","dup_seqs","max_dup"}` |
| POST | `/api/loop/snmp` | SNMP body | `{"verdict","switches":[{"ip","ok","error","name","stp_topo","stp_since_s","max_pps","top_ports":[{"port","pps"}],"flaps":[{"mac","vendor","ip","host","from","to"}],"verdict"}]}` |
| GET | `/api/dhcp/scan` | `seconds` (2–30, 5) | `{"verdict":"none|ok|rogue","count","servers":[{"server","offered","host"}]}` — needs admin/root (UDP 67) |
| POST | `/api/switch/findport` | SNMP body + `"mac"` | `{"mac","found","results":[{"ip","ok","error","name","port","macs_on_port"}]}` (access port first) |
| POST | `/api/switch/health` | SNMP body | `{"switches":[{"ip","ok","error","name","bad_ports":[{"port","errors","half","mbps","detail"}]}]}` |
| POST | `/api/switch/stp` | SNMP body | `{"switches":[{"ip","ok","error","name","is_root","root_mac","root_port","blocked":[…]}]}` |
| POST | `/api/snmpscan` | `{"range": "192.0.2.0/24" | "192.0.2.10-192.0.2.50" | "192.0.2.10-50", "community"}` (max 4096 addresses) | `{"scanned","hosts":[{"ip","name","vendor","model","descr"}]}` |
| POST | `/api/snmpscan/stream` **SSE** | same body | `start {"total"}` → `host {"ip","name","vendor","model","descr"}`… / `progress {"done","total","found"}`… → `done {"scanned","found","secs"}` |

### Network discovery (this machine)

| Method | Route | Parameters | Result |
|---|---|---|---|
| GET | `/api/discover/ifaces` | — | `{"ifaces":[{"name","kind":"filaire|wifi","ip","mask","mac","mtu","state","link","speed"}]}` |
| GET | `/api/discover/scan` | `iface`, `secs` (2–70, 20), `demo=1` | `{"iface","listened","lldp":{"switch","chassis","port","port_desc","sys_desc","mgmt","pvid","mtu","vlans":[{"vid","name"}]}|null,"cdp":{"switch","port","platform","version","native_vlan","mgmt"}|null,"note","gateway":{"dev","ip"}|null,"neighbors":[{"ip","mac","vendor"}]}` — LLDP/CDP capture needs NET_RAW on Linux, unavailable on Windows |
| POST | `/api/discover/apply` | `{"iface","mode":"dhcp|static","ip","mask","gw","mtu","vlan","revert_secs"}` | `{"ok","target","log":[…],"revert_pending","revert_secs"}` (admin/root). `revert_secs` (15–300, 0 = off): the previous configuration is restored automatically unless `/api/discover/confirm` is called in time |
| POST | `/api/discover/confirm` | — | `{"ok"}` — keeps the new configuration (`false` = nothing pending: already reverted) |
| GET | `/api/discover/profiles` | — | `{"profiles":[{"name","ifname","mode","ip","mask","gw","mtu","vlan"}]}` |
| POST | `/api/discover/profile/save` | `{"name", "ifname"|"iface", "mode", "ip", "mask", "gw", "mtu", "vlan"}` (validated like `apply`) | `{"ok": message}` |
| POST | `/api/discover/profile/delete` | `{"name"}` | `{"ok": message}` |

### Internet connection sharing (Windows)

| Method | Route | Body / parameters | Result |
|---|---|---|---|
| GET | `/api/share/adapters` | — | `{"adapters":[{"name","status","descr","mac","speed"}]}` |
| GET | `/api/share/status` | — | `{"ics":[{"name","role":"internet|partage"}],"nat"}` |
| GET | `/api/share/state` | `wan`, `lan` | `{"wan":{"status","ip","vlan","mtu"},"lan":{…},"shared"}` |
| POST | `/api/share/ics_on` | `{"pub","priv","scope","prefix"}` | `{"ok"}` |
| POST | `/api/share/ics_off` | — | `{"ok"}` |
| POST | `/api/share/manual` | `{"ad","ip","prefix","mtu","vlan","wan"}` | `{"ok"}` |
| POST | `/api/share/clear` | `{"ad","wan"}` | `{"ok"}` |

On Linux these return `501 unsupported` (after input validation).

### Active Directory (domain controller or RSAT, Windows)

| Method | Route | Parameters | Result |
|---|---|---|---|
| GET | `/api/adrepl` | `demo=1` | `{"dcs":[{"name","site"}],"links":[{"from","to","fromSite","toSite","failures","contexts","lastSuccess","lastFailure","status","inProgress"}]}` |
| GET | `/api/addiag` | `demo=1` | `{"checks":[{"id","label","severity":"ok|warn|error|skip","hint","items":[{"dc","severity","detail"}]}],"commands":[…]}` |
| GET | `/api/addiag/stream` **SSE** | `demo=1` | `start {"total","checks":[{"id","label"}]}` → one `check` (same shape as an item of `checks`) as each check finishes → `done {"commands","secs"}` |
| GET | `/api/addiff` | `type=user|computer|group|all`, `demo=1` | `{"dcs","objects":[{"name","type","present","deleted","absent","nature":"residual|creation|late"}],"dns":{"available","diffs":[{"name","type","zone","present","missing"}]},"dhcp":{"available","servers","diffs":[{"name","kind","present","missing"}]}}` |
| GET | `/api/adfix/actions` | — | `[{"id","label"}]` |
| POST | `/api/adfix` **SSE** | `{"action":"sync|kcc|queue|showrepl|dcdiag|regdns","dc"}` | `start {"cmd"}` → `line`… → `done {"code","ok"}` |

### Windows service, configuration, e-mail

| Method | Route | Body | Result |
|---|---|---|---|
| GET | `/api/service/status` | — | `{"status","state":"running|stopped|starting|stopping|missing|other|unknown|windows_only","supported"}` |
| POST | `/api/service/install` | `{"port","lan","account","password"}` | `{"ok"}` — copies the exe to `%ProgramData%\ASK\ask.exe`, creates/updates and starts the `ASK` service |
| POST | `/api/service/uninstall` | — | `{"ok"}` |
| GET | `/api/config` | — | `{"values":{…},"path"}` — `pass` and `token` are never returned (`pass_set` tells whether a password exists) |
| POST | `/api/config` | flat object `{key: value}` (or `{"values":{…}}`), scalar values, allowed keys only | `{"ok"}` |
| POST | `/api/config/test` | — | Sends the summary e-mail now → `{"ok"}` |

Allowed configuration keys: `smtp`, `smtp_port`, `ssl` (`1` = STARTTLS, implicit TLS on port 465), `from`, `to`
(`,`/`;` separated), `user`, `pass` (empty = unchanged), `mail_subject`, `mail_lang` (`fr`, default, or `en`), `mail_enabled`, `mail_on_problem`,
`mail_every_hours`, `s_ping|s_trace|s_port|s_adrepl|s_diag|s_addiff|s_loop` (`1` = monitored) and their `_int`
(seconds, min 60), `s_port_port` (port list, e.g. `53, 88, 8000-8002`), `port_host`, `ping_targets`, `geoip_auto`,
`oui_auto` (`1` = monthly refresh). `token` cannot be changed through the API.

### Network map and deployment

| Method | Route | Body | Result |
|---|---|---|---|
| POST | `/api/netmap` | `{"devices":[{"method":"ssh|snmp","ip","user","pass"}]}` (max 64; `pass` = SSH password or SNMP community) | `{"nodes":[{"id","hostname","ip","queried","ports":[{"name","speed","mtu","untagged","tagged"}]}],"links":[{"a","aPort","b","bPort","proto"}],"warnings":[…]}` |
| GET | `/api/netmap/demo` (and `/api/netmap?demo=1`) | — | Demo map |
| GET | `/api/deploy/list` | — | `{"found","error","dir","ansible","hypervisors":[{"key","label"}],"os":[…]}` |
| POST | `/api/deploy` **SSE** | `{"hv","os","vm_name","vm_cpu","vm_ram_mb","vm_ip_mode","vm_ip_address","vm_ip_prefix","vm_gateway","vm_dns","vm_admin_user","vm_admin_password","vm_enable_ssh","vm_enable_rdp","disk_gb","nested_name","nested_ip","nested_root_password","nested_cpu","nested_ram_mb","nested_disk_gb","cluster_name","cluster_ip","nodes","check"}` | `start {"cmd","dir"}` → `line`… → `done {"code","ok"}` |

SSH uses the system client (`ssh` + `sshpass -e` on Linux, `plink -pwfile` on Windows): the password never appears on
a command line; host keys are remembered on first contact (`ask-known-hosts` next to the config file) and enforced
afterwards. Ansible receives every variable in a single JSON `-e` argument.

## Examples

```sh
curl -s http://127.0.0.1:8137/api/port?host=192.0.2.10\&port=443
curl -sN http://127.0.0.1:8137/api/ping?host=192.0.2.10\&count=3
curl -s -H 'Content-Type: application/json' -d '{"range":"192.0.2.0/28","community":"public"}' \
     http://127.0.0.1:8137/api/snmpscan
curl -s -H "Authorization: Bearer $ASK_TOKEN" https://ask.example.com/api/adrepl?demo=1
```
