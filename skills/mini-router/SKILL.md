---
name: mini-router
description: Operate a router running mini-router (Alpine Linux + the `mr` tool + /etc/mini-router/router.yaml) over SSH — status, health checks (`mr doctor`), the event log and phone notifications, WAN / PPPoE, LAN and DHCP static leases, DNS, WiFi, firewall port forwards and open ports, the selective proxy (sing-box nodes, share links, subscriptions, rules, bypass devices), services, backups, rollback and firmware upgrades. Use when the user asks to check or change their mini-router, mentions router.yaml, `mr apply`, or the Mini-Router web UI.
---

# Operating a mini-router

mini-router is declarative: **`/etc/mini-router/router.yaml` is the whole router**. `mr` validates it, renders
every config file (nftables, dnsmasq, hostapd, pppd, sing-box, sysctl, OpenRC runlevel), applies with a snapshot,
checks every service and rolls back by itself when something fails. Never edit generated files
(`/etc/mini-router/gen/*`, `/etc/dnsmasq.conf`, `/etc/hostapd/*`, `/etc/ppp/peers/*`, nft rules): the next apply
overwrites them. Passwords and keys live in `/etc/mini-router/secrets.yaml` (0600) and are referenced from
router.yaml by `*_secret` keys — never print them, never put them in router.yaml, logs or chat.

Access: `ssh root@<router-ip>` (LAN only; the web UI at `http://<router-ip>/` uses the same backend).
Tools on the router: busybox (sh, sed, awk, grep, wget), `mr`, `nft`, `ip`, `iw`, `rc-service`, `rc-status`.
No python/jq there: edit YAML with care, or edit a copy on your side and send it back.

## First-run wizard / 首次设置向导

On a factory AX6000 image, a new or erased `rootfs_data`, or an Alpine install with `MR_APPLY=0`, the first panel
visit has a wizard. It covers the password (factory image), time zone, WAN detection, upstream/LAN conflict advice,
WiFi and a normal validate → plan → apply → confirm apply. Existing installations upgraded in place do not show it.
“Detect connection type” is the same stateless probe as `mr wan detect <physical-port>`: PPPoE discovery and one DHCP
DISCOVER, no lease and no route. The wizard only suggests a LAN renumber; it does not change `lan.ipv4` automatically.

AX6000 出厂镜像、新建或擦除的 `rootfs_data`，以及 Alpine 的 `MR_APPLY=0` 安装，第一次打开面板会进入向导；
旧安装升级不会弹出。向导会检测 WAN、提示上游与 LAN 冲突，并在确认窗口内应用。改 LAN 网段请按
下面的跨地址确认流程操作。

## The safe change workflow (every change)

1. **Read first**: `mr status` and the part you will touch: `mr get firewall.forwards` (effective values, defaults
   filled in; `--json`), `mr export --flat | grep …` (one `PATH=VALUE` per line), `mr schema firewall.forwards` (keys,
   types, allowed values).
2. **Edit with `mr set` / `mr add` / `mr del`** — prefer them to editing the file by hand: they validate the result
   before writing (an invalid edit changes nothing), keep router.yaml's comments and layout, print the config-level
   changes, and never touch secrets. Paths address list items by name (`[key=value]` for other keys, quotes for dots):
   ```sh
   mr set 'firewall.forwards[nas].enabled=false' 'lan.ipv6_ra=true'   # -n: only show the changes
   mr add dhcp.hosts '{name: tv, mac: "aa:bb:cc:dd:ee:01", ip: 192.168.1.30}'
   mr del 'firewall.forwards[old-game]'                               # a key: back to its default
   mr plan                                                            # changes + files + services
   ```
   For a large rework, edit a copy instead: `cp /etc/mini-router/router.yaml /tmp/new.yaml`, edit,
   `mr -c /tmp/new.yaml validate && mr -c /tmp/new.yaml plan`, then apply the copy itself:
   `mr -c /tmp/new.yaml apply --confirm 120` (the live files are snapshotted before the copy is installed).
   Editing router.yaml in place and running `mr apply` is safe too: a rollback restores the last accepted
   router.yaml and keeps the edit as `router.yaml.rejected`.
3. **Apply with a safety net**: `mr apply --confirm 120`. It prints the plan, applies, verifies services; failures
   roll back at once. Then verify (step 4) and run **`mr confirm` within 120 s** — without it the change is rolled
   back automatically (that is the net when you cut your own connection; never forget it when all is fine).
   A reboot or power cut before `mr confirm` rolls the change back at boot as well. While a change waits for
   confirmation (yours, the web UI's or another agent's) every new apply is refused: `mr confirm` or `mr rollback` first.
   The plan ends with `risk: low | medium | high — reasons` (high: your own connection's path, LAN addresses, WANs,
   the router's inbound rules / SSH / web UI / tailscale, the guard); `mr plan --explain` says what each action does.
   Interactive sessions: `mr apply --confirm 120 --wait` asks on the terminal; Ctrl-C or a dropped SSH connection rolls
   back at once. `guard:` in router.yaml holds the owner's baselines; `mr validate` refuses configs that break them —
   never weaken the guard to get a change through; ask the owner.
4. **Verify by reading back**: the live state, not the exit code (`mr status`, `nft list ruleset | grep …`,
   `mr wifi status`, a real connection test).
5. History: `mr plan` starts with the config-level diff (`~ path: old → new`, `+`/`- list[name]`; `-v` adds the
   generated files' diffs, secrets masked); `mr apply -m "why"` records a comment. `mr history` lists every change
   (#N, time, origin, comment, result, what changed); `mr rollback N` applies the config from before change #N as a new
   change (with `--confirm`, default 120 s). Every apply is also logged in `/etc/router-changes.log`
   — append a line for manual actions: `echo "$(date '+%F %T') <what>" >> /etc/router-changes.log`.

Warn the user before anything that can cut connectivity (LAN address, WAN, WiFi they are on, reboot, upgrade),
and do one change at a time.

## router.yaml cheat sheet

```yaml
guard: {never_expose: [ssh, panel, dns], always_bypass: [desktop], offload: hardware, ssh_lan_only: true}
lan: {bridge: br-lan, ports: [lan1, lan2], ipv4: 192.168.1.1/24, ipv6_ra: true}
# side router / AP (no wan, no ipv6_ra): mode: bypass | ap, lan.gateway: <main router>,
#   bypass: {clients: route-only | all | selected, macs: [...]}; route-only: `mr proxy routes` = the main router's static routes
wan:
  - name: wan
    device: wan
    proto: pppoe
    username: "…"
    password_secret: pppoe_password
    mtu: 1500                         # RFC 4638; falls back to 1492
    modem: {address: 192.168.1.1}     # optional bridged-modem management address
    ipv6: true
    ipv6_pd: true
    ipv6_relay: false                 # next release: optional SLAAC /64 relay when ISP has no PD
    require_public_ip: true           # redial a PPPoE line on a private / CGNAT address, backing off to 15 min, never giving up
    require_public_ip_gap: 180        # seconds between the first 4 redials (then doubling); 0 uses the 180-second default
  - {name: wan2, device: eth2, proto: dhcp}           # proto: pppoe | dhcp | static (ipv4:, gateway:, dns:)
devices:                                              # inventory: other sections use the name (docs/modules/dev.md)
  - {name: nas, macs: ["aa:bb:cc:dd:ee:02"], ip: 192.168.1.20, type: server}  # ip = static lease; a MAC not also in dhcp.hosts
  - {name: kid-tablet, macs: ["aa:bb:cc:dd:ee:21", "aa:bb:cc:dd:ee:22"], owner: kid}
groups: {kids: [kid-tablet]}                          # elsewhere: "group:kids"
policy_routes:                                        # pick the WAN for NEW connections (selectors are ANDed)
  - {name: nas, device: nas, via: wan2, fallback: drop}  # mac / device / src / dst / domains; drop = never another WAN
  #   nat6: true = its IPv6 from other WANs' prefixes leaves via too (NPTv6 to via's prefix; software flowtable, not PPE)
  - {name: video, domains: [video.example], via: wan2}  # + subdomains; dnsmasq fills nft set pr_<index>_4/_6
dhcp:
  start: 100
  end: 249
  hosts:                                              # static leases (IP outside start..end)
    - {name: printer, mac: "aa:bb:cc:dd:ee:ff", ip: 192.168.1.30}   # older form of a device with ip
dns:
  upstream: isp
  fallback: [1.1.1.1, 9.9.9.9]                     # up to three IPs when ISP sources are unavailable
firewall:
  offload: hardware                                   # hardware | software | off
  forwards:                                           # WAN → LAN port forwards
    - {name: web, proto: [tcp], port: "8443", to: nas, to_port: "443"}   # to: an IPv4 or a device with ip
    - {name: game, proto: [tcp, udp], port: 27000-27010, to: 192.168.1.30}
  open:                                               # ports on the router itself, from WAN
    - {name: https, proto: [tcp], port: "443"}
wifi:
  country: US
  radios:
    - phy: phy1
      band: 5g
      channel: "36"
      htmode: HE160
      ssids: [{ssid: Home-5G, key_secret: wifi_key, encryption: sae-mixed}]
proxy:                                                # selective transparent proxy (sing-box, fake-ip)
  enabled: true
  nodes: [{name: jp1, server: 203.0.113.7, port: 8388, method: aes-128-gcm, password_secret: proxy_jp1}]
  groups: [{name: auto, type: urltest, nodes: [jp1]}]
  rules: [{name: ai, outbound: auto, domains: [openai.com, claude.ai]}]   # only matches go through the proxy
  bypass: [{name: tv, mac: "aa:bb:cc:dd:ee:01"}]      # devices that never use the proxy
  subscriptions: [{name: airport, url_secret: proxy_sub_airport}]
```
Full reference per module: `docs/modules/<net|wifi|dns|fw|proxy|sys|mon>.md` in the repository, and the examples in
`examples/`. Unknown keys are rejected by `mr validate`, which names the line.

Secrets: add `name: value` to `/etc/mini-router/secrets.yaml` without echoing the value into the terminal output
(`printf '%s: %s\n' proxy_jp1 "$VALUE" >> …`, value supplied by the user), then reference it with `*_secret: name`.

## Recipes

- **Static lease / port forward / open port**: edit `dhcp.hosts`, `firewall.forwards`, `firewall.open` as above.
  Check: `nft list ruleset | grep -A2 <port>`; test from outside the LAN. Never forward SSH (22) or the web UI to WAN.
- **Proxy nodes from share links / subscription**: `mr proxy parse links.txt` (ss://, vless://, vmess://, trojan://,
  hysteria2://, tuic://, anytls://, base64 lists) prints node lines for router.yaml and the secret *names*; add
  `--secrets` only when writing them straight into secrets.yaml. `mr proxy fetch <subscription-name|URL>` downloads
  and parses a subscription. After apply: `mr proxy status`, `mr proxy delay`, `mr proxy select GROUP NODE`.
- **WiFi**: change country / channel / width / power only when the user asks for exact values. Check with
  `mr wifi status` (`iw dev` shows channel, width, txpower); clients: `mr wifi stations`; kick: `mr wifi kick MAC`.
- **WiFi tuning** (all off by default; no daemon — crond runs `mr wifi tick` each minute while steering or self-heal is on;
  none of it touches country / channel / width / power): per SSID `multicast_to_unicast: true` (AirPlay / mDNS / IPTV as
  unicast per client — keep **off** on any SSID serving a MAC-translating wireless repeater / ProxySTA bridge, where
  rewriting broadcast DHCPOFFER to unicast breaks DHCP for wired clients behind the repeater); `wifi.steering: {enabled: true, min_signal_2g: -60, exclude: [MAC…]}` asks 802.11v clients on 2.4 GHz
  with a good signal to move to 5 GHz — never forced; needs an SSID with the **same name, encryption, key_secret and network
  on both bands** (validation says so otherwise; renaming SSIDs is the owner's call); `wifi.self_heal: true`: a radio whose
  acknowledged TX stops for 10 min with clients on gets mt76's firmware recovery (SER, both bands, seconds), then a
  mr-hostapd restart, then only a `wifi` event — never a reboot. Check: `mr wifi steer --dry-run` (who would be asked and
  why not), `mr wifi health` (temperature, throttling, airtime fairness `vow_atf`, firmware restarts, stall / heal stage,
  steering counts), `grep 'wifi steer\|wifi self-heal' /var/log/messages`, `mr event list`.
- **WAN**: `mr wan status`; detect a changed upstream without taking a lease or installing a route:
  `mr wan detect <physical-port> [--timeout SECONDS]` (1–8 seconds; PPPoE discovery plus one DHCP DISCOVER). Redial one line at a time:
  `rc-service mr-pppoe.<name> restart`. With `multiwan.dial_order`
  (several PPPoE sessions on one account, the ISP follows the newest), redial in that order; `dial_order_ok` in
  `mr wan status` says whether it holds, `dial_restore` (off | now | HH:MM) repairs it (docs/modules/net.md).
  Several PPPoE WANs on one port: give each later one its own `mac` (`mr wan mac <name>` prints a stable one); it
  dials on macvlan `mv-<name>` (the ISP keys sessions by MAC). `mr doctor` warns about WANs sharing a MAC.
  For a bridged modem page, set `wan[].modem.address` (PPPoE only); mini-router adds a host route, gateway-only proxy
  ARP and masquerade. `wan[].require_public_ip: true` redials a PPPoE line that receives RFC1918, 100.64.0.0/10 or
  169.254.0.0/16 (only that line), waits `require_public_ip_gap` (default 180 s) for four redials, then doubles the wait up to
  15 minutes and keeps going until the line gets a public address. Meanwhile the line counts as down: policy routes with
  `fallback: main` use the main route, `fallback: drop` stays cut off. `wan[].ipv6_relay: true`
  is a next-release option on main, requires WAN IPv6 plus LAN RA, and relays an upstream SLAAC /64 when no PD exists.

- **LAN renumber / 改 LAN 网段**: changing `lan.ipv4` in the web UI can shift matching DHCP leases, device addresses,
  forwards, policy/static routes, DNS/DHCP options, edge routes and API source ranges. Review the list and select only
  entries that should move. The panel binds all addresses during the transition; after apply it returns a one-time
  confirmation token and target address. Open the panel at the new address and confirm within 120 seconds. The token is
  accepted only once and only from a LAN source; if it expires, let the pending apply roll back.
  网页改 LAN 网段时，先审核要平移的地址；应用后到新地址，用一次性令牌确认。令牌只接受 LAN 来源且只能用一次，
  120 秒内未确认就回滚。
- **A website via another WAN**: `policy_routes: [{name: …, domains: [site.example], via: wan2}]` (or `domains_file:`).
  Connections stay hardware-offloaded. Check: `mr dns query site.example`, then `nft list set inet mr pr_<index>_4`
  lists the learned addresses. Devices using DoH / their own DNS are not covered (`dns.redirect` catches plain DNS).
- **Services** (`services:` in router.yaml, e.g. `ssh`, `tailscale`, `stubby`): enabling adds them to the runlevel on apply.
- **DDNS** (Cloudflare, AliDNS, DNSPod, DuckDNS, dyndns2, webhook; no daemon: WAN hooks + crond): token (Zone › DNS › Edit on
  that zone) into secrets.yaml as e.g. `cf_ddns_token`, then `services: {ddns: {enabled: true, records: [{name: home.example.com,
  zone: example.com, token_secret: cf_ddns_token, ipv4: active, ipv6: router}]}}` (`ipv4`: active | WAN name | "off" |
  `url:https://…` (lookup, from the WAN's address) | `mac:MAC` | fixed; `ipv6`: "off" | router | "::10" for a LAN device |
  url: | mac: | fixed; `interval`: minutes, default 10). Other providers: `provider: alidns|dnspod` + `zone, key_id,
  key_secret`; `duckdns` + `token_secret`; `dyndns2` + `url, username, password_secret`; `webhook` + `url` ({name} {type}
  {ip} {token}), `method`, optional `token_secret`. Changes / failures are `ddns` events (notified). Check: `mr ddns status` (`local` vs `published`,
  `note` explains a missing address, e.g. CGNAT); force a re-check: `mr ddns update --force`. Only changes record content
  (proxied stays); never deletes records.
- **Notifications to the phone** (Telegram bot or a webhook: ntfy, Bark, Gotify, Home Assistant; no daemon): the bot
  token / webhook URL into secrets.yaml (e.g. `notify_tg_token`), then `notify: {channels: [{name: phone, type: telegram,
  token_secret: notify_tg_token, chat_id: "123456789"}], quiet_hours: "23:00-07:00"}` (webhook: `{name: ntfy, type:
  webhook, url_secret: notify_ntfy_url, format: text}`; `format: json` for the others). Default events: WAN down / up,
  failover, rollback, login locks, new devices, boots (and why), firmware changes, new `mr doctor` findings (background run
  every `doctor_interval` minutes, default 30). After apply: `mr notify test`, `mr notify status` (pending, last error,
  retry). API tokens and agents cannot change `notify` — ask the owner.
- **HTTPS reverse proxy with certificates** (`services.edge`; `mr edge serve` runs as
  service `mr-edge` only while on): same Cloudflare token kind as DDNS (reuse `cf_ddns_token`), then
  `services: {edge: {enabled: true, open: true, acme: {token_secret: cf_ddns_token, wildcard: [example.com]},
  routes: [{name: nas, host: nas.example.com, to: "http://192.168.1.10:5000"}, {name: ha, host: ha.example.com,
  to: "http://192.168.1.20:8123", allow: [lan]}]}}` (`to`: http(s)://LAN-IP:port only; `allow`: `lan` and / or CIDRs,
  empty = everyone; `open`: reachable from the WANs; try `acme.staging: true` first). A `firewall.open` of the same tcp
  port is refused while it is on. Plan risk is high.
  Check: `mr edge status` (`serving`, certificates `state` / `error`, requests per route); issue now: `mr edge renew`
  (certificates come from Let's Encrypt via DNS-01 in 1–2 minutes; renewed daily when a third of the lifetime is left).
- **Pause a device's internet** (runtime only: no apply, no confirm, ends by itself; a reboot ends it too):
  `mr pause <device|group:NAME|dhcp.hosts name|MAC> 1h` (30m, 2h30m, 1d; max 7d), `mr pause list`,
  `mr unpause <…|all>`. Cuts running connections at once (the firewall reload ends offloaded flows); LAN, DHCP and
  DNS keep working. Permanent / scheduled blocks stay in `firewall.access` (`devices: ["group:kids"]` works there).
- **Wake a device (WOL)**: `mr wol <device or dhcp.hosts name>` or `mr wol aa:bb:cc:dd:ee:ff [network]` — magic packet to that
  LAN network's broadcast through its bridge (never a WAN). Scheduled: `schedules: [{name: wake-nas, cron: "0 7 * * 1-5",
  action: wol, target: nas}]`. The device needs WOL enabled in its BIOS / NIC and usually a cable.

## Status and diagnostics (read-only)

```sh
mr doctor                      # health and security checks, problems first, each with its fix (--json)
mr event list                  # what happened: WAN down / up, failover, changes, rollbacks, login locks, new devices, boots and why
mr status                      # JSON: WANs, WiFi, services, memory, offload, versions, last doctor problems, newest events
mr wan status | mr wan health
mr wifi status | mr wifi stations | mr wifi survey
mr wifi health                 # per radio: temperature, TX duty (throttling), ATF, firmware restarts, self-heal; steering stats
mr dns leases | mr dns stats | mr dns query example.com AAAA
mr mon now | mr mon devices | mr mon conns '{"limit":20}'
mr proxy status | mr proxy check
mr ddns status                 # DDNS records: local / published address, last error
mr notify status               # notification channels: pending, last error, retry
mr edge status                 # reverse proxy: serving, routes (requests), certificates (expiry, last error)
rc-status -c                   # crashed services (should be empty)
tail -n 100 /var/log/messages  # system log (logread is not used)
dmesg | tail -n 50
```

The v0.4 doctor has specific guidance for a PPPoE line that appears to have changed to DHCP (it throttles the DHCP
probe and suggests `mr wan detect`), for a WAN address overlapping a LAN subnet (change `lan.ipv4` or the upstream), and
for `require_public_ip` while a line waits on a private / CGNAT address (a warning with the redial count and the next redial; nothing to fix, the ISP has to release a session slot). It also reports when ISP DNS sources are
gone and `dns.fallback` is missing. Treat these as actionable findings; do not paper over them by editing generated files.

## Without SSH: the HTTP API with a token

Scripts, Home Assistant or an agent without root access use the web UI's API with a scoped token
(`docs/api.md` in the repository): the user creates it (web UI 系统 → 管理与 SSH → API 令牌, or
`mr token create NAME -scope read|operate|apply [-from CIDR] [-expires DATE]`), it is shown once and only its
hash is stored. Requests: `curl -H "Authorization: Bearer $MR_TOKEN" http://<router-ip>/cgi-bin/api?a=status`.
Changing the config (scope `apply`): `GET config` (note `rev`) → `POST plan {"base_rev": REV, "patch": [{"op":
"set", "path": "firewall.forwards[nas].enabled", "value": false}]}` → read `errors` / `changes` / `plan` →
`POST apply` (same body, plus `"comment"`) → poll `GET job` until `ok` → verify → `POST confirm` within 120 s.
409 = someone else changed router.yaml (read again) or a change waits for confirmation. Tokens can never
change the token list, SSH, sysctl, read logs or secrets, back up / restore, upgrade, reset or reboot — ask
the user to do those. Never print or store a token in files, logs or chat.

## Firmware upgrade (AX6000 image; installs from the running system)

```sh
/usr/libexec/mr/sysupgrade -T --sha256 <SHA> /tmp/<image>-sysupgrade.tar      # verify only
setsid /usr/libexec/mr/sysupgrade -y --sha256 <SHA> /tmp/<image> > /tmp/su.log 2>&1 &
```
Use the latest release's `mini-router-ax6000-<VERSION>-sysupgrade.tar` and matching `SHA256SUMS` entry. The AX6000 image
includes `ethtool`; plain Alpine upgrades need `apk add ethtool` before replacing `/usr/sbin/mr` and unpacking the
matching rootfs tarball. The router kexecs an installer, writes flash and reboots (≈2 min offline); settings are kept. A failure
before the write reboots the old system. Afterwards: `cat /etc/mini-router-release`, `rc-status -c`, `mr plan` (a new
version may render files differently) and `mr apply --confirm 120` + `mr confirm` if it shows changes. An existing
installation does not show the first-run wizard after upgrade.
On plain Alpine installs, update with `install.sh` from the latest release instead.

## Never

- expose SSH or the web UI to WAN; print or commit secrets;
- edit generated files, or leave an `apply --confirm` unconfirmed when the result is good;
- reboot, upgrade or restart the WAN/WiFi without telling the user;
- auto-accept a changed SSH host key — report it and let the user verify.
