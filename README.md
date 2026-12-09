# LQUID8 Network Manager

Open-source (MIT) **Pi-hole DNS Sinkhole**, **LAN Orangutan Network Device Monitor**, and **Service & Network Health Monitor**, unified into a single Docker/Portainer web application.

See every device on your LAN, what DNS queries each device is making in real time, and which domains were blocked for each device — while monitoring TCP/ICMP services, live Linux host CPU/RAM/Disk/Temperature/Network throughput, WAN/ISP outages, Docker containers, DNS resolver latency, and your Tailscale mesh network.

---

## Features

### Pi-hole DNS Ad-Blocker & Rule Engine
- **First-Run Guided Setup Wizard**: Create your administrator account, choose upstream DNS resolvers (Cloudflare, Google, Quad9, OpenDNS, AdGuard, Mullvad, DoH, or custom), select starter GitHub blocklists, pick LAN subnets, and set blocking/privacy modes in 5 steps.
- **Exact Pi-hole Rule Precedence**:
  1. Exact Allowlist
  2. Regex Allowlist
  3. Special Canary Domains (`use-application-dns.net`, `mask.icloud.com`, `_dns.resolver.arpa`)
  4. Exact Denylist
  5. Antigravity (Subscribed Allowlists)
  6. Gravity (Subscribed Blocklists, exact + Adblock Plus `||domain^` subdomain matching)
  7. Regex Denylist
  8. `_esni.*` fallback & CNAME Deep Inspection
- **Group Management**: Isolate blocking policies per client (by IP, MAC, CIDR subnet, or hostname) across custom groups (`Default`, `Kids`, `IoT`, etc.).
- **Blocking Modes**: `NULL` (`0.0.0.0` / `::`), `NXDOMAIN`, `NODATA`, `IP`, `IP-NODATA-AAAA`, plus timed Pause (`10s`, `30s`, `5m`, or indefinite).
- **Local DNS & CNAMEs**: Internal A/AAAA records, CNAME aliases, automatic reverse PTR resolution, Conditional Forwarding (`revServers`), `domainNeeded`, `bogusPriv`, and per-client rate limiting.
- **Optional Built-In DHCP Server**: Powered by `dnsmasq` in DHCP-only mode (`port=0`) with static reservations and active lease inspection.
- **Teleporter Backup & Restore**: Portable JSON export and selective import across all Pi-hole & LAN Orangutan tables.

### Service & Network Health Monitor
- **Ping & TCP Services**: Monitor LAN and WAN hosts via ICMP Ping or TCP Port/Service probes (`22` SSH, `80` HTTP, `443` HTTPS, `445` SMB, `3389` RDP, `5432` Postgres, `8080` WebUI, or custom ports) with live 5-second SSE updates, 24h uptime %, packet loss, and RTT sparklines.
- **Server & Host (Live)**: Real-time Linux host telemetry via SSE — live graphs for **CPU load %**, **RAM %**, **Disk space usage** (with configurable low-disk alert thresholds), **CPU temperature (°C)**, and **Ethernet/Wi-Fi Rx/Tx Mbps**, plus a live summary pill in the top status bar.
- **WAN & ISP Timeline**: Live public IP tracking and WAN/ISP outage incident timeline.
- **Docker Containers**: Live container state, CPU %, and RAM usage (via mounted `/var/run/docker.sock`).
- **DNS Resolver Benchmark**: Live RTT and rolling average latency comparison across upstream DNS resolvers.
- **Tailscale Mesh**: Live tailnet status, Self host node, and peer reachability (`Online`/`Active`/`Offline`), Tailscale IPv4/IPv6, OS, `Direct` vs `DERP` relay path, Rx/Tx MB, last seen, and exit node badges (via mounted `/var/run/tailscale/tailscaled.sock` or `tailscale status --json` fallback).

### Dashboard, Interface & Security
- **Customizable Dashboard Widgets**: Toggle and reorder widgets including KPI Summary, Queries Over Time, Query Types & Upstreams, Live DNS Feed, Service & Network Health, **Linux Server Live Graphs**, **Docker Container Health**, **DNS Resolver Latency Benchmark**, **Tailscale Mesh Status**, Speedtest.net Bandwidth History, HTTP/SSL Certificate Monitor, SNMP Interface Bandwidth, and Newly Observed & Threat Domains.
- **Top-Bar Controls & Settings Cog**: Quick access to **DNS Blocking** status, **LAN Online** count, **Live Host Telemetry** pill, **Notifications**, and the top-right **Settings Cog** menu (DNS Settings, LAN & Webhooks, Privacy & System, Remote Access & Users, Teleporter Backup, and Themes).

### GitHub Blocklists & Gravity Sync
- **1-Click GitHub Blocklist Library**: Built-in curated catalog featuring StevenBlack Unified Hosts, HaGeZi (Light / Normal / Pro / TIF / DoH Bypass / Telemetry), OISD, AdGuard DNS Filter, Phishing Army, URLHaus, and AnudeepND Whitelist.
- **Automatic GitHub URL Normalization**: Paste any standard `https://github.com/<owner>/<repo>/blob/<branch>/<path>` URL and LQUID8 automatically converts it to `raw.githubusercontent.com`.
- **Multi-Format Parser**: Supports Hosts (`0.0.0.0 domain`), plain domain lists, wildcards (`*.domain`), and Adblock/AdGuard (`||domain^`, `@@||domain^`) with ETag (`304`) caching and local fallback.

### LAN Orangutan Integration + Per-Device DNS Inspector
- **Automatic Network Discovery**: Combines `nmap`, `/proc/net/arp`, `ip neigh` (merging dual-stack IPv4 + IPv6 by MAC), OUI vendor lookup, reverse PTR, and optional port/WebUI/risk probing.
- **Device Organization & Tracking**: 9-type classification (`Phone`, `Computer`, `Printer`, `TV`, `Media Player`, `Router`, `Server`, `IoT`, `Game Console`), preserved custom hostnames/types, labels, groups, locations, IP change history, and Expected/Unexpected/Missing monitoring.
- **Per-Device DNS & Blocked Domains Drawer**: Click any device to inspect its live **DNS Queries**, **Blocked Domains** (with hit count & reason/blocklist), **Top Permitted Domains & 24h Hourly Chart**, and 1-click **Allow / Block / Pi-hole Group Assignment**.
- **Snapshots & Diffs**: Capture network inventory snapshots and diff `Added`, `Removed`, and `Changed` devices, or download a self-contained HTML Network & DNS Report.
- **Webhook Alerts**: Native payloads for Discord, Slack, Telegram, ntfy, and Home Assistant/JSON on `device.new`, `device.unexpected`, `device.missing`, and `device.moved`.

---

## Deploying on Portainer / Docker Compose

### Method 1: Deploy from Git Repository (Recommended)
1. Push `LQUID8-Network-Manager` to your Git repository (GitHub, GitLab, or Gitea).
2. In **Portainer** -> **Stacks** -> **+ Add stack** -> **Repository**.
3. Enter your repository URL and set **Compose path** to `portainer-stack.yml`.
4. Adjust `PORT` (default `8085` in `portainer-stack.yml`), `DNS_PORT`, `DNS_BIND`, and `TZ` if needed.
5. Click **Deploy the stack**.
6. Open `http://<YOUR-SERVER-IP>:8085` in your browser to run the Setup Wizard.

### Method 2: Build Locally & Deploy via Portainer / CLI
```bash
cd LQUID8-Network-Manager
docker build -t lquid8-network-manager:latest .
docker compose -p lquid8-network-manager -f portainer-stack.yml up -d
```

### Optional Host Socket Mounts
`portainer-stack.yml` mounts two read-only host sockets for live infrastructure monitoring:
- `/var/run/docker.sock:/var/run/docker.sock:ro` — Enables live **Docker Containers** monitoring.
- `/var/run/tailscale/tailscaled.sock:/var/run/tailscale/tailscaled.sock:ro` — Enables live **Tailscale Mesh** status for your host's tailnet.
  > **Note:** If Tailscale is **not** installed on your Docker host, remove or comment out the `tailscaled.sock` volume line in `portainer-stack.yml` before deploying so Docker does not create an empty directory at that path.

### Router & Device Configuration
Set your router's LAN DHCP **Primary DNS** to `<YOUR-SERVER-IP>` (or enable LQUID8's built-in DHCP server after disabling your router's DHCP server).

### Linux `systemd-resolved` Port 53 Note
If your Linux host already binds port `53` via `systemd-resolved` (`127.0.0.53:53`):
- Either disable the stub listener in `/etc/systemd/resolved.conf` (`DNSStubListener=no`) and restart `systemd-resolved`,
- Or set `DNS_BIND=<YOUR-SERVER-LAN-IP>` (to avoid colliding with `127.0.0.53:53`), or set `DNS_PORT=5353` and map bridge port `53:5353/tcp` and `53:5353/udp`.

---

## CLI Reference (`lquid8`)

Inside the container (`docker exec -it lquid8-network-manager lquid8 ...`):

```bash
lquid8 status [--json]       # Show DNS blocking & LAN device summary
lquid8 enable                # Enable DNS blocking
lquid8 disable [seconds]     # Pause DNS blocking indefinitely or for N seconds
lquid8 gravity               # Rebuild Gravity database from all enabled lists
lquid8 query <domain>        # Search all rules & blocklists for <domain>
lquid8 allow <domain>        # Add domain to Exact Allowlist
lquid8 deny <domain>         # Add domain to Exact Denylist
lquid8 scan                  # Trigger immediate LAN scan
lquid8 devices [--json]      # List LAN devices with 24h DNS query & block counts
lquid8 snapshots [--json]    # List saved LAN snapshots
```

---

## License

MIT License — see [LICENSE](LICENSE).
