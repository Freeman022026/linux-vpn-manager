# Linux VPN manager

One-liner install on stock Linux that deploys a multi-protocol VPN server with menu-driven management.

## What it does

Installs and configures 7 VPN protocols plus relay and subscription helpers:
  - XRay XHTTP+Nginx - Decoy website with hidden VPN tunnel (requires domain)
  - XRay CDN Tunnel - Traffic routed through Cloudflare CDN (requires domain and CF account)
  - XRay VLESS+REALITY - Direct TLS obfuscation (no domain needed)
  - Hysteria2 - QUIC/HTTP3 proxy with TLS and decoy website masquerading
  - WireGuard / AmneziaWG (2.0 & 3.1) - Native kernel VPN with optional server-side obfuscation, header protection, random trailers, and per-client DNS/QUIC decoys
  - OpenVPN - Classic SSL VPN
  - Shadowsocks - Encrypted proxy
  - Relay Bridge (`relay.sh`) - Pure-DNAT WireGuard entry/exit relay (separates ingress IP from egress IP while preserving real client IPs)
  - Subscriptions (`subscriptions.sh`) - Per-client 256-bit token auto-updating feeds aggregating all protocols for client failover (`v2rayNG` PolicyGroup / `Throne` Auto Selector)

Applies server network optimizations automatically:
  - BBR congestion control
  - TCP buffer tuning for throughput
  - IP forwarding and firewall rules
  - sysctl network tuning and MSS clamping

Provides menu-based user management:
  - Add, remove, and list clients
  - Export client configs (files, QR codes, share links)

## Prerequisites

- Root access via `sudo`
- Supported OS: Ubuntu 22.04+, Debian 10+, AlmaLinux/Rocky 9+
- Public IP or port forwarding (static IP or dynamic DNS FQDN)

## Quick start

### One-line install (recommended)

```bash
# Using curl
curl -fsSL https://raw.githubusercontent.com/Freeman022026/linux-vpn-manager/main/install.sh | sudo bash

# Using wget (for minimal systems)
wget -qO- https://raw.githubusercontent.com/Freeman022026/linux-vpn-manager/main/install.sh | sudo bash
```

This downloads all scripts to `/opt/vpn-manager/` and creates the `vpn-manager` command.

### Manual download

```bash
# Download all scripts at once
mkdir -p /opt/vpn-manager && cd /opt/vpn-manager
curl -fsSL https://raw.githubusercontent.com/Freeman022026/linux-vpn-manager/main/{vpn-manager,common,wireguard,openvpn,shadowsocks,xray,xhttp,xhttp-nginx,hysteria2,relay,subscriptions}.sh -O
curl -fsSL https://raw.githubusercontent.com/Freeman022026/linux-vpn-manager/main/awg-decoy.py -O
chmod +x *.sh

# Run the manager
sudo ./vpn-manager.sh
```

Using `wget` (if `curl` is not installed):
```bash
mkdir -p /opt/vpn-manager && cd /opt/vpn-manager
for f in vpn-manager common wireguard openvpn shadowsocks xray xhttp xhttp-nginx hysteria2 relay subscriptions; do
  wget -q "https://raw.githubusercontent.com/Freeman022026/linux-vpn-manager/main/${f}.sh"
done
wget -q "https://raw.githubusercontent.com/Freeman022026/linux-vpn-manager/main/awg-decoy.py"
chmod +x *.sh
sudo ./vpn-manager.sh
```
---

## Overview

| Script | Purpose |
|--------|---------|
| `vpn-manager.sh` | Main entry point - orchestrates all VPN operations
| `common.sh`      | Shared library - logging, OS detection, optimizations 
| `wireguard.sh`   | WireGuard & AmneziaWG (2.0 / 3.1) install + client management
| `awg-decoy.py`   | Per-client DNS / QUIC v1 Initial decoy generator (`I1`)
| `shadowsocks.sh` | Shadowsocks-rust install + management
| `openvpn.sh`     | OpenVPN install + client management
| `xray.sh`        | XRay VLESS+REALITY install + multi-user management
| `xhttp.sh`       | XRay CDN Tunnel (gRPC via Cloudflare) install + multi-user management
| `xhttp-nginx.sh` | XRay XHTTP+Nginx (decoy website) install + multi-user management
| `hysteria2.sh`   | Hysteria2 (QUIC/HTTP3) install + multi-user management
| `relay.sh`       | Pure-DNAT WireGuard entry/exit relay setup
| `subscriptions.sh` | Per-client auto-updating multi-protocol subscription feeds
| `deploy-traffic-monitor.sh` | Optional pmacct + SQLite traffic monitor installer
| `vpn-dashboard.py` | Optional web dashboard for pmacct traffic data
| `install.sh`     | Bootstrap installer for one-line setup

## Features

### Traffic obfuscation

- XRay XHTTP+Nginx
  - Nginx reverse proxy with a Let's Encrypt certificate
  - Decoy website served to casual visitors and DPI probes
  - VPN traffic hidden on a specific path via XHTTP stream-up transport
  - Nginx `grpc_pass` forwards to xray on a Unix socket
  - Compatible with v2rayNG, v2rayN, Throne, and Hiddify

- XRay VLESS+REALITY
  - No domain or TLS certificate required
  - Traffic mimics TLS to a real destination (default: `browser.yandex.com`)
  - Multi-user support with unique shortIds per client for tracking and revocation
  - Generates VLESS share links and QR codes

### Performance optimizations (built-in)

- BBR congestion control
- TCP buffer tuning
- Connection tracking limits
- MSS clamping for MTU issues
- sysctl network tuning

#### Verify applied optimizations

```bash
# Check BBR is active
sysctl net.ipv4.tcp_congestion_control
# Expected: net.ipv4.tcp_congestion_control = bbr

# Check IP forwarding
sysctl net.ipv4.ip_forward
# Expected: net.ipv4.ip_forward = 1

# Check TCP buffers
sysctl net.ipv4.tcp_rmem net.ipv4.tcp_wmem
# Expected: 4096 1048576 16777216

# Check all VPN optimizations at once
cat /etc/sysctl.d/99-vpn-optimizations.conf

# Check MSS clamping rules
iptables -t mangle -L FORWARD -n -v | grep TCPMSS
```

## Supported operating systems

| Distribution | Versions |
|-------------|----------|
| Ubuntu | 20.04, 22.04, 24.04+ |
| Debian | 10, 11, 12+ |
| AlmaLinux | 8, 9+ |
| Rocky Linux | 8, 9+ |

## Usage

### Main menu (`vpn-manager.sh`)

```
╔════════════════════════════════════════════════════════════╗
║          Linux VPN Server Manager                          ║
║  WireGuard • OpenVPN • Shadowsocks • XRay • CDN • Nginx    ║
╚════════════════════════════════════════════════════════════╝

Service Status:

  WireGuard:     Not installed
  OpenVPN:       Not installed
  Shadowsocks:   Not installed
  XRay:          Not installed
  CDN Tunnel:    Not installed
  XHTTP+Nginx:   Not installed
  Hysteria2:     Not installed
  Relay (WG):    Not configured
  Subscriptions: Not configured

Install / Manage:

  1) WireGuard / AmneziaWG - Fast kernel VPN (stock WG, AWG 2.0, AWG 3.1)
  2) OpenVPN        - Classic SSL VPN
  3) Shadowsocks    - Lightweight proxy
  4) XRay           - VLESS+REALITY (direct obfuscation)
  5) XRay CDN Tunnel - gRPC via Cloudflare
  6) XRay XHTTP+Nginx - Decoy website
  7) Hysteria2      - QUIC/HTTP3 proxy

  8) Relay Bridge   - Pure-DNAT WireGuard entry/exit relay
  9) Subscriptions  - Per-client auto-updating multi-protocol feeds

  ...

  13) Apply optimizations (BBR, buffers)
  14) View logs
  15) Update VPN Manager scripts (pull latest from GitHub)
```

Option 15 re-runs `install.sh` from GitHub to refresh `/opt/vpn-manager/*.sh` without touching service configs or client files.

### XRay VLESS+REALITY menu

```bash
# XRay management menu
sudo ./xray.sh

# Options:
# 1) Add client
# 2) List clients  
# 3) Show client config & QR
# 4) Revoke client
# 5) Change port
# 6) Regenerate keys
# 7) Show status
# 8) Restart service
# 9) Uninstall
```

### Individual module usage

Each VPN module auto-detects whether the VPN is installed:
- If not installed, it starts the installation wizard
- If installed, it opens the management menu

## Default ports

| Service | Port | Protocol | Notes |
|---------|------|----------|-------|
| WireGuard | 51820 | UDP | |
| OpenVPN | 1194 | UDP | |
| Shadowsocks | 8388 | TCP+UDP | |
| XRay VLESS+REALITY | 48721 | TCP | Russian TSPU blocks `:443`; high port bypasses ~80% of DPI. Override at install prompt if needed. |
| XRay XHTTP+Nginx | 80, 443 | TCP | Hardcoded - Let's Encrypt requires :80 for ACME and :443 for the decoy site. |
| Hysteria2 | 44445 | UDP | High UDP port; reuses Let's Encrypt TLS cert and masquerades decoy site. |
| XRay CDN Tunnel | 10443 (local) | TCP | Local listen port behind cloudflared; the public side is :443 on Cloudflare. |

REALITY and XHTTP+Nginx are designed to coexist on the same host - REALITY on 48721, XHTTP+Nginx on 443. If you reconfigure REALITY to 443, XHTTP+Nginx install will block on the port-conflict pre-flight; move REALITY to a high port first via menu option `Change port`.

## Client setup

See [docs/CLIENT_SETUP.md](docs/CLIENT_SETUP.md) for:
- QR code scanning for WireGuard
- Importing `.conf` files
- Shadowsocks configuration
- OpenVPN `.ovpn` import
- XRay VLESS+REALITY with AmneziaVPN

## Troubleshooting

See [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) for common issues:
- Connection timeouts
- DNS resolution failures
- Permission errors
- Service startup issues

### When to use which protocol

Direct VLESS+REALITY (xray.sh) is faster and simpler - no domain needed, no CDN config, full line speed. Use it when it works.

CDN Tunnel (xhttp.sh) routes through Cloudflare so censors only see a connection to Cloudflare's IP. Requires a domain on Cloudflare. Adds 30-80ms latency from CDN routing. Use it when REALITY gets blocked (e.g. Russia's TSPU fingerprinting REALITY handshakes in 2026).

Both can run simultaneously on the same server - different services, different ports, different clients.

## License

MIT License - See LICENSE file for details.

## Credits

- **WireGuard installer** based on [wireguard-install](https://github.com/angristan/wireguard-install) by angristan

## Contributing

1. Fork the repository
2. Create a feature branch
3. Test on multiple distributions
4. Submit a pull request

---

