# Client setup guide

Last updated: 2026-12

This guide covers connecting to your VPN server from various platforms.

> **Part of Linux VPN Manager** - See [README.md](../README.md) for server side documentation.
 
## Project structure

```
linux-vpn-manager/
├── vpn-manager.sh          # Main entry point
├── common.sh               # Shared library
├── wireguard.sh            # WireGuard & AmneziaWG (2.0 / 3.1) install + management
├── awg-decoy.py            # Per-client DNS / QUIC v1 Initial decoy generator
├── shadowsocks.sh          # Shadowsocks install + management
├── openvpn.sh              # OpenVPN install + management
├── xray.sh                 # XRay VLESS+REALITY install + management
├── xhttp.sh                # XRay XHTTP (CDN) install + management
├── xhttp-nginx.sh          # XRay XHTTP+Nginx (decoy website) install + management
├── hysteria2.sh            # Hysteria2 (QUIC/HTTP3) install + management
├── relay.sh                # Pure-DNAT WireGuard entry/exit relay
├── subscriptions.sh        # Per-client auto-updating subscription feeds
└── docs/
    ├── CLIENT_SETUP.md     # This file
    ├── XHTTP_SETUP.md      # XHTTP deployment guide
    └── TROUBLESHOOTING.md
```

## Architecture overview

### Direct VPN connection

```
┌─────────────────────────────────────────────────────────────────────────────┐
│  CLIENT                                                                     │
│  ┌─────────────────┐                                                        │
│  │   WireGuard     │─────────────────────────────────────────────────────▶ │
│  │   or OpenVPN    │              Direct connection                         │
│  │   or SS client  │              (Best performance)                        │
│  └─────────────────┘                                                        │
└─────────────────────────────────────────────────────────────────────────────┘
                                           │
                                           ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│  SERVER                                                                     │
│  ┌─────────────────┐                                                        │
│  │   WireGuard     │───▶ Internet                                          │
│  │   port XXXXX    │                                                        │
│  └─────────────────┘                                                        │
│  ┌─────────────────┐                                                        │
│  │   OpenVPN       │───▶ Internet                                          │
│  │   port 1194     │                                                        │
│  └─────────────────┘                                                        │
│  ┌─────────────────┐                                                        │
│  │   Shadowsocks   │───▶ Internet                                          │
│  │   port YYYYY    │                                                        │
│  └─────────────────┘                                                        │
└─────────────────────────────────────────────────────────────────────────────┘
```

### XRay VLESS+REALITY (for censored networks)

Best obfuscation method as of late 2025. Traffic appears as legitimate HTTPS.

```
┌─────────────────────────────────────────────────────────────────────────────┐
│  CLIENT                                                                      │
│  ┌─────────────────┐                                                        │
│  │   AmneziaVPN    │   TLS-like traffic to browser.yandex.com              │
│  │                 │──────────────────────────────────────────────────────▶│
│  │ VLESS+REALITY   │   Indistinguishable from normal HTTPS                 │
│  └─────────────────┘                                                        │
└─────────────────────────────────────────────────────────────────────────────┘
                                           │
                                           ▼ Looks like HTTPS to DPI
┌─────────────────────────────────────────────────────────────────────────────┐
│  SERVER                                                                      │
│  ┌─────────────────┐                                                        │
│  │   XRay          │───▶ Internet                                          │
│  │   port 443      │                                                        │
│  │   VLESS+REALITY │                                                        │
│  └─────────────────┘                                                        │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## XRay VLESS+REALITY setup

### Why use VLESS+REALITY

- **No domain required** - unlike other TLS-based protocols
- **No certificate** - uses REALITY to mimic real TLS handshake
- **Undetectable** - traffic looks identical to normal HTTPS
- **Fast** - minimal overhead compared to older obfuscation methods

### Server-side: create VLESS+REALITY user

```bash
# Using main menu
sudo ./vpn-manager.sh
# Select: 4) XRay -> 1) Add client

# Or directly
sudo ./xray.sh
# Select: 1) Add client
```

After creating a user, you'll see:
- VLESS URL (for copy/paste) - **Use this to connect**
- QR Code (for future compatibility - not currently supported by AmneziaVPN)
- Configs saved to `/etc/vpn/xray/clients/`

### Client apps for AmneziaWG (2.0 / 3.1) and VLESS+REALITY

| Platform | Download |
|----------|----------|
| Windows | [AmneziaVPN](https://github.com/amnezia-vpn/amnezia-client/releases) (`5.1.1.10+`), [AmneziaWG](https://github.com/amnezia-vpn/amneziawg-windows-client/releases) (`3.1.0+`), or [Throne](https://github.com/throneproj/Throne/releases) (`1.4.7+`) |
| macOS | [AmneziaVPN](https://github.com/amnezia-vpn/amnezia-client/releases) or [AmneziaWG App Store](https://apps.apple.com/app/amneziawg/id6478942365) |
| Linux | [AmneziaVPN](https://github.com/amnezia-vpn/amnezia-client/releases) or native `awg-quick` (`amneziawg-tools` `v3.1+`) |
| Android | [AmneziaVPN](https://play.google.com/store/apps/details?id=org.amnezia.vpn) (`5.1.1.10+`) or [AmneziaWG](https://play.google.com/store/apps/details?id=org.amnezia.awg) (`3.1+`) |
| iOS | [AmneziaVPN](https://apps.apple.com/app/amneziavpn/id1600529900) or [AmneziaWG](https://apps.apple.com/app/amneziawg/id6478942365) |

AmneziaVPN `5.1.1.10+`, standalone AmneziaWG `3.1.0+`, and Throne `1.4.7+` all support server-side AmneziaWG 2.0 and 3.1 natively. Standard WireGuard apps and `v2rayNG` cannot connect to an AmneziaWG 2.0/3.1 server.

### AmneziaVPN client steps

> **Important:** Use the VLESS URL method for VLESS+REALITY in AmneziaVPN.

VLESS URL method (Windows, macOS, Linux, Android, iOS):

1. Copy the VLESS URL from server output:
   ```
   vless://uuid@server:443?encryption=none&security=reality&sni=browser.yandex.com&fp=chrome&pbk=publickey&sid=shortid&flow=xtls-rprx-vision#AmneziaVPN-username
   ```
2. Open AmneziaVPN
3. Click "+" or "Add connection"
4. Select "Add config from clipboard" or paste the URL manually
5. Connect

QR code method:

1. On the server, show the client config: `sudo ./xray.sh` -> Show client config and QR
2. Open AmneziaVPN on the phone
3. Tap "+" -> "Scan QR code"
4. Scan the terminal QR code

### Alternative clients

Other clients that support VLESS+REALITY:

| Platform | Client |
|----------|--------|
| Windows | [Throne](https://github.com/throneproj/Throne/releases), [v2rayN](https://github.com/2dust/v2rayN/releases) |
| macOS | [V2rayU](https://github.com/yanue/V2rayU/releases) |
| Android | [v2rayNG](https://github.com/2dust/v2rayNG/releases) |
| iOS | Shadowrocket (paid), Streisand |

---

## XRay CDN tunnel setup

### Why CDN tunnel

When direct VLESS+REALITY gets blocked (e.g. Russia's TSPU fingerprinting REALITY handshakes), CDN tunneling routes traffic through Cloudflare. The censor sees a normal HTTPS connection to Cloudflare - indistinguishable from browsing any website.

```
┌─────────────────────────────────────────────────────────────────────────────┐
│  CLIENT                                                                      │
│  ┌─────────────────┐                                                        │
│  │   v2rayNG /     │   HTTPS to Cloudflare (normal website traffic)        │
│  │   NekoBox       │──────────────────────────────────────────────────────▶│
│  │ VLESS+gRPC      │   Russia sees: connection to Cloudflare CDN IP       │
│  └─────────────────┘                                                        │
└─────────────────────────────────────────────────────────────────────────────┘
                                          │
                                          ▼ Cloudflare CDN (encrypted tunnel)
┌─────────────────────────────────────────────────────────────────────────────┐
│  SERVER                                                                      │
│  ┌─────────────────┐   ┌─────────────────┐                                │
│  │   cloudflared   │──▶│   XRay gRPC     │───▶ Internet                  │
│  │   (CF tunnel)   │   │   port 10443    │                                │
│  └─────────────────┘   └─────────────────┘                                │
└─────────────────────────────────────────────────────────────────────────────┘
```

### Server-side: create CDN tunnel user

```bash
# Using main menu
sudo ./vpn-manager.sh
# Select: 5) XRay CDN Tunnel -> 1) Add client

# Or directly
sudo ./xhttp.sh
# Select: 1) Add client
```

After creating a user, you'll see:
- VLESS URL (for copy/paste) - **Use this to connect**
- QR Code (for mobile scanning)
- Configs saved to `/etc/vpn/xhttp/clients/`

### Client apps for CDN tunnel

> **AmneziaVPN does NOT work** with the CDN Tunnel (gRPC) setup as of March 2026. It parses the VLESS URL but fails to route traffic. Use one of the clients below instead. AmneziaVPN works fine with the direct VLESS+REALITY setup (section above).

| Platform | Client | Notes |
|----------|--------|-------|
| Android | [v2rayNG](https://github.com/2dust/v2rayNG/releases) | Best gRPC support, recommended |
| Android | [NekoBox](https://github.com/MatsuriDayo/NekoBoxForAndroid/releases) | Alternative, sing-box based |
| Multi-platform | [Hiddify](https://github.com/hiddify/hiddify-app/releases) | Windows/Android/iOS |
| Windows | [v2rayN](https://github.com/2dust/v2rayN/releases) | Desktop client |

> **Note on AmneziaWG:** `v2rayNG` and `NekoBox` do not support AmneziaWG 2.0/3.1. On mobile, use AmneziaVPN or AmneziaWG for AmneziaWG tunnels alongside `v2rayNG` for XHTTP/REALITY/Hysteria2 subscriptions. On desktop (Windows/Linux/macOS), Throne `1.4.7+` supports AmneziaWG 3.1, XHTTP, REALITY, and Hysteria2 in one Auto Selector with automatic priority failover.

### Connecting

1. Copy the VLESS URL from server output:
   ```
   vless://uuid@logs.example.com:443?encryption=none&security=tls&sni=logs.example.com&type=grpc&serviceName=xh&mode=multi&fp=chrome#logs.example.com-username
   ```
2. Open v2rayNG (or other client)
3. Tap "+" > "Import config from clipboard"
4. Connect

### Full deployment guide

See [XHTTP_SETUP.md](XHTTP_SETUP.md) for complete server deployment including Cloudflare setup.

---

## XRay XHTTP+Nginx setup

### Why use XHTTP+Nginx

When both VLESS+REALITY and CDN tunneling fail (e.g. Russia's TSPU blocking Cloudflare tunnel traffic), the XHTTP+Nginx approach provides the strongest camouflage. Nginx serves a real website (with a valid Let's Encrypt certificate) to anyone who visits the domain, while VPN traffic is hidden on a specific path using XHTTP stream-up transport. DPI probes see a legitimate HTTPS website with real content.

```
CLIENT                                     SERVER (port 443)
  v2rayNG          HTTPS to domain    ┌───────────────────────┐
  VLESS+XHTTP  ─────────────────────▶│  Nginx (TLS)          │
  stream-up        DPI sees: normal   │    /  → decoy website │
                   website traffic    │    /path/ → xray      │
                                      │  ┌─────────────────┐  │
                                      │  │ XRay XHTTP      │  │
                                      │  │ (Unix socket)   │──▶ Internet
                                      │  └─────────────────┘  │
                                      └───────────────────────┘
```

### Server-side: create XHTTP+Nginx user

```bash
# Using main menu
sudo ./vpn-manager.sh
# Select: 6) XRay XHTTP+Nginx -> 1) Add client

# Or directly
sudo ./xhttp-nginx.sh
# Select: 1) Add client
```

After creating a user, you will see:
- VLESS URL (for copy/paste)
- QR Code (for mobile scanning)
- Configs saved to `/etc/vpn/xhttp-nginx/clients/`

### Client apps and local proxy security

> **Security note (localhost SOCKS5 leak):** Xray/sing-box clients open a local SOCKS5/HTTP port on `127.0.0.1`. Untrusted apps on the same device can probe that local port to bypass per-app split tunneling and reveal your exit IP unless local inbound authentication is enabled. Use a patched client below and enable local proxy authentication (username + password) in Settings.

| Platform | Client | Local Inbound Auth | Notes |
|----------|--------|--------------------|-------|
| Android | [v2rayNG](https://github.com/2dust/v2rayNG/releases) (`2.3.15+` / `2.4.9+`) | Supported (Settings -> Local proxy username/password + dynamic port) | Best native Xray XHTTP + `vlessenc` + `PolicyGroup` failover support |
| Windows / Linux / macOS | [Throne](https://github.com/throneproj/Throne/releases) (`1.4.7+`) | Supported (Inbound Authorization; use TUN-only with System Proxy off) | Native `VLESS (Xray)` + `Auto Selector` failover + `Bypass Russia` |
| Multi-platform | [Happ](https://github.com/Happ-proxy/happ-desktop/releases) | Supported (Android/iOS/Desktop) | Simple UI, Xray core (closed source) |
| Multi-platform | [Karing](https://github.com/KaringX/karing/releases) | Supported (`Settings -> Mixed`) | Modified sing-box core; verify `vlessenc` + `xmux` on target platform |

Avoid unpatched clients (`NekoBox`, `Hiddify` < auth fix, `Streisand`, `V2Box`, `v2rayN` PC) on devices that also run untrusted apps.

### Connecting

1. Copy the VLESS URL (or per-client subscription URL `https://<domain>/sub/<token>/raw.txt`) from server output:
   ```
   vless://uuid@logs.example.com:443?encryption=mlkem768x25519plus.native.0rtt.KEY&security=tls&sni=logs.example.com&type=xhttp&path=%2Fingest%2Fv2%2F&mode=stream-up&fp=firefox&flow=xtls-rprx-vision&extra=%7B%22xmux%22%3A...%7D#logs.example.com-username
   ```
2. Open `v2rayNG` (Android) or `Throne` (Windows)
3. Add as a Subscription Group (auto-update every 1 hour) and select `PolicyGroup` (v2rayNG) or `Auto Selector` (Throne) for automatic failover across XHTTP, REALITY, and Hysteria2.
4. Connect

Note: `fp=firefox` and `xmux` (`maxConnections: 2`) prevent datacenter-ASN TLS burst throttling on Xray-core clients. Never set `insecure=1` / `allowInsecure=1` (rejected by Xray-core 26.2.6+).

### DNS resilience

Configure multiple remote DoH resolvers (Google, Cloudflare, AdGuard, ControlD, Mullvad, OpenDNS) routed through the proxy so selective ISP blocking of a single DoH provider does not stall resolution.

### Key differences from CDN tunnel

- Traffic goes directly to your server (no Cloudflare middleman)
- Real Let's Encrypt certificate (not self-signed behind CF)
- Decoy website responds to casual visitors and DPI probes
- Uses XHTTP transport (not gRPC) - the modern replacement
- VLESS Encryption provides protocol-level encryption with post-quantum key exchange
- Requires a domain with DNS pointing to your server (A record, not proxied)

---

## WireGuard and AmneziaWG (2.0 / 3.1) setup

### Server-side: create WireGuard or AmneziaWG user

```bash
# Using main menu
sudo ./vpn-manager.sh
# Select: 1) WireGuard / AmneziaWG -> 1) Add client

# Or directly
sudo ./wireguard.sh
# Select: 1) Add client
```

During installation, `wireguard.sh` offers three server modes:
- AmneziaWG 3.1 (recommended) uses the native kernel DKMS module (`awg-quick@awg0`) with randomized `S1-S4` padding, disjoint `H1-H4` header ranges, ChaCha20 `HeaderProtectionKey`, `ContentPaddingAddition`, `RandomTrailers`, `DisableCookies`, and randomized protocol timers. Requires AmneziaVPN `5.1.1.10+`, AmneziaWG `3.1.0+`, or Throne `1.4.7+`.
- AmneziaWG 2.0 uses the native kernel DKMS module with `S1-S4` padding and `H1-H4` ranges for compatibility with 2.0-only clients.
- Stock WireGuard uses the standard Linux kernel module (`wg-quick@wg0`), with optional client-side AmneziaWG 1.5 export (emits neutral `S1=0`, `S2=0`, `H1-H4=1..4` values for AmneziaVPN 5.x compatibility).

> **Important:** AmneziaWG 2.0 and 3.1 configs require matching client support (AmneziaVPN `5.1.1.10+`, AmneziaWG `3.1.0+`, or Throne `1.4.7+`). Standard WireGuard clients cannot connect to an `awg0` server.

### Decoy packet (I1)

AmneziaWG clients can send an unencrypted decoy packet (`I1`) before the handshake so the start of a UDP flow resembles permitted traffic. Each new client gets its own `I1` from `awg-decoy.py` so clients do not share a static fingerprint.

- DNS mode (default) emits a real UDP DNS query (`--mode dns`) with a `<r 2>` random transaction ID on every send.
- QUIC v1 Initial mode (optional) emits a valid RFC 9001 QUIC v1 Initial packet with an unblocked SNI when you set `AWG_DECOY=quic` in `/etc/amnezia/amneziawg/awg-params` or run `awg-decoy.py --mode quic`.
- To override or disable decoys, set `AWG_I1` (and `AWG_I2`-`AWG_I5`), `AWG_DECOY_DOMAIN`, or `AWG_DECOY=none` in `/etc/amnezia/amneziawg/awg-params` (or `/etc/wireguard/awg-params` for stock WireGuard).
- Requires `python3` (standard library only). Without `python3`, client configs are written without `I1`.

### Client configuration

Desktop (Throne 1.4.7+, recommended for automatic failover):
1. Copy the `.conf` file from `/etc/vpn/wireguard/clients/`
2. Import into Throne (`Profiles -> Import`)
3. Place the AmneziaWG 3.1 profile as Tier 1 in an Auto Selector ahead of your XHTTP, REALITY, and Hysteria2 subscription profiles

Mobile and standalone (AmneziaVPN 5.1.1.10+ or AmneziaWG 3.1.0+):
1. Copy the `.conf` file from `/etc/vpn/wireguard/clients/`
2. Import the `.conf` file in AmneziaVPN or AmneziaWG (or scan the terminal QR code for stock WireGuard)
3. Connect

---

## OpenVPN setup

### Server-side: create OpenVPN user

```bash
sudo ./vpn-manager.sh
# Select: 2) OpenVPN -> Add client

# Or directly
sudo ./openvpn.sh
```

### OpenVPN client downloads

| Platform | Download |
|----------|----------|
| Windows | [OpenVPN GUI](https://openvpn.net/community-downloads/) |
| macOS | [Tunnelblick](https://tunnelblick.net/) or OpenVPN Connect |
| Linux | `apt install openvpn` or `dnf install openvpn` |
| Android | [OpenVPN Connect](https://play.google.com/store/apps/details?id=net.openvpn.openvpn) |
| iOS | [OpenVPN Connect](https://apps.apple.com/app/openvpn-connect/id590379981) |

### OpenVPN client configuration

1. Copy `.ovpn` file from `/etc/vpn/openvpn/clients/`
2. Import into OpenVPN client
3. Connect

---

## Shadowsocks setup

### Server-side: get Shadowsocks config

```bash
sudo ./vpn-manager.sh
# Select: 3) Shadowsocks -> Show config & QR

# Or directly
sudo ./shadowsocks.sh
```

### Shadowsocks client downloads

| Platform | Download |
|----------|----------|
| Windows | [Shadowsocks-windows](https://github.com/shadowsocks/shadowsocks-windows/releases) |
| macOS | [ShadowsocksX-NG](https://github.com/shadowsocks/ShadowsocksX-NG/releases) |
| Linux | `apt install shadowsocks-libev` |
| Android | [Shadowsocks](https://play.google.com/store/apps/details?id=com.github.shadowsocks) |
| iOS | Shadowrocket (paid) or Potatso Lite |

### Shadowsocks client configuration

Use the connection details from the server:
- Server: `YOUR_SERVER_IP`
- Port: `8388` (default)
- Password: (shown in config)
- Encryption: `chacha20-ietf-poly1305`

Or scan the QR code / use the SS URL.

---

## Verify connection

```bash
# Check your public IP (should show server's IP)
curl ifconfig.me
```

---

## Troubleshooting

See [TROUBLESHOOTING.md](TROUBLESHOOTING.md) for common issues and solutions.
