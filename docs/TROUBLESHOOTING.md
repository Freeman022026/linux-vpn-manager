# Troubleshooting guide

Last updated: 2026-12

> **Part of Linux VPN Manager** - See [README.md](../README.md) for full documentation.

## Project structure

```
linux-vpn-manager/
├── vpn-manager.sh          # Main entry point
├── common.sh               # Shared library
├── wireguard.sh            # WireGuard install + management
├── shadowsocks.sh          # Shadowsocks install + management
├── openvpn.sh              # OpenVPN install + management
├── xray.sh                 # XRay VLESS+REALITY install + management
└── docs/
    ├── CLIENT_SETUP.md
    └── TROUBLESHOOTING.md  # This file
```

## Quick diagnostics

### Unified status check

```bash
# Check all services at once
sudo ./vpn-manager.sh
# Main menu shows status of all VPN services

# Or check individual VPNs
sudo ./wireguard.sh      # Shows WireGuard status
sudo ./shadowsocks.sh    # Shows Shadowsocks status
sudo ./openvpn.sh        # Shows OpenVPN status
sudo ./xray.sh           # Shows XRay status
```

### Individual service status

```bash
# AmneziaWG / WireGuard
systemctl status awg-quick@awg0 || systemctl status wg-quick@wg0
awg show 2>/dev/null || wg show

# OpenVPN
systemctl status openvpn-server@server

# Shadowsocks
systemctl status shadowsocks

# XRay
systemctl status xray
```

### Check listening ports

```bash
# All VPN ports
ss -tulnp | grep -E '48721|443|80|1194|8388|51820'

# Expected (default ports as of 2026-04):
# 48721 - XRay VLESS+REALITY (high port, anti-TSPU default)
# 80    - XRay XHTTP+Nginx (Let's Encrypt ACME)
# 443   - XRay XHTTP+Nginx (decoy site + grpc_pass to xray socket)
# 1194  - OpenVPN
# 8388  - Shadowsocks
# 51820 - WireGuard (UDP)

# REALITY and XHTTP+Nginx are designed to coexist on the same host:
# REALITY:48721 + Nginx:443 with xray-xhttp-nginx behind a Unix socket.
```

### View logs

```bash
# Real-time logs
journalctl -u wg-quick@wg0 -f
journalctl -u openvpn-server@server -f
journalctl -u shadowsocks -f
journalctl -u xray -f

# Last 50 lines
journalctl -u SERVICE_NAME -n 50
```

---

## Common problems
# Check your public IP (should show server's IP)
```bash
curl ifconfig.me
```

### IP forwarding issues (most common)

If client connects but has no internet access:

```bash
# Check if IP forwarding is enabled
sysctl net.ipv4.ip_forward
sysctl net.ipv6.conf.all.forwarding

# Should show: = 1
# If = 0, enable it:
sysctl -w net.ipv4.ip_forward=1
sysctl -w net.ipv6.conf.all.forwarding=1

# Make permanent
echo "net.ipv4.ip_forward = 1" >> /etc/sysctl.conf
echo "net.ipv6.conf.all.forwarding = 1" >> /etc/sysctl.conf
sysctl -p
```

### NAT and iptables issues

```bash
# Check NAT rules exist
iptables -t nat -L POSTROUTING -n -v | grep MASQUERADE

# If missing, add manually:
iptables -t nat -A POSTROUTING -o ens18 -j MASQUERADE  # Replace ens18 with your interface

# Check FORWARD chain
iptables -L FORWARD -n -v

# Save rules
netfilter-persistent save
```

### Connection issues

| Problem | Cause | Solution |
|---------|-------|----------|
| Connection refused | Service not running | `systemctl start SERVICE_NAME` |
| Connection timeout | Firewall blocking | Open required ports (see Firewall section) |
| Handshake failed | Wrong credentials | Regenerate user config |
| DNS not working | DNS leak/misconfiguration | Check DNS settings in client config |
| **Connected but no internet** | **IP forwarding disabled** | **See IP Forwarding section above** |

---

## XRay VLESS+REALITY troubleshooting

| Problem | Cause | Solution |
|---------|-------|----------|
| Connection timeout | Port blocked | Check firewall and cloud provider rules |
| VLESS URL not working | Incorrect format | Regenerate client config, ensure no URL encoding issues |
| QR code won't scan | Terminal encoding | Try copy/paste VLESS URL instead |
| Client connects but no traffic | Wrong shortId | Verify shortId matches between client and server |
| Reality handshake failed | SNI blocked | Try different SNI target site |
| UUID rejected | Client revoked | Check if client exists in server config |
| Install aborts with "Key extraction failed" | xray binary newer than your scripts (label format change) | Run `vpn-manager` -> option 15 "Update VPN Manager scripts" to refresh from GitHub. Existing client keys remain unchanged. |
| Install aborts with "Port N is already in use by xray/nginx" | Another protocol owns the chosen port | If REALITY default 48721 conflicts, pick a different port. If you want REALITY on 443 while XHTTP+Nginx is there, move REALITY to 48721 (`vpn-manager` -> VLESS+REALITY -> Change port) or uninstall XHTTP+Nginx first. |
| TSPU drops handshakes from Russia despite working setup | DPI fingerprinting REALITY on common ports | Confirm port is high (48721 by default) and SNI is unblocked; try `fp=firefox` and optional client-side `fragment` outbound for REALITY (never enable `fragment` on XHTTP). If still failing, switch to XHTTP+Nginx or Hysteria2, or layer client-side Zapret2 scoped to the server port. |
| TCP:443 connects then stalls for 5-10 min on datacenter VPS | Behavioral TLS burst + Chrome 133 JA4 freeze (Xray-core < 26.11.9) | Use `fp=firefox` (or upgrade client Xray-core >= 26.11.9) and enforce `xmux` (`maxConnections: 2`, `hMaxRequestTimes: "600-900"`, `hMaxReusableSecs: "1800-3000"`). |
| Hysteria2 connects nowhere on UDP | ISP throttling QUIC or missing UDP DNAT on relay | Confirm UDP port (default `44445`) is allowed on server and forwarded on relay; check `journalctl -u hysteria2 -n 30`. Keep XHTTP+Nginx TCP:443 as primary failover. |

### Verify XRay configuration

```bash
# Check XRay service
systemctl status xray

# Check XRay config syntax
xray -test -config /usr/local/etc/xray/config.json

# View active clients
ls /etc/vpn/xray/clients/

# Check XRay listening
ss -tlnp | grep xray
```

### XRay client debug

In AmneziaVPN:
1. Enable logging in settings
2. Check connection log for specific errors
3. Verify all parameters match:
   - UUID
   - Public Key (pbk)
   - Short ID (sid)
   - SNI (sni)
   - Fingerprint (fp)

### Common XRay errors

**"context deadline exceeded"**
- Server unreachable or port blocked
- Check: `telnet SERVER_IP 443`

**"failed to dial to server"**
- Wrong server address or port
- Firewall blocking connection

**"unknown short ID"**
- Client's shortId not in server's shortIds array
- Regenerate client config or rebuild server config

---

## WireGuard and AmneziaWG troubleshooting

| Problem | Cause | Solution |
|---------|-------|----------|
| Handshake timeout | Wrong endpoint | Verify `Endpoint` in client config |
| Handshake timeout | Firewall blocking UDP | Open port (check `/etc/wireguard/params` for port) |
| No internet after connect | IP forwarding disabled | Enable IP forwarding (see above) |
| No internet after connect | NAT rules missing | Check iptables MASQUERADE rules |
| MTU issues | Packet fragmentation | Lower MTU to 1280-1420 |
| AmneziaWG QR fails | Config too large | Use file import instead of QR |

---

## OpenVPN troubleshooting

| Problem | Cause | Solution |
|---------|-------|----------|
| TLS handshake failed | Certificate mismatch | Regenerate client config |
| AUTH_FAILED | Wrong credentials | Check username/password |
| TAP adapter missing | Driver not installed | Reinstall OpenVPN/TAP driver |
| Cannot allocate TUN | TUN device busy | Restart OpenVPN or reboot |

---

## Shadowsocks troubleshooting

| Problem | Cause | Solution |
|---------|-------|----------|
| Connection closed | Wrong password/cipher | Verify config matches server |
| Bad decrypt | Cipher mismatch | Use same cipher on both sides |
| Timeout | Port blocked | Try different port |

---

## Firewall configuration

### Ubuntu and Debian firewall (UFW)

```bash
# WireGuard
ufw allow 51820/udp

# OpenVPN
ufw allow 1194/udp

# Shadowsocks
ufw allow 8388/tcp

# XRay VLESS+REALITY (default 48721)
ufw allow 48721/tcp

# XRay XHTTP+Nginx (Let's Encrypt + decoy site)
ufw allow 80/tcp
ufw allow 443/tcp

# Verify
ufw status
```

### AlmaLinux/Rocky/CentOS (firewalld)

```bash
# WireGuard
firewall-cmd --permanent --add-port=51820/udp

# OpenVPN
firewall-cmd --permanent --add-port=1194/udp

# Shadowsocks
firewall-cmd --permanent --add-port=8388/tcp

# XRay VLESS+REALITY (default 48721)
firewall-cmd --permanent --add-port=48721/tcp

# XRay XHTTP+Nginx
firewall-cmd --permanent --add-port=80/tcp
firewall-cmd --permanent --add-port=443/tcp

# Apply
firewall-cmd --reload
```

### iptables (Manual)

```bash
# WireGuard
iptables -A INPUT -p udp --dport 51820 -j ACCEPT

# OpenVPN
iptables -A INPUT -p udp --dport 1194 -j ACCEPT

# Shadowsocks
iptables -A INPUT -p tcp --dport 8388 -j ACCEPT

# XRay VLESS+REALITY (default 48721)
iptables -A INPUT -p tcp --dport 48721 -j ACCEPT

# XRay XHTTP+Nginx
iptables -A INPUT -p tcp --dport 80 -j ACCEPT
iptables -A INPUT -p tcp --dport 443 -j ACCEPT

# Save
iptables-save > /etc/iptables/rules.v4
```

### Cloud provider firewalls

Don't forget to configure firewall rules in your cloud provider's console:

| Provider | Location |
|----------|----------|
| AWS | Security Groups -> Inbound Rules |
| Azure | Network Security Groups |
| Google Cloud | VPC Firewall Rules |
| DigitalOcean | Networking -> Firewalls |
| Vultr | Firewall |
| Linode | Firewalls |

---

## Verify connection is working

### From client

```bash
# Check public IP (should show server's IP)
curl ifconfig.me
curl ip.me
curl ipinfo.io/ip

# Test specific connection
curl -v https://www.google.com
```

### WireGuard handshake check

```bash
# On client
wg show

# Look for:
# latest handshake: X seconds ago
# If > 2 minutes, connection may be dead
```

---

## Performance issues

### Slow speeds

1. **Enable BBR congestion control**
   ```bash
   sudo ./vpn-manager.sh
   # Select "Apply system optimizations"
   ```

2. **Check server load**
   ```bash
   htop
   iftop
   ```

3. **Test raw bandwidth**
   ```bash
   # Install iperf3 on both ends
   # Server: iperf3 -s
   # Client: iperf3 -c SERVER_IP
   ```

### High latency

1. Choose server closer to your location
2. Try different VPN protocols (WireGuard is usually fastest)
3. Reduce MTU if experiencing fragmentation

---

## Reset and reinstall

### Reset single component

```bash
# Use individual script
sudo ./xray.sh
# Select "Uninstall" then run install again
```

### Complete reset

```bash
# Stop everything
systemctl stop wg-quick@wg0 openvpn-server@server shadowsocks xray

# Remove configs (CAUTION: deletes all user configs!)
rm -rf /etc/wireguard /etc/openvpn /etc/shadowsocks
rm -rf /etc/vpn  # Client configs
rm -rf /usr/local/etc/xray  # XRay config

# Reinstall using vpn-manager.sh
sudo ./vpn-manager.sh
```
---
### Debug mode

```bash
# WireGuard verbose
wg show all dump

# Check IP forwarding and NAT
sysctl net.ipv4.ip_forward
iptables -t nat -L POSTROUTING -n -v
iptables -L FORWARD -n -v

# XRay config test
xray -test -config /usr/local/etc/xray/config.json

# XRay verbose logging (edit config.json)
# Change "loglevel": "warning" to "loglevel": "debug"
systemctl restart xray
journalctl -u xray -f
```
