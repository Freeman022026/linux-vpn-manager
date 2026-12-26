#!/bin/bash
#
# Relay Bridge - Pure-DNAT WireGuard Entry/Exit Relay
#
# Separates ingress (public VPS) from egress (home/backend VPN server) without
# NAT masquerading, preserving real client source IPs and requiring zero
# inbound port forwards on the backend router.
#
# Topology:
#   Client -> Entry VPS (wgrelay 10.21.0.1/30, pure nftables DNAT + MSS clamp)
#          -> WireGuard tunnel (UDP 51820, outbound from Exit Server)
#          -> Exit Server (wgrelay 10.21.0.2/30, Table=off + policy routing table 210 + connmark 0x210)
#

set -e
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/common.sh" || { echo "ERROR: common.sh not found"; exit 1; }

RELAY_IFACE="wgrelay"
RELAY_CONF="/etc/wireguard/${RELAY_IFACE}.conf"
RELAY_PARAMS="/etc/vpn/relay/params"
POLICY_SCRIPT="/usr/local/sbin/wgrelay-policy.sh"
NFT_CONF="/etc/nftables.conf"

DEFAULT_RELAY_PORT=51820
DEFAULT_ENTRY_IP="10.21.0.1"
DEFAULT_EXIT_IP="10.21.0.2"
DEFAULT_TCP_PORTS="443, 48721"
DEFAULT_UDP_PORTS="49665, 44445"

install_relay_deps() {
    local pkgs=(wireguard-tools nftables iproute2)
    log_info "Installing relay dependencies (wireguard-tools, nftables)..."
    case ${PKG_MANAGER} in
        apt-get) apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y "${pkgs[@]}" ;;
        dnf) dnf install -y "${pkgs[@]}" ;;
    esac
}

normalize_port_list() {
    # Accept comma or space separated ports; output nftables set list "443, 48721"
    echo "$1" | tr ',' ' ' | xargs -n1 | grep -E '^[0-9]+$' | sort -nu | paste -sd ',' - | sed 's/,/, /g'
}

write_entry_nftables() {
    local wan_if="$1"
    local relay_port="$2"
    local exit_ip="$3"
    local tcp_ports="$4"
    local udp_ports="$5"
    local ssh_port="${6:-22}"

    local tcp_fwd="" tcp_dnat="" udp_fwd="" udp_dnat=""
    if [[ -n "${tcp_ports}" ]]; then
        tcp_fwd="        iifname \"${wan_if}\" oifname \"${RELAY_IFACE}\" tcp dport { ${tcp_ports} } counter accept"
        tcp_dnat="        iifname \"${wan_if}\" tcp dport { ${tcp_ports} } counter dnat to ${exit_ip}"
    fi
    if [[ -n "${udp_ports}" ]]; then
        udp_fwd="        iifname \"${wan_if}\" oifname \"${RELAY_IFACE}\" udp dport { ${udp_ports} } counter accept"
        udp_dnat="        iifname \"${wan_if}\" udp dport { ${udp_ports} } counter dnat to ${exit_ip}"
    fi

    local tmp_nft
    tmp_nft=$(mktemp)
    cat > "${tmp_nft}" << EOF
#!/usr/sbin/nft -f
flush ruleset
table inet filter {
    chain input {
        type filter hook input priority filter; policy drop;
        iif "lo" accept
        ct state established,related accept
        ct state invalid drop
        icmp type { echo-request, destination-unreachable, time-exceeded } limit rate 10/second accept
        icmpv6 type { echo-request, nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, destination-unreachable, time-exceeded } limit rate 10/second accept
        tcp dport ${ssh_port} accept
        udp dport ${relay_port} accept
        iifname "${RELAY_IFACE}" accept
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
        ct state established,related accept
        ct state invalid drop
        oifname "${RELAY_IFACE}" tcp flags syn tcp option maxseg size set rt mtu
        iifname "${RELAY_IFACE}" tcp flags syn tcp option maxseg size set rt mtu
${tcp_fwd}
${udp_fwd}
    }
    chain output {
        type filter hook output priority filter; policy accept;
    }
}
table ip nat {
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
${tcp_dnat}
${udp_dnat}
    }
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
    }
}
EOF

    if ! nft -c -f "${tmp_nft}"; then
        rm -f "${tmp_nft}"
        log_error "nftables syntax check failed; aborting without touching live rules"
        return 1
    fi

    cp "${NFT_CONF}" "${NFT_CONF}.bak-$(date +%Y%m%d%H%M%S)" 2>/dev/null || true
    mv "${tmp_nft}" "${NFT_CONF}"
    chmod 600 "${NFT_CONF}"
    nft -f "${NFT_CONF}"
    systemctl enable nftables >/dev/null 2>&1 || true
    log_success "Applied pure-DNAT nftables ruleset (${NFT_CONF})"
}

configure_entry() {
    check_root
    check_os
    get_server_nic
    install_relay_deps
    apply_kernel_optimizations

    mkdir -p /etc/wireguard /etc/vpn/relay
    chmod 700 /etc/vpn/relay

    echo ""
    echo -e "${GREEN}=== Relay Bridge: Entry VPS Setup ===${NC}"
    echo ""
    read -rp "WAN interface [${SERVER_NIC}]: " wan_if
    wan_if=${wan_if:-${SERVER_NIC}}
    read -rp "WireGuard relay UDP port [${DEFAULT_RELAY_PORT}]: " relay_port
    relay_port=${relay_port:-${DEFAULT_RELAY_PORT}}
    read -rp "SSH port to keep open [22]: " ssh_port
    ssh_port=${ssh_port:-22}
    read -rp "Forwarded TCP ports [${DEFAULT_TCP_PORTS}]: " tcp_in
    tcp_ports=$(normalize_port_list "${tcp_in:-${DEFAULT_TCP_PORTS}}")
    read -rp "Forwarded UDP ports [${DEFAULT_UDP_PORTS}]: " udp_in
    udp_ports=$(normalize_port_list "${udp_in:-${DEFAULT_UDP_PORTS}}")

    local entry_priv entry_pub exit_pub
    entry_priv=$(wg genkey)
    entry_pub=$(echo "${entry_priv}" | wg pubkey)

    echo ""
    echo -e "Entry VPS public key: ${CYAN}${entry_pub}${NC}"
    echo -e "Paste the Exit Server's wgrelay public key (or press Enter to fill later):"
    read -rp "Exit public key: " exit_pub

    cat > "${RELAY_CONF}" << EOF
[Interface]
Address = ${DEFAULT_ENTRY_IP}/30
ListenPort = ${relay_port}
MTU = 1420
PrivateKey = ${entry_priv}

[Peer]
PublicKey = ${exit_pub:-REPLACE_WITH_EXIT_PUBLIC_KEY}
AllowedIPs = ${DEFAULT_EXIT_IP}/32
EOF
    chmod 600 "${RELAY_CONF}"

    cat > "${RELAY_PARAMS}" << EOF
RELAY_ROLE='entry'
WAN_IF='${wan_if}'
RELAY_PORT=${relay_port}
SSH_PORT=${ssh_port}
ENTRY_IP='${DEFAULT_ENTRY_IP}'
EXIT_IP='${DEFAULT_EXIT_IP}'
TCP_PORTS='${tcp_ports}'
UDP_PORTS='${udp_ports}'
ENTRY_PUB='${entry_pub}'
EOF
    chmod 600 "${RELAY_PARAMS}"

    write_entry_nftables "${wan_if}" "${relay_port}" "${DEFAULT_EXIT_IP}" "${tcp_ports}" "${udp_ports}" "${ssh_port}"

    if [[ -n "${exit_pub}" ]]; then
        systemctl enable "wg-quick@${RELAY_IFACE}"
        systemctl restart "wg-quick@${RELAY_IFACE}"
        log_success "Entry relay started on ${wan_if} (WG UDP/${relay_port})"
    else
        log_warning "Replace REPLACE_WITH_EXIT_PUBLIC_KEY in ${RELAY_CONF}, then run: systemctl enable --now wg-quick@${RELAY_IFACE}"
    fi
}

write_exit_policy_script() {
    local entry_ip="$1"
    local exit_ip="$2"

    cat > "${POLICY_SCRIPT}" << EOF
#!/bin/sh
set -e
case "\$1" in
    up)
        sysctl -qw net.ipv4.conf.${RELAY_IFACE}.rp_filter=2
        ip route replace default via ${entry_ip} dev ${RELAY_IFACE} table 210
        ip rule del from ${exit_ip} lookup 210 priority 209 2>/dev/null || true
        ip rule add from ${exit_ip} lookup 210 priority 209
        ip rule del fwmark 0x210 lookup 210 priority 210 2>/dev/null || true
        ip rule add fwmark 0x210 lookup 210 priority 210
        nft -f - <<'NFT'
table ip wgrelay_rt {}
flush table ip wgrelay_rt
table ip wgrelay_rt {
    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;
        iifname "${RELAY_IFACE}" ip daddr ${exit_ip} counter ct mark set 0x210
    }
    chain output {
        type route hook output priority mangle; policy accept;
        ct mark 0x210 counter meta mark set 0x210
    }
}
NFT
        ;;
    down)
        ip rule del from ${exit_ip} lookup 210 priority 209 2>/dev/null || true
        ip rule del fwmark 0x210 lookup 210 priority 210 2>/dev/null || true
        ip route flush table 210 2>/dev/null || true
        nft delete table ip wgrelay_rt 2>/dev/null || true
        ;;
    *)
        echo "Usage: \$0 {up|down}" >&2
        exit 1
        ;;
esac
EOF
    chmod 755 "${POLICY_SCRIPT}"
}

configure_exit() {
    check_root
    check_os
    install_relay_deps

    mkdir -p /etc/wireguard /etc/vpn/relay
    chmod 700 /etc/vpn/relay

    echo ""
    echo -e "${GREEN}=== Relay Bridge: Exit Server Setup ===${NC}"
    echo ""
    read -rp "Entry VPS public IP or FQDN: " entry_host
    [[ -z "${entry_host}" ]] && { log_error "Entry VPS address required"; return 1; }
    read -rp "Entry VPS WireGuard port [${DEFAULT_RELAY_PORT}]: " relay_port
    relay_port=${relay_port:-${DEFAULT_RELAY_PORT}}
    read -rp "Entry VPS wgrelay public key: " entry_pub
    [[ -z "${entry_pub}" ]] && { log_error "Entry public key required"; return 1; }

    local exit_priv exit_pub
    exit_priv=$(wg genkey)
    exit_pub=$(echo "${exit_priv}" | wg pubkey)

    write_exit_policy_script "${DEFAULT_ENTRY_IP}" "${DEFAULT_EXIT_IP}"

    # Prevent systemd-networkd restarts (e.g. unattended-upgrades) from flushing
    # foreign ip rules (209/210) and route table 210 on Ubuntu/Debian.
    if [[ -d /etc/systemd ]]; then
        mkdir -p /etc/systemd/networkd.conf.d
        cat > /etc/systemd/networkd.conf.d/10-wgrelay-keep-rules.conf << 'NETD'
[Network]
ManageForeignRoutingPolicyRules=no
ManageForeignRoutes=no
NETD
    fi

    cat > "${RELAY_CONF}" << EOF
[Interface]
Address = ${DEFAULT_EXIT_IP}/30
MTU = 1420
Table = off
PrivateKey = ${exit_priv}
PostUp = ${POLICY_SCRIPT} up
PostDown = ${POLICY_SCRIPT} down

[Peer]
PublicKey = ${entry_pub}
Endpoint = ${entry_host}:${relay_port}
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
EOF
    chmod 600 "${RELAY_CONF}"

    cat > "${RELAY_PARAMS}" << EOF
RELAY_ROLE='exit'
ENTRY_HOST='${entry_host}'
RELAY_PORT=${relay_port}
ENTRY_IP='${DEFAULT_ENTRY_IP}'
EXIT_IP='${DEFAULT_EXIT_IP}'
EXIT_PUB='${exit_pub}'
EOF
    chmod 600 "${RELAY_PARAMS}"

    systemctl enable "wg-quick@${RELAY_IFACE}"
    systemctl restart "wg-quick@${RELAY_IFACE}"

    echo ""
    log_success "Exit relay active (Table=off + connmark 0x210 policy routing)"
    echo -e "Exit Server public key (add to Entry VPS ${RELAY_CONF}): ${CYAN}${exit_pub}${NC}"
}

edit_entry_ports() {
    [[ ! -f "${RELAY_PARAMS}" ]] && { log_error "Relay params not found (${RELAY_PARAMS})"; return 1; }
    source "${RELAY_PARAMS}"
    [[ "${RELAY_ROLE:-}" != "entry" ]] && { log_error "Port forwarding is managed on the Entry VPS role"; return 1; }

    echo ""
    echo -e "Current TCP ports: ${CYAN}${TCP_PORTS}${NC}"
    echo -e "Current UDP ports: ${CYAN}${UDP_PORTS}${NC}"
    read -rp "New TCP ports [${TCP_PORTS}]: " tcp_in
    read -rp "New UDP ports [${UDP_PORTS}]: " udp_in
    TCP_PORTS=$(normalize_port_list "${tcp_in:-${TCP_PORTS}}")
    UDP_PORTS=$(normalize_port_list "${udp_in:-${UDP_PORTS}}")

    write_entry_nftables "${WAN_IF}" "${RELAY_PORT}" "${EXIT_IP}" "${TCP_PORTS}" "${UDP_PORTS}" "${SSH_PORT:-22}"
    sed -i "s|^TCP_PORTS=.*|TCP_PORTS='${TCP_PORTS}'|" "${RELAY_PARAMS}"
    sed -i "s|^UDP_PORTS=.*|UDP_PORTS='${UDP_PORTS}'|" "${RELAY_PARAMS}"
}

show_status() {
    echo ""
    echo -e "${GREEN}=== Relay Bridge Status ===${NC}"
    echo ""
    systemctl status "wg-quick@${RELAY_IFACE}" --no-pager 2>/dev/null | head -10 || echo "  Service not running"
    echo ""
    wg show "${RELAY_IFACE}" 2>/dev/null || echo "  Interface ${RELAY_IFACE} down"
    echo ""
    if [[ -f "${RELAY_PARAMS}" ]]; then
        source "${RELAY_PARAMS}"
        echo -e "Role: ${CYAN}${RELAY_ROLE:-unknown}${NC}"
        if [[ "${RELAY_ROLE:-}" == "entry" ]]; then
            nft list table ip nat 2>/dev/null || true
        else
            ip rule show | grep -E '209:|210:' || true
            nft list table ip wgrelay_rt 2>/dev/null || true
        fi
    fi
}

uninstall_relay() {
    log_warning "This will stop and remove ${RELAY_IFACE} configuration!"
    confirm_action "Continue?" || return
    systemctl stop "wg-quick@${RELAY_IFACE}" 2>/dev/null || true
    systemctl disable "wg-quick@${RELAY_IFACE}" 2>/dev/null || true
    [[ -x "${POLICY_SCRIPT}" ]] && "${POLICY_SCRIPT}" down 2>/dev/null || true
    rm -f "${RELAY_CONF}" "${POLICY_SCRIPT}"
    rm -rf /etc/vpn/relay
    log_success "Relay configuration removed (verify ${NFT_CONF} manually on Entry VPS)"
}

main_menu() {
    check_root
    check_os

    while true; do
        echo ""
        echo -e "${GREEN}╔════════════════════════════════════════╗${NC}"
        echo -e "${GREEN}║     Relay Bridge (Pure-DNAT WG)        ║${NC}"
        echo -e "${GREEN}╚════════════════════════════════════════╝${NC}"
        echo ""
        if service_is_active "wg-quick@${RELAY_IFACE}"; then
            echo -e "  Status: ${GREEN}Running (${RELAY_IFACE})${NC}"
        else
            echo -e "  Status: ${YELLOW}Stopped / Not configured${NC}"
        fi
        echo ""
        echo "  1) Configure Entry VPS (public relay frontend)"
        echo "  2) Configure Exit Server (home/backend VPN host)"
        echo "  3) Edit forwarded TCP/UDP ports (Entry VPS)"
        echo "  4) Show relay status & counters"
        echo "  5) Restart wg-quick@${RELAY_IFACE}"
        echo "  6) Uninstall relay"
        echo "  0) Exit"
        echo ""
        read -rp "Select: " choice
        case ${choice} in
            1) configure_entry ;;
            2) configure_exit ;;
            3) edit_entry_ports ;;
            4) show_status ;;
            5) systemctl restart "wg-quick@${RELAY_IFACE}" && log_success "Restarted ${RELAY_IFACE}" ;;
            6) uninstall_relay ;;
            0) exit 0 ;;
        esac
    done
}

case "${1:-}" in
    status) check_root; show_status ;;
    *) main_menu ;;
esac
