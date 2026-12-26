#!/bin/bash
#
# WireGuard / AmneziaWG (2.0 & 3.1) VPN - Install & Manage
#
# Based on wireguard-install by angristan
# https://github.com/angristan/wireguard-install
# Extended with native server-side AmneziaWG 2.0/3.1 support for Linux VPN Manager
#

set -e
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
source "${SCRIPT_DIR}/common.sh" || { echo "ERROR: common.sh not found"; exit 1; }

AWG_DIR="/etc/amnezia/amneziawg"
AWG_PARAMS="${AWG_DIR}/params"
WG_DIR="/etc/wireguard"
WG_PARAMS="${WG_DIR}/params"
CLIENT_DIR="/etc/vpn/wireguard/clients"

# Active runtime variables (populated by detect_backend / load_params)
ACTIVE_PARAMS=""
ACTIVE_DIR=""
WG_BACKEND="wireguard"
AWG_VERSION=""
WG_CMD="wg"
WG_QUICK="wg-quick"
WG_SVC_PREFIX="wg-quick"

# ============================================================================
# BACKEND DETECTION
# ============================================================================

detect_backend() {
    if [[ -f "${AWG_PARAMS}" ]]; then
        ACTIVE_PARAMS="${AWG_PARAMS}"
        ACTIVE_DIR="${AWG_DIR}"
        WG_BACKEND="amneziawg"
        WG_CMD="awg"
        WG_QUICK="awg-quick"
        WG_SVC_PREFIX="awg-quick"
        return 0
    elif [[ -f "${WG_PARAMS}" ]]; then
        ACTIVE_PARAMS="${WG_PARAMS}"
        ACTIVE_DIR="${WG_DIR}"
        WG_BACKEND="wireguard"
        WG_CMD="wg"
        WG_QUICK="wg-quick"
        WG_SVC_PREFIX="wg-quick"
        return 0
    fi
    ACTIVE_PARAMS=""
    return 1
}

load_params() {
    detect_backend || { log_error "WireGuard / AmneziaWG is not installed"; exit 1; }
    # shellcheck source=/dev/null
    source "${ACTIVE_PARAMS}"
    if [[ "${WG_BACKEND:-wireguard}" == "amneziawg" ]]; then
        ACTIVE_DIR="${AWG_DIR}"
        WG_CMD="awg"
        WG_QUICK="awg-quick"
        WG_SVC_PREFIX="awg-quick"
    else
        ACTIVE_DIR="${WG_DIR}"
        WG_CMD="wg"
        WG_QUICK="wg-quick"
        WG_SVC_PREFIX="wg-quick"
    fi
}

# ============================================================================
# INSTALLATION FUNCTIONS
# ============================================================================

install_wireguard_pkg() {
    log_info "Installing stock WireGuard..."
    case ${PKG_MANAGER} in
        apt-get) DEBIAN_FRONTEND=noninteractive apt-get install -y wireguard wireguard-tools qrencode ;;
        dnf) dnf install -y wireguard-tools qrencode; modprobe wireguard 2>/dev/null || true ;;
    esac
    log_success "WireGuard installed"
}

install_amneziawg_pkg() {
    log_info "Installing AmneziaWG kernel module (DKMS) and tools..."
    local krel
    krel="$(uname -r)"
    case ${PKG_MANAGER} in
        apt-get)
            DEBIAN_FRONTEND=noninteractive apt-get update -qq
            DEBIAN_FRONTEND=noninteractive apt-get install -y \
                "linux-headers-${krel}" dkms build-essential qrencode python3 curl gnupg
            if [[ "${OS}" == "ubuntu" ]]; then
                DEBIAN_FRONTEND=noninteractive apt-get install -y software-properties-common
                add-apt-repository -y ppa:amnezia/ppa
            else
                install -d -m 755 /etc/apt/keyrings
                curl -fsSL "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x57290828" \
                    | gpg --dearmor -o /etc/apt/keyrings/amnezia.gpg
                echo "deb [signed-by=/etc/apt/keyrings/amnezia.gpg] https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu noble main" \
                    > /etc/apt/sources.list.d/amneziawg.list
            fi
            DEBIAN_FRONTEND=noninteractive apt-get update -qq
            DEBIAN_FRONTEND=noninteractive apt-get install -y amneziawg-dkms amneziawg-tools
            ;;
        dnf)
            dnf install -y "kernel-devel-${krel}" dkms qrencode python3 || dnf install -y kernel-devel dkms qrencode python3
            dnf copr enable -y amneziavpn/amneziawg
            dnf install -y amneziawg-dkms amneziawg-tools
            ;;
    esac

    modprobe amneziawg || {
        log_error "Failed to load amneziawg kernel module. Check 'dkms status' and kernel headers."
        exit 1
    }
    command -v awg &>/dev/null || { log_error "awg binary not found after install"; exit 1; }
    log_success "AmneziaWG installed ($(awg --version 2>/dev/null || echo 'ok'))"
}

generate_awg_server_params() {
    local version="$1"
    command -v python3 &>/dev/null || { log_error "python3 is required to generate AmneziaWG parameters"; exit 1; }
    eval "$(python3 - "${version}" <<'PY'
import base64
import secrets
import sys

ver = sys.argv[1]

def ri(lo, hi):
    return lo + secrets.randbelow(hi - lo + 1)

if ver == "3.1":
    # Official AmneziaWG 3.1 guidance for RandomTrailers=on: use equal S1-S4 (>= 12 for HPK, != 16)
    s_eq = ri(17, 24)
    s1 = s2 = s3 = s4 = s_eq
else:
    s1 = ri(25, 115)
    while True:
        s2 = ri(25, 115)
        if s1 + 56 != s2 and s2 + 56 != s1 and s1 != s2:
            break
    s3 = ri(16, 48)
    s4 = ri(17, 24)

buckets = [
    (120_000_000, 480_000_000),
    (520_000_000, 920_000_000),
    (960_000_000, 1_400_000_000),
    (1_450_000_000, 1_950_000_000),
]
ranges = []
for lo, hi in buckets:
    width = ri(60_000, 180_000)
    start = ri(lo, hi - width)
    ranges.append(f"{start}-{start + width}")
for i in range(len(ranges) - 1, 0, -1):
    j = secrets.randbelow(i + 1)
    ranges[i], ranges[j] = ranges[j], ranges[i]

print(f'AWG_JC="4"')
print(f'AWG_JMIN="45"')
print(f'AWG_JMAX="120"')
print(f'AWG_MTU="1280"')
print(f'AWG_S1="{s1}"')
print(f'AWG_S2="{s2}"')
print(f'AWG_S3="{s3}"')
print(f'AWG_S4="{s4}"')
print(f'AWG_H1="{ranges[0]}"')
print(f'AWG_H2="{ranges[1]}"')
print(f'AWG_H3="{ranges[2]}"')
print(f'AWG_H4="{ranges[3]}"')
if ver == "3.1":
    hpk = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    print(f'AWG_HPK="{hpk}"')
    print('AWG_CPA="10-100"')
    print('AWG_REKEY_AFTER="105-135"')
    print('AWG_REKEY_TIMEOUT="4-7"')
    print('AWG_REJECT_AFTER="165-195"')
    print('AWG_KEEPALIVE_TIMEOUT="8-18"')
    print('AWG_MAX_HANDSHAKE="15-22"')
    print('AWG_RANDOM_TRAILERS="1"')
    print('AWG_DISABLE_COOKIES="1"')
else:
    print('AWG_HPK=""')
    print('AWG_CPA=""')
    print('AWG_REKEY_AFTER=""')
    print('AWG_REKEY_TIMEOUT=""')
    print('AWG_REJECT_AFTER=""')
    print('AWG_KEEPALIVE_TIMEOUT=""')
    print('AWG_MAX_HANDSHAKE=""')
    print('AWG_RANDOM_TRAILERS=""')
    print('AWG_DISABLE_COOKIES=""')
PY
)"
}

configure_server() {
    echo ""
    echo -e "${GREEN}=== WireGuard / AmneziaWG Configuration ===${NC}"
    echo ""
    echo "Select server mode:"
    echo "  1) AmneziaWG 3.1 (Recommended - full server obfuscation, header protection, random trailers)"
    echo "  2) AmneziaWG 2.0 (Server-side S1-S4 padding + H1-H4 ranges)"
    echo "  3) Stock WireGuard (Standard kernel WireGuard; optional client-side AWG 1.5 export)"
    read -rp "Select [1]: " MODE_CHOICE

    case "${MODE_CHOICE:-1}" in
        1)
            WG_BACKEND="amneziawg"
            AWG_VERSION="3.1"
            ACTIVE_DIR="${AWG_DIR}"
            ACTIVE_PARAMS="${AWG_PARAMS}"
            WG_CMD="awg"
            WG_QUICK="awg-quick"
            WG_SVC_PREFIX="awg-quick"
            SERVER_WG_NIC="awg0"
            ;;
        2)
            WG_BACKEND="amneziawg"
            AWG_VERSION="2.0"
            ACTIVE_DIR="${AWG_DIR}"
            ACTIVE_PARAMS="${AWG_PARAMS}"
            WG_CMD="awg"
            WG_QUICK="awg-quick"
            WG_SVC_PREFIX="awg-quick"
            SERVER_WG_NIC="awg0"
            ;;
        *)
            WG_BACKEND="wireguard"
            AWG_VERSION=""
            ACTIVE_DIR="${WG_DIR}"
            ACTIVE_PARAMS="${WG_PARAMS}"
            WG_CMD="wg"
            WG_QUICK="wg-quick"
            WG_SVC_PREFIX="wg-quick"
            SERVER_WG_NIC="wg0"
            ;;
    esac

    if [[ "${WG_BACKEND}" == "amneziawg" ]]; then
        install_amneziawg_pkg
    else
        install_wireguard_pkg
    fi

    read -rp "UDP listen port [51820]: " SERVER_PORT
    SERVER_PORT=${SERVER_PORT:-51820}
    validate_port "${SERVER_PORT}" || { log_error "Invalid port"; exit 1; }

    read -rp "IPv4 subnet [10.66.66.0/24]: " SERVER_WG_IPV4
    SERVER_WG_IPV4=${SERVER_WG_IPV4:-10.66.66.0/24}
    SERVER_WG_IPV4_ADDR="${SERVER_WG_IPV4%.*}.1"

    check_ipv6
    SERVER_WG_IPV6=""
    if ${IPV6_SUPPORT}; then
        read -rp "IPv6 subnet [fd42:42:42::0/64]: " SERVER_WG_IPV6
        SERVER_WG_IPV6=${SERVER_WG_IPV6:-fd42:42:42::0/64}
        SERVER_WG_IPV6_ADDR="${SERVER_WG_IPV6%::*}::1"
    fi

    echo ""
    echo "DNS: 1) Cloudflare  2) Google  3) Quad9  4) Custom"
    read -rp "Select [1]: " DNS_CHOICE
    case ${DNS_CHOICE:-1} in
        2) CLIENT_DNS="8.8.8.8,8.8.4.4" ;;
        3) CLIENT_DNS="9.9.9.9,149.112.112.112" ;;
        4) read -rp "DNS servers: " CLIENT_DNS ;;
        *) CLIENT_DNS="1.1.1.1,1.0.0.1" ;;
    esac

    get_server_nic

    install -d -m 700 "${ACTIVE_DIR}"
    SERVER_PRIV_KEY=$(${WG_CMD} genkey)
    SERVER_PUB_KEY=$(echo "${SERVER_PRIV_KEY}" | ${WG_CMD} pubkey)

    local awg_iface_block=""
    if [[ "${WG_BACKEND}" == "amneziawg" ]]; then
        generate_awg_server_params "${AWG_VERSION}"
        awg_iface_block="MTU = ${AWG_MTU}
Jc = ${AWG_JC}
Jmin = ${AWG_JMIN}
Jmax = ${AWG_JMAX}
S1 = ${AWG_S1}
S2 = ${AWG_S2}
S3 = ${AWG_S3}
S4 = ${AWG_S4}
H1 = ${AWG_H1}
H2 = ${AWG_H2}
H3 = ${AWG_H3}
H4 = ${AWG_H4}"
        if [[ "${AWG_VERSION}" == "3.1" ]]; then
            awg_iface_block+="
HeaderProtectionKey = ${AWG_HPK}
ContentPaddingAddition = ${AWG_CPA}
RekeyAfterTime = ${AWG_REKEY_AFTER}
RekeyTimeout = ${AWG_REKEY_TIMEOUT}
RejectAfterTime = ${AWG_REJECT_AFTER}
KeepaliveTimeout = ${AWG_KEEPALIVE_TIMEOUT}
MaxHandshakeAttempts = ${AWG_MAX_HANDSHAKE}
RandomTrailers = ${AWG_RANDOM_TRAILERS}
DisableCookies = ${AWG_DISABLE_COOKIES}"
        fi
    fi

    cat > "${ACTIVE_DIR}/${SERVER_WG_NIC}.conf" << EOF
[Interface]
Address = ${SERVER_WG_IPV4_ADDR}/24$(${IPV6_SUPPORT} && echo ",${SERVER_WG_IPV6_ADDR}/64")
ListenPort = ${SERVER_PORT}
PrivateKey = ${SERVER_PRIV_KEY}
${awg_iface_block:+${awg_iface_block}}

PostUp = iptables -I INPUT -p udp --dport ${SERVER_PORT} -j ACCEPT
PostUp = iptables -I FORWARD -i ${SERVER_NIC} -o ${SERVER_WG_NIC} -j ACCEPT
PostUp = iptables -I FORWARD -i ${SERVER_WG_NIC} -j ACCEPT
PostUp = iptables -t nat -A POSTROUTING -o ${SERVER_NIC} -j MASQUERADE
PostUp = iptables -t mangle -I FORWARD -o ${SERVER_WG_NIC} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
PostUp = iptables -t mangle -I FORWARD -i ${SERVER_WG_NIC} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
$(${IPV6_SUPPORT} && echo "PostUp = ip6tables -I FORWARD -i ${SERVER_WG_NIC} -j ACCEPT")
$(${IPV6_SUPPORT} && echo "PostUp = ip6tables -t nat -A POSTROUTING -o ${SERVER_NIC} -j MASQUERADE")

PostDown = iptables -D INPUT -p udp --dport ${SERVER_PORT} -j ACCEPT
PostDown = iptables -D FORWARD -i ${SERVER_NIC} -o ${SERVER_WG_NIC} -j ACCEPT
PostDown = iptables -D FORWARD -i ${SERVER_WG_NIC} -j ACCEPT
PostDown = iptables -t nat -D POSTROUTING -o ${SERVER_NIC} -j MASQUERADE
PostDown = iptables -t mangle -D FORWARD -o ${SERVER_WG_NIC} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
PostDown = iptables -t mangle -D FORWARD -i ${SERVER_WG_NIC} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
$(${IPV6_SUPPORT} && echo "PostDown = ip6tables -D FORWARD -i ${SERVER_WG_NIC} -j ACCEPT")
$(${IPV6_SUPPORT} && echo "PostDown = ip6tables -t nat -D POSTROUTING -o ${SERVER_NIC} -j MASQUERADE")
EOF
    chmod 600 "${ACTIVE_DIR}/${SERVER_WG_NIC}.conf"

    cat > "${ACTIVE_PARAMS}" << EOF
WG_BACKEND="${WG_BACKEND}"
AWG_VERSION="${AWG_VERSION}"
SERVER_PUB_IP="${PUBLIC_IP}"
SERVER_PUB_NIC="${SERVER_NIC}"
SERVER_WG_NIC="${SERVER_WG_NIC}"
SERVER_WG_IPV4="${SERVER_WG_IPV4}"
SERVER_WG_IPV6="${SERVER_WG_IPV6:-}"
SERVER_PORT="${SERVER_PORT}"
SERVER_PUB_KEY="${SERVER_PUB_KEY}"
CLIENT_DNS="${CLIENT_DNS}"
IPV6_SUPPORT=${IPV6_SUPPORT}
AWG_MTU="${AWG_MTU:-1320}"
AWG_JC="${AWG_JC:-3}"
AWG_JMIN="${AWG_JMIN:-40}"
AWG_JMAX="${AWG_JMAX:-70}"
AWG_S1="${AWG_S1:-}"
AWG_S2="${AWG_S2:-}"
AWG_S3="${AWG_S3:-}"
AWG_S4="${AWG_S4:-}"
AWG_H1="${AWG_H1:-}"
AWG_H2="${AWG_H2:-}"
AWG_H3="${AWG_H3:-}"
AWG_H4="${AWG_H4:-}"
AWG_HPK="${AWG_HPK:-}"
AWG_CPA="${AWG_CPA:-}"
AWG_REKEY_AFTER="${AWG_REKEY_AFTER:-}"
AWG_REKEY_TIMEOUT="${AWG_REKEY_TIMEOUT:-}"
AWG_REJECT_AFTER="${AWG_REJECT_AFTER:-}"
AWG_KEEPALIVE_TIMEOUT="${AWG_KEEPALIVE_TIMEOUT:-}"
AWG_MAX_HANDSHAKE="${AWG_MAX_HANDSHAKE:-}"
AWG_RANDOM_TRAILERS="${AWG_RANDOM_TRAILERS:-}"
AWG_DISABLE_COOKIES="${AWG_DISABLE_COOKIES:-}"
EOF
    chmod 600 "${ACTIVE_PARAMS}"

    firewall_open_port "${SERVER_PORT}" udp
    log_success "Server configured (${WG_BACKEND}${AWG_VERSION:+ ${AWG_VERSION}})"
}

start_wireguard() {
    log_info "Starting ${WG_SVC_PREFIX}@${SERVER_WG_NIC}..."
    systemctl enable "${WG_SVC_PREFIX}@${SERVER_WG_NIC}"
    systemctl start "${WG_SVC_PREFIX}@${SERVER_WG_NIC}"
    sleep 2
    service_is_active "${WG_SVC_PREFIX}@${SERVER_WG_NIC}" \
        && log_success "${WG_SVC_PREFIX}@${SERVER_WG_NIC} running" \
        || { log_error "Failed to start ${WG_SVC_PREFIX}@${SERVER_WG_NIC}"; exit 1; }
}

run_install() {
    check_root
    check_os
    get_public_ip
    install_essentials
    configure_server
    start_wireguard
    apply_kernel_optimizations
    create_client

    echo ""
    echo -e "${GREEN}========================================${NC}"
    echo -e "${GREEN}  Installation Complete!${NC}"
    echo -e "${GREEN}========================================${NC}"
    echo ""
    echo -e "Mode:    ${CYAN}${WG_BACKEND}${AWG_VERSION:+ ${AWG_VERSION}}${NC}"
    echo -e "Server:  ${CYAN}${PUBLIC_IP}:${SERVER_PORT}/udp${NC}"
    echo -e "Clients: ${CYAN}${CLIENT_DIR}/${NC}"
    echo ""
}

# ============================================================================
# MANAGEMENT FUNCTIONS
# ============================================================================

get_next_ip() {
    local base="${SERVER_WG_IPV4%.*}"
    local max=1
    while read -r line; do
        [[ "${line}" =~ AllowedIPs.*${base}\.([0-9]+) ]] && [[ ${BASH_REMATCH[1]} -gt ${max} ]] && max=${BASH_REMATCH[1]}
    done < "${ACTIVE_DIR}/${SERVER_WG_NIC}.conf"
    echo $((max + 1))
}

build_decoy_lines() {
    local decoy_lines="" client_i1 _n _v
    client_i1="$(awg_client_i1)"
    if [[ -n "${client_i1}" ]]; then
        decoy_lines+="I1 = ${client_i1}"$'\n'
    fi
    for _n in 2 3 4 5; do
        _v="AWG_I${_n}"
        if [[ -n "${!_v:-}" ]]; then
            decoy_lines+="I${_n} = ${!_v}"$'\n'
        fi
    done
    printf '%s' "${decoy_lines}"
}

create_client() {
    load_params

    echo ""
    read -rp "Client name [client1]: " CLIENT_NAME
    CLIENT_NAME=$(sanitize_client_name "${CLIENT_NAME:-client1}")
    [[ -z "${CLIENT_NAME}" ]] && { log_error "Invalid name"; return 1; }
    [[ -f "${CLIENT_DIR}/${CLIENT_NAME}.conf" ]] && { log_error "Client exists"; return 1; }

    install -d -m 700 "${CLIENT_DIR}"

    CLIENT_PRIV_KEY=$(${WG_CMD} genkey)
    CLIENT_PUB_KEY=$(echo "${CLIENT_PRIV_KEY}" | ${WG_CMD} pubkey)
    CLIENT_PSK=$(${WG_CMD} genpsk)

    local next_ip
    next_ip=$(get_next_ip)
    CLIENT_IPV4="${SERVER_WG_IPV4%.*}.${next_ip}"
    [[ -n "${SERVER_WG_IPV6}" ]] && CLIENT_IPV6="${SERVER_WG_IPV6%::*}::${next_ip}"

    cat >> "${ACTIVE_DIR}/${SERVER_WG_NIC}.conf" << EOF

### Client: ${CLIENT_NAME}
[Peer]
PublicKey = ${CLIENT_PUB_KEY}
PresharedKey = ${CLIENT_PSK}
AllowedIPs = ${CLIENT_IPV4}/32$([[ -n "${SERVER_WG_IPV6}" ]] && echo ",${CLIENT_IPV6}/128")
EOF

    echo ""
    echo -e "${CYAN}Server address for client connections:${NC}"
    echo -e "  Can be: domain (vpn.example.com), DDNS, or IP"
    read -rp "Server address [${SERVER_PUB_IP:-$PUBLIC_IP}]: " CLIENT_ENDPOINT
    CLIENT_ENDPOINT=${CLIENT_ENDPOINT:-${SERVER_PUB_IP:-$PUBLIC_IP}}

    local decoy_lines
    if [[ "${WG_BACKEND}" == "amneziawg" ]]; then
        decoy_lines="$(build_decoy_lines)"
        local c_jc c_jmin c_jmax
        c_jc=$(( (RANDOM % 3) + 3 ))
        c_jmin=$(( (RANDOM % 19) + 40 ))
        c_jmax=$(( (RANDOM % 51) + 85 ))

        local awg3_extra=""
        local keepalive="15"
        if [[ "${AWG_VERSION}" == "3.1" && -n "${AWG_HPK:-}" ]]; then
            awg3_extra="HeaderProtectionKey = ${AWG_HPK}
ContentPaddingAddition = ${AWG_CPA}
RekeyAfterTime = ${AWG_REKEY_AFTER}
RekeyTimeout = ${AWG_REKEY_TIMEOUT}
RejectAfterTime = ${AWG_REJECT_AFTER}
KeepaliveTimeout = ${AWG_KEEPALIVE_TIMEOUT}
MaxHandshakeAttempts = ${AWG_MAX_HANDSHAKE}
RandomTrailers = ${AWG_RANDOM_TRAILERS}
DisableCookies = ${AWG_DISABLE_COOKIES}"
            keepalive="20-35"
        fi

        cat > "${CLIENT_DIR}/${CLIENT_NAME}.conf" << EOF
[Interface]
PrivateKey = ${CLIENT_PRIV_KEY}
Address = ${CLIENT_IPV4}/32$([[ -n "${SERVER_WG_IPV6}" ]] && echo ",${CLIENT_IPV6}/128")
DNS = ${CLIENT_DNS}
MTU = ${AWG_MTU:-1280}
Jc = ${c_jc}
Jmin = ${c_jmin}
Jmax = ${c_jmax}
S1 = ${AWG_S1}
S2 = ${AWG_S2}
S3 = ${AWG_S3}
S4 = ${AWG_S4}
H1 = ${AWG_H1}
H2 = ${AWG_H2}
H3 = ${AWG_H3}
H4 = ${AWG_H4}
${decoy_lines:+${decoy_lines}
}${awg3_extra:+${awg3_extra}
}
[Peer]
PublicKey = ${SERVER_PUB_KEY}
PresharedKey = ${CLIENT_PSK}
Endpoint = ${CLIENT_ENDPOINT}:${SERVER_PORT}
AllowedIPs = 0.0.0.0/0$([[ -n "${SERVER_WG_IPV6}" ]] && echo ",::/0")
PersistentKeepalive = ${keepalive}
EOF
        AWG_ENABLED=true
    else
        echo ""
        echo -e "${YELLOW}AmneziaWG 1.5 adds client-side obfuscation on a stock WireGuard server.${NC}"
        echo -e "${YELLOW}NOTE: Requires AmneziaVPN 5.x, AmneziaWG, or Throne client.${NC}"
        read -rp "Enable AmneziaWG 1.5 client config? [y/N]: " AWG
        if [[ "${AWG}" =~ ^[Yy]$ ]]; then
            decoy_lines="$(build_decoy_lines)"
            cat > "${CLIENT_DIR}/${CLIENT_NAME}.conf" << EOF
[Interface]
PrivateKey = ${CLIENT_PRIV_KEY}
Address = ${CLIENT_IPV4}/32$([[ -n "${SERVER_WG_IPV6}" ]] && echo ",${CLIENT_IPV6}/128")
DNS = ${CLIENT_DNS}
Jc = ${AWG_JC}
Jmin = ${AWG_JMIN}
Jmax = ${AWG_JMAX}
S1 = 0
S2 = 0
H1 = 1
H2 = 2
H3 = 3
H4 = 4
${decoy_lines:+${decoy_lines}
}MTU = ${AWG_MTU}

[Peer]
PublicKey = ${SERVER_PUB_KEY}
PresharedKey = ${CLIENT_PSK}
Endpoint = ${CLIENT_ENDPOINT}:${SERVER_PORT}
AllowedIPs = 0.0.0.0/0$([[ -n "${SERVER_WG_IPV6}" ]] && echo ",::/0")
PersistentKeepalive = 15
EOF
            AWG_ENABLED=true
        else
            cat > "${CLIENT_DIR}/${CLIENT_NAME}.conf" << EOF
[Interface]
PrivateKey = ${CLIENT_PRIV_KEY}
Address = ${CLIENT_IPV4}/32$([[ -n "${SERVER_WG_IPV6}" ]] && echo ",${CLIENT_IPV6}/128")
DNS = ${CLIENT_DNS}

[Peer]
PublicKey = ${SERVER_PUB_KEY}
PresharedKey = ${CLIENT_PSK}
Endpoint = ${CLIENT_ENDPOINT}:${SERVER_PORT}
AllowedIPs = 0.0.0.0/0$([[ -n "${SERVER_WG_IPV6}" ]] && echo ",::/0")
PersistentKeepalive = 25
EOF
            AWG_ENABLED=false
        fi
    fi

    chmod 600 "${CLIENT_DIR}/${CLIENT_NAME}.conf"
    ${WG_CMD} syncconf "${SERVER_WG_NIC}" <(${WG_QUICK} strip "${SERVER_WG_NIC}") 2>/dev/null || true

    log_success "Client '${CLIENT_NAME}' created"
    echo ""
    cat "${CLIENT_DIR}/${CLIENT_NAME}.conf"
    echo ""

    if [[ "${AWG_ENABLED}" != "true" ]] && command -v qrencode &>/dev/null; then
        echo -e "${CYAN}QR Code:${NC}"
        qrencode -t ansiutf8 < "${CLIENT_DIR}/${CLIENT_NAME}.conf"
    fi
}

remove_client() {
    load_params
    get_client_name || return 1

    grep -q "^### Client: ${CLIENT_NAME}$" "${ACTIVE_DIR}/${SERVER_WG_NIC}.conf" || { log_error "Not found"; return 1; }

    confirm_action "Remove client '${CLIENT_NAME}'?" || return 0

    sed -i -- "/^### Client: ${CLIENT_NAME}$/,/^$/d" "${ACTIVE_DIR}/${SERVER_WG_NIC}.conf"
    rm -f "${CLIENT_DIR}/${CLIENT_NAME}.conf"
    ${WG_CMD} syncconf "${SERVER_WG_NIC}" <(${WG_QUICK} strip "${SERVER_WG_NIC}")

    log_success "Client '${CLIENT_NAME}' removed"
    return 0
}

list_clients() {
    load_params
    echo ""
    echo -e "${GREEN}=== ${WG_BACKEND} Clients ===${NC}"
    CLIENT_LIST=()
    while read -r line; do
        if [[ "${line}" =~ ^###\ Client:\ (.+) ]]; then
            CLIENT_LIST+=("${BASH_REMATCH[1]}")
        fi
    done < "${ACTIVE_DIR}/${SERVER_WG_NIC}.conf"

    if [[ ${#CLIENT_LIST[@]} -eq 0 ]]; then
        echo "  No clients"
    else
        for i in "${!CLIENT_LIST[@]}"; do
            echo "  $((i+1))) ${CLIENT_LIST[$i]}"
        done
    fi
    echo ""
    return 0
}

get_client_name() {
    load_params
    list_clients
    [[ ${#CLIENT_LIST[@]} -eq 0 ]] && return 1

    read -rp "Client (name or number): " input

    if [[ "${input}" =~ ^[0-9]+$ ]]; then
        local idx
        idx=$((input - 1))
        if [[ ${idx} -ge 0 && ${idx} -lt ${#CLIENT_LIST[@]} ]]; then
            CLIENT_NAME="${CLIENT_LIST[$idx]}"
        else
            log_error "Invalid number"
            return 1
        fi
    else
        CLIENT_NAME="${input}"
    fi
    return 0
}

show_client() {
    load_params
    get_client_name || return 1
    [[ -f "${CLIENT_DIR}/${CLIENT_NAME}.conf" ]] || { log_error "Config not found"; return 1; }
    echo ""
    cat "${CLIENT_DIR}/${CLIENT_NAME}.conf"
    echo ""
    if ! grep -q "^Jc = " "${CLIENT_DIR}/${CLIENT_NAME}.conf" 2>/dev/null; then
        command -v qrencode &>/dev/null && qrencode -t ansiutf8 < "${CLIENT_DIR}/${CLIENT_NAME}.conf"
    fi
    return 0
}

show_status() {
    load_params
    echo ""
    echo -e "${GREEN}=== ${WG_BACKEND}${AWG_VERSION:+ ${AWG_VERSION}} Status ===${NC}"
    echo ""
    ${WG_CMD} show "${SERVER_WG_NIC}"
    echo ""
    systemctl status "${WG_SVC_PREFIX}@${SERVER_WG_NIC}" --no-pager | head -12
}

uninstall_wireguard() {
    load_params
    log_warning "This will remove ${WG_BACKEND} (${SERVER_WG_NIC}) and all client configurations!"
    confirm_action "Continue?" || return

    systemctl stop "${WG_SVC_PREFIX}@${SERVER_WG_NIC}" 2>/dev/null || true
    systemctl disable "${WG_SVC_PREFIX}@${SERVER_WG_NIC}" 2>/dev/null || true
    rm -f "${ACTIVE_DIR}/${SERVER_WG_NIC}.conf" "${ACTIVE_PARAMS}"
    rm -rf "${CLIENT_DIR}"

    log_success "${WG_BACKEND} uninstalled"
}

# ============================================================================
# MAIN MENU
# ============================================================================

main_menu() {
    check_root

    while true; do
        echo ""
        echo -e "${GREEN}╔════════════════════════════════════════╗${NC}"
        echo -e "${GREEN}║     WireGuard / AmneziaWG VPN          ║${NC}"
        echo -e "${GREEN}╚════════════════════════════════════════╝${NC}"
        echo ""

        if detect_backend; then
            load_params
            local mode_label="${WG_BACKEND}${AWG_VERSION:+ ${AWG_VERSION}}"
            if service_is_active "${WG_SVC_PREFIX}@${SERVER_WG_NIC}"; then
                echo -e "  Status: ${GREEN}Running${NC} (${mode_label}, ${SERVER_WG_NIC}:${SERVER_PORT})"
            else
                echo -e "  Status: ${RED}Stopped${NC} (${mode_label}, ${SERVER_WG_NIC})"
            fi
            echo ""
            echo "  1) Add client"
            echo "  2) Remove client"
            echo "  3) Show client config"
            echo "  4) List clients"
            echo "  5) Show status"
            echo "  6) Restart service"
            echo "  7) Uninstall"
        else
            echo -e "  Status: ${YELLOW}Not installed${NC}"
            echo ""
            echo "  1) Install WireGuard / AmneziaWG (2.0 / 3.1)"
        fi
        echo ""
        echo "  0) Exit"
        echo ""
        read -rp "Select: " choice

        if detect_backend; then
            case ${choice} in
                1) create_client; press_enter ;;
                2) remove_client; press_enter ;;
                3) show_client; press_enter ;;
                4) list_clients; press_enter ;;
                5) show_status; press_enter ;;
                6) load_params; systemctl restart "${WG_SVC_PREFIX}@${SERVER_WG_NIC}"; log_success "Restarted"; press_enter ;;
                7) uninstall_wireguard ;;
                0) exit 0 ;;
            esac
        else
            case ${choice} in
                1) run_install; press_enter ;;
                0) exit 0 ;;
            esac
        fi
    done
}

main_menu
