#!/bin/bash
#
# Hysteria2 - Install & Manage
#
# High-speed QUIC/HTTP3 proxy with real TLS certificate and decoy website
# masquerading. Designed as a UDP-native failover protocol alongside
# XRay XHTTP+Nginx and VLESS+REALITY.
#

set -e
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/common.sh" || { echo "ERROR: common.sh not found"; exit 1; }

HY2_DIR="/etc/hysteria2"
HY2_CONFIG="${HY2_DIR}/config.yaml"
HY2_PARAMS="${HY2_DIR}/params"
CLIENT_DIR="/etc/vpn/hysteria2/clients"
CERT_SYNC_SCRIPT="/usr/local/sbin/hysteria2-sync-cert.sh"
HY2_BIN="/usr/local/bin/hysteria"

DEFAULT_HY2_PORT=44445

install_hysteria_binary() {
    if [[ -x "${HY2_BIN}" ]]; then
        log_success "Hysteria2 already installed: $("${HY2_BIN}" version 2>/dev/null | head -1)"
        return 0
    fi

    local arch dl_arch
    arch=$(uname -m)
    case "${arch}" in
        x86_64)  dl_arch="amd64" ;;
        aarch64) dl_arch="arm64" ;;
        armv7l)  dl_arch="arm" ;;
        *) log_error "Unsupported architecture: ${arch}"; exit 1 ;;
    esac

    log_info "Downloading latest Hysteria2 (${dl_arch})..."
    local url="https://github.com/apernet/hysteria/releases/latest/download/hysteria-linux-${dl_arch}"
    curl -fsSL -o "${HY2_BIN}.tmp" "${url}"
    chmod 755 "${HY2_BIN}.tmp"
    mv "${HY2_BIN}.tmp" "${HY2_BIN}"
    log_success "Hysteria2 installed: $("${HY2_BIN}" version 2>/dev/null | head -1)"
}

create_hysteria_user() {
    if ! id "hysteria" &>/dev/null; then
        log_info "Creating hysteria system user..."
        useradd --system --no-create-home --shell /usr/sbin/nologin hysteria
        log_success "User 'hysteria' created"
    fi
}

write_cert_sync_script() {
    local src_cert="$1"
    local src_key="$2"

    cat > "${CERT_SYNC_SCRIPT}" << EOF
#!/bin/sh
set -e
mkdir -p /run/hysteria2
cp "${src_cert}" /run/hysteria2/fullchain.pem
cp "${src_key}" /run/hysteria2/privkey.pem
chown -R hysteria:hysteria /run/hysteria2
chmod 700 /run/hysteria2
chmod 600 /run/hysteria2/fullchain.pem /run/hysteria2/privkey.pem
EOF
    chmod 755 "${CERT_SYNC_SCRIPT}"
}

create_hysteria_service() {
    log_info "Creating hysteria2 systemd service..."
    mkdir -p "${HY2_DIR}" "${CLIENT_DIR}"
    chmod 750 "${HY2_DIR}"
    chown root:hysteria "${HY2_DIR}"
    chmod 700 "${CLIENT_DIR}"

    cat > /etc/systemd/system/hysteria2.service << EOF
[Unit]
Description=Hysteria2 Proxy Server
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=hysteria
Group=hysteria
RuntimeDirectory=hysteria2
RuntimeDirectoryMode=0700
ExecStartPre=+${CERT_SYNC_SCRIPT}
ExecStart=${HY2_BIN} server -c ${HY2_CONFIG}
Restart=always
RestartSec=3
LimitNOFILE=32768
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadOnlyPaths=${HY2_DIR}

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    log_success "Service hysteria2 created"
}

detect_tls_cert() {
    local domain="$1"
    if [[ -f "/etc/letsencrypt/live/${domain}/fullchain.pem" && -f "/etc/letsencrypt/live/${domain}/privkey.pem" ]]; then
        TLS_CERT="/etc/letsencrypt/live/${domain}/fullchain.pem"
        TLS_KEY="/etc/letsencrypt/live/${domain}/privkey.pem"
        return 0
    fi
    local match
    match=$(find /etc/nginx/ssl -maxdepth 2 -name fullchain.pem 2>/dev/null | head -1)
    if [[ -n "${match}" && -f "$(dirname "${match}")/privkey.pem" ]]; then
        TLS_CERT="${match}"
        TLS_KEY="$(dirname "${match}")/privkey.pem"
        return 0
    fi
    return 1
}

configure_server() {
    echo ""
    echo -e "${GREEN}=== Hysteria2 Configuration ===${NC}"
    echo ""

    mkdir -p "${HY2_DIR}" "${CLIENT_DIR}"
    chmod 750 "${HY2_DIR}"
    chown root:hysteria "${HY2_DIR}"
    chmod 700 "${CLIENT_DIR}"

    local default_domain=""
    if [[ -f /usr/local/etc/xray-xhttp-nginx/params ]]; then
        default_domain=$(grep "^DOMAIN=" /usr/local/etc/xray-xhttp-nginx/params | cut -d= -f2 | tr -d "'\"")
    fi

    read -rp "Domain [${default_domain}]: " HY2_DOMAIN
    HY2_DOMAIN=${HY2_DOMAIN:-${default_domain}}
    [[ -z "${HY2_DOMAIN}" ]] && { log_error "Domain required"; exit 1; }

    read -rp "UDP listen port [${DEFAULT_HY2_PORT}]: " HY2_PORT
    HY2_PORT=${HY2_PORT:-${DEFAULT_HY2_PORT}}
    validate_port "${HY2_PORT}" || { log_error "Invalid port"; exit 1; }

    TLS_CERT=""
    TLS_KEY=""
    detect_tls_cert "${HY2_DOMAIN}" || true
    read -rp "TLS fullchain path [${TLS_CERT}]: " input_cert
    TLS_CERT=${input_cert:-${TLS_CERT}}
    read -rp "TLS privkey path [${TLS_KEY}]: " input_key
    TLS_KEY=${input_key:-${TLS_KEY}}
    [[ -f "${TLS_CERT}" && -f "${TLS_KEY}" ]] || { log_error "TLS certificate or key not found"; exit 1; }

    local default_masquerade="/var/www/xhttp-nginx"
    [[ ! -d "${default_masquerade}" && -d /var/www/html ]] && default_masquerade="/var/www/html"
    read -rp "Masquerade static site dir (leave blank for proxy fallback) [${default_masquerade}]: " HY2_MASQ_DIR
    HY2_MASQ_DIR=${HY2_MASQ_DIR:-${default_masquerade}}
    [[ ! -d "${HY2_MASQ_DIR}" ]] && HY2_MASQ_DIR=""

    HY2_OBFS_PASSWORD=""
    if confirm_action "Enable Salamander UDP obfuscation? (optional; off looks like standard HTTP/3)" "n"; then
        HY2_OBFS_PASSWORD=$(generate_password 24)
    fi

    cat > "${HY2_PARAMS}" << EOF
HY2_DOMAIN='${HY2_DOMAIN}'
HY2_PORT=${HY2_PORT}
TLS_CERT='${TLS_CERT}'
TLS_KEY='${TLS_KEY}'
HY2_MASQ_DIR='${HY2_MASQ_DIR}'
HY2_OBFS_PASSWORD='${HY2_OBFS_PASSWORD}'
EOF
    chmod 600 "${HY2_PARAMS}"
    write_cert_sync_script "${TLS_CERT}" "${TLS_KEY}"
    create_hysteria_service
    create_hysteria_config
}

create_hysteria_config() {
    load_params

    local tmp_cfg
    tmp_cfg=$(mktemp)
    {
        printf 'listen: :%s\n\n' "${HY2_PORT}"
        printf 'tls:\n'
        printf '  cert: /run/hysteria2/fullchain.pem\n'
        printf '  key: /run/hysteria2/privkey.pem\n'
        printf '  sniGuard: dns-san\n\n'
        if [[ -n "${HY2_OBFS_PASSWORD:-}" ]]; then
            printf 'obfs:\n'
            printf '  type: salamander\n'
            printf '  salamander:\n'
            printf '    password: "%s"\n\n' "${HY2_OBFS_PASSWORD}"
        fi
        printf 'auth:\n'
        printf '  type: userpass\n'
        printf '  userpass:\n'
        local has_client=false
        if [[ -d "${CLIENT_DIR}" ]] && ls "${CLIENT_DIR}"/*.conf &>/dev/null 2>&1; then
            for cfile in "${CLIENT_DIR}"/*.conf; do
                local cname cpass
                cname=$(grep "^CLIENT_NAME=" "${cfile}" | cut -d= -f2 | tr -d '"')
                cpass=$(grep "^CLIENT_PASSWORD=" "${cfile}" | cut -d= -f2 | tr -d '"')
                [[ -n "${cname}" && -n "${cpass}" ]] || continue
                printf '    "%s": "%s"\n' "${cname}" "${cpass}"
                has_client=true
            done
        fi
        if [[ "${has_client}" == "false" ]]; then
            printf '    _placeholder: "%s"\n' "$(generate_password 32)"
        fi
        printf '\nmasquerade:\n'
        if [[ -n "${HY2_MASQ_DIR:-}" && -d "${HY2_MASQ_DIR}" ]]; then
            printf '  type: file\n'
            printf '  file:\n'
            printf '    dir: %s\n' "${HY2_MASQ_DIR}"
        else
            printf '  type: proxy\n'
            printf '  proxy:\n'
            printf '    url: https://news.ycombinator.com/\n'
            printf '    rewriteHost: true\n'
        fi
        if [[ -r /etc/vpn-dashboard/hy2-stats.secret ]]; then
            local stats_secret
            stats_secret=$(tr -d '\r\n' < /etc/vpn-dashboard/hy2-stats.secret)
            if [[ -n "${stats_secret}" ]]; then
                printf '\ntrafficStats:\n'
                printf '  listen: 127.0.0.1:10087\n'
                printf '  secret: "%s"\n' "${stats_secret}"
            fi
        fi
    } > "${tmp_cfg}"

    mv "${tmp_cfg}" "${HY2_CONFIG}"
    chown root:hysteria "${HY2_CONFIG}"
    chmod 640 "${HY2_CONFIG}"
}

start_hysteria() {
    log_info "Starting Hysteria2..."
    systemctl daemon-reload
    systemctl enable hysteria2
    systemctl restart hysteria2
    sleep 2
    if service_is_active hysteria2; then
        log_success "Hysteria2 running on UDP/${HY2_PORT}"
    else
        log_error "Hysteria2 failed to start"
        journalctl -u hysteria2 --no-pager -n 20
        exit 1
    fi
}

load_params() {
    [[ ! -f "${HY2_PARAMS}" ]] && { log_error "Hysteria2 not installed"; exit 1; }
    source "${HY2_PARAMS}"
}

install_noninteractive() {
    # Usage: hysteria2.sh install-auto <domain> <port> <cert> <key> [masq_dir]
    check_root
    check_os
    install_essentials
    install_hysteria_binary
    create_hysteria_user

    HY2_DOMAIN="$1"
    HY2_PORT="${2:-${DEFAULT_HY2_PORT}}"
    TLS_CERT="$3"
    TLS_KEY="$4"
    HY2_MASQ_DIR="${5:-}"
    HY2_OBFS_PASSWORD=""

    mkdir -p "${HY2_DIR}" "${CLIENT_DIR}"
    chmod 750 "${HY2_DIR}"
    chown root:hysteria "${HY2_DIR}"
    chmod 700 "${CLIENT_DIR}"

    cat > "${HY2_PARAMS}" << EOF
HY2_DOMAIN='${HY2_DOMAIN}'
HY2_PORT=${HY2_PORT}
TLS_CERT='${TLS_CERT}'
TLS_KEY='${TLS_KEY}'
HY2_MASQ_DIR='${HY2_MASQ_DIR}'
HY2_OBFS_PASSWORD=''
EOF
    chmod 600 "${HY2_PARAMS}"

    write_cert_sync_script "${TLS_CERT}" "${TLS_KEY}"
    create_hysteria_service
    create_hysteria_config
    firewall_open_port "${HY2_PORT}" udp || true
    start_hysteria
}

run_install() {
    check_root
    check_os
    install_essentials
    install_hysteria_binary
    create_hysteria_user
    configure_server
    firewall_open_port "${HY2_PORT}" udp || true
    start_hysteria
    create_client
}

create_client() {
    load_params
    local input_name="${1:-}"
    if [[ -z "${input_name}" ]]; then
        echo ""
        read -rp "Client name: " input_name
    fi
    [[ -z "${input_name}" ]] && { log_error "Name required"; return 1; }

    local new_name new_file new_pass new_date
    new_name=$(sanitize_client_name "${input_name}")
    new_file="${CLIENT_DIR}/${new_name}.conf"
    if [[ -f "${new_file}" ]]; then
        log_warning "Hysteria2 client '${new_name}' already exists"
        return 0
    fi

    new_pass=$(generate_password 24)
    new_date=$(date +%Y-%m-%d)

    cat > "${new_file}" << EOF
CLIENT_NAME="${new_name}"
CLIENT_PASSWORD="${new_pass}"
CREATED_DATE="${new_date}"
EOF
    chmod 600 "${new_file}"

    create_hysteria_config
    systemctl restart hysteria2
    log_success "Hysteria2 client '${new_name}' created"
    show_client_config "${new_name}"
}

show_client_config() {
    load_params
    local name="${1:-}"
    if [[ -z "${name}" ]]; then
        list_clients
        read -rp "Client name: " name
    fi
    local cfile="${CLIENT_DIR}/${name}.conf"
    [[ ! -f "${cfile}" ]] && { log_error "Client '${name}' not found"; return 1; }

    local CLIENT_PASSWORD CREATED_DATE
    CLIENT_PASSWORD=$(grep "^CLIENT_PASSWORD=" "${cfile}" | cut -d= -f2 | tr -d '"')
    CREATED_DATE=$(grep "^CREATED_DATE=" "${cfile}" | cut -d= -f2 | tr -d '"')

    local obfs_param=""
    [[ -n "${HY2_OBFS_PASSWORD:-}" ]] && obfs_param="&obfs=salamander&obfs-password=${HY2_OBFS_PASSWORD}"
    local hy2_url="hysteria2://${name}:${CLIENT_PASSWORD}@${HY2_DOMAIN}:${HY2_PORT}/?sni=${HY2_DOMAIN}${obfs_param}#${HY2_DOMAIN}-${name}-HY2"

    echo "${hy2_url}" > "${CLIENT_DIR}/${name}-hy2.txt"
    chmod 600 "${CLIENT_DIR}/${name}-hy2.txt"

    echo ""
    echo -e "${GREEN}=== Hysteria2 Client: ${name} ===${NC}"
    echo -e "URI: ${CYAN}${hy2_url}${NC}"
    echo ""
}

list_clients() {
    load_params
    echo ""
    echo -e "${GREEN}=== Hysteria2 Clients ===${NC}"
    echo ""
    if [[ ! -d "${CLIENT_DIR}" ]] || ! ls "${CLIENT_DIR}"/*.conf &>/dev/null 2>&1; then
        echo -e "  ${YELLOW}No clients configured${NC}"
        return
    fi
    local i=1
    for cfile in "${CLIENT_DIR}"/*.conf; do
        local cname cdate
        cname=$(grep "^CLIENT_NAME=" "${cfile}" | cut -d= -f2 | tr -d '"')
        cdate=$(grep "^CREATED_DATE=" "${cfile}" | cut -d= -f2 | tr -d '"')
        printf "  %-4s %-20s %-12s\n" "${i})" "${cname}" "${cdate}"
        i=$((i + 1))
    done
    echo ""
}

revoke_client() {
    load_params
    list_clients
    local name="${1:-}"
    [[ -z "${name}" ]] && read -rp "Client name to revoke: " name
    [[ -z "${name}" ]] && return 0
    local cfile="${CLIENT_DIR}/${name}.conf"
    [[ ! -f "${cfile}" ]] && { log_error "Client '${name}' not found"; return 1; }
    confirm_action "Revoke Hysteria2 client '${name}'?" || return 0

    rm -f "${cfile}" "${CLIENT_DIR}/${name}-hy2.txt"
    create_hysteria_config
    systemctl restart hysteria2
    log_success "Hysteria2 client '${name}' revoked"
}

show_status() {
    echo ""
    echo -e "${GREEN}=== Hysteria2 Status ===${NC}"
    echo ""
    systemctl status hysteria2 --no-pager 2>/dev/null | head -12 || echo "  Not installed"
    if [[ -f "${HY2_PARAMS}" ]]; then
        source "${HY2_PARAMS}"
        echo ""
        echo -e "Domain: ${CYAN}${HY2_DOMAIN}${NC}"
        echo -e "Port:   ${CYAN}UDP/${HY2_PORT}${NC}"
    fi
}

uninstall_hysteria() {
    log_warning "This will remove Hysteria2 server, config, and clients!"
    confirm_action "Continue?" || return
    systemctl stop hysteria2 2>/dev/null || true
    systemctl disable hysteria2 2>/dev/null || true
    rm -f /etc/systemd/system/hysteria2.service "${CERT_SYNC_SCRIPT}" "${HY2_BIN}"
    rm -rf "${HY2_DIR}" /etc/vpn/hysteria2
    systemctl daemon-reload
    log_success "Hysteria2 uninstalled"
}

main_menu() {
    check_root
    check_os

    while true; do
        echo ""
        echo -e "${GREEN}╔════════════════════════════════════════╗${NC}"
        echo -e "${GREEN}║     Hysteria2 (QUIC/HTTP3)             ║${NC}"
        echo -e "${GREEN}╚════════════════════════════════════════╝${NC}"
        echo ""
        if [[ -f "${HY2_PARAMS}" ]]; then
            service_is_active hysteria2 && echo -e "  Status: ${GREEN}Running${NC}" || echo -e "  Status: ${RED}Stopped${NC}"
            echo ""
            echo "  1) Add client"
            echo "  2) List clients"
            echo "  3) Show client URI"
            echo "  4) Revoke client"
            echo "  5) Show status"
            echo "  6) Restart service"
            echo "  7) Uninstall"
        else
            echo -e "  Status: ${YELLOW}Not installed${NC}"
            echo ""
            echo "  1) Install Hysteria2"
        fi
        echo "  0) Exit"
        echo ""
        read -rp "Select: " choice
        if [[ -f "${HY2_PARAMS}" ]]; then
            case ${choice} in
                1) create_client ;;
                2) list_clients ;;
                3) show_client_config ;;
                4) revoke_client ;;
                5) show_status ;;
                6) systemctl restart hysteria2 && log_success "Restarted hysteria2" ;;
                7) uninstall_hysteria ;;
                0) exit 0 ;;
            esac
        else
            case ${choice} in
                1) run_install ;;
                0) exit 0 ;;
            esac
        fi
    done
}

case "${1:-}" in
    install-auto) shift; install_noninteractive "$@" ;;
    add) shift; check_root; create_client "$1" ;;
    list) check_root; list_clients ;;
    status) check_root; show_status ;;
    sync) check_root; create_hysteria_config; systemctl restart hysteria2 ;;
    *) main_menu ;;
esac
