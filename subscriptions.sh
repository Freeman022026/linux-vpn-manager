#!/bin/bash
#
# Per-Client Auto-Updating Multi-Protocol Subscription Manager
#
# Aggregates each client's active transports (XHTTP+Nginx, VLESS+REALITY,
# Hysteria2) into a single auto-updating subscription feed hosted behind Nginx
# under a 32-byte (256-bit) cryptographically random per-client token path:
#   https://<DOMAIN>/sub/<64-hex-token>/raw.txt
#   https://<DOMAIN>/sub/<64-hex-token>/sub.b64
#
# Compatible natively with v2rayNG (PolicyGroup / LeastPing) and Throne
# (Subscription Group + Auto Selector). Contains only client URIs (never server
# private keys or WireGuard keys).
#

set -e
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/common.sh" || { echo "ERROR: common.sh not found"; exit 1; }

SUB_DIR="/etc/vpn/subscriptions"
SUB_PARAMS="${SUB_DIR}/params"
SUB_TOKENS="${SUB_DIR}/tokens.conf"
SUB_ROOT="/var/www/vpn-subscriptions"
NGINX_SNIPPET="/etc/nginx/snippets/vpn-subscriptions.conf"

DEFAULT_UPDATE_HOURS=1
DEFAULT_XMUX_EXTRA='{"xmux":{"maxConnections":2,"cMaxReuseTimes":0,"hMaxRequestTimes":"600-900","hMaxReusableSecs":"1800-3000","hKeepAlivePeriod":0}}'

url_encode() {
    python3 -c 'import urllib.parse, sys; print(urllib.parse.quote(sys.argv[1], safe=""))' "$1"
}

gen_token() {
    od -An -tx1 -N32 /dev/urandom | tr -d ' \n'
}

load_sub_params() {
    if [[ ! -f "${SUB_PARAMS}" ]]; then
        log_error "Subscriptions not initialized. Run: subscriptions.sh init <domain>"
        exit 1
    fi
    source "${SUB_PARAMS}"
}

write_nginx_snippet() {
    mkdir -p /etc/nginx/snippets "${SUB_ROOT}"
    chmod 711 "${SUB_ROOT}"

    cat > "${NGINX_SNIPPET}" << EOF
# Per-client VPN subscription feeds (included inside the HTTPS server block)
location = /sub { access_log off; return 404; }
location = /sub/ { access_log off; return 404; }
location ~ "^/sub/([0-9a-f]{64}/(?:raw\.txt|sub\.b64))\$" {
    alias ${SUB_ROOT}/\$1;
    autoindex off;
    access_log off;
    default_type "text/plain; charset=utf-8";
    add_header X-Robots-Tag "noindex, nofollow" always;
    add_header Cache-Control "no-store, no-cache, must-revalidate" always;
}
location /sub/ {
    access_log off;
    return 404;
}
EOF
    log_success "Wrote Nginx snippet: ${NGINX_SNIPPET}"
}

init_subscriptions() {
    check_root
    local domain="${1:-}"
    if [[ -z "${domain}" && -f /usr/local/etc/xray-xhttp-nginx/params ]]; then
        domain=$(grep "^DOMAIN=" /usr/local/etc/xray-xhttp-nginx/params | cut -d= -f2 | tr -d "'\"")
    fi
    if [[ -z "${domain}" ]]; then
        read -rp "Subscription HTTPS domain (e.g. logs.example.com): " domain
    fi
    [[ -z "${domain}" ]] && { log_error "Domain required"; exit 1; }

    local interval="${2:-${DEFAULT_UPDATE_HOURS}}"
    mkdir -p "${SUB_DIR}" "${SUB_ROOT}"
    chmod 700 "${SUB_DIR}"
    chmod 711 "${SUB_ROOT}"
    touch "${SUB_TOKENS}"
    chmod 600 "${SUB_TOKENS}"

    cat > "${SUB_PARAMS}" << EOF
SUB_DOMAIN='${domain}'
SUB_ROOT='${SUB_ROOT}'
UPDATE_INTERVAL_HOURS=${interval}
EOF
    chmod 600 "${SUB_PARAMS}"

    write_nginx_snippet
    log_success "Subscriptions initialized for https://${domain}/sub/<token>/raw.txt"
    echo -e "  Include ${CYAN}include ${NGINX_SNIPPET};${NC} inside your ${domain} HTTPS server block and reload nginx."
}

get_client_token() {
    local client="$1"
    grep "^${client}=" "${SUB_TOKENS}" 2>/dev/null | head -1 | cut -d= -f2 || true
}

ensure_client_token() {
    load_sub_params
    local client="$1"
    client=$(sanitize_client_name "${client}")
    local tok
    tok=$(get_client_token "${client}")
    if [[ -z "${tok}" ]]; then
        tok=$(gen_token)
        echo "${client}=${tok}" >> "${SUB_TOKENS}"
        chmod 600 "${SUB_TOKENS}"
        log_success "Assigned new 256-bit token for '${client}'"
    fi
    echo "${tok}"
}

rotate_client_token() {
    load_sub_params
    local client="$1"
    client=$(sanitize_client_name "${client}")
    local old_tok new_tok
    old_tok=$(get_client_token "${client}")
    [[ -n "${old_tok}" ]] && rm -rf "${SUB_ROOT:?}/${old_tok}"
    sed -i "/^${client}=/d" "${SUB_TOKENS}"
    new_tok=$(gen_token)
    echo "${client}=${new_tok}" >> "${SUB_TOKENS}"
    chmod 600 "${SUB_TOKENS}"
    sync_all
    log_success "Rotated token for '${client}': https://${SUB_DOMAIN}/sub/${new_tok}/raw.txt"
}

revoke_client_token() {
    load_sub_params
    local client="$1"
    client=$(sanitize_client_name "${client}")
    local old_tok
    old_tok=$(get_client_token "${client}")
    [[ -n "${old_tok}" ]] && rm -rf "${SUB_ROOT:?}/${old_tok}"
    sed -i "/^${client}=/d" "${SUB_TOKENS}"
    log_success "Revoked subscription feed for '${client}'"
}

build_xhttp_uri() {
    local client="$1"
    local cfile="/etc/vpn/xhttp-nginx/clients/${client}.conf"
    local pfile="/usr/local/etc/xray-xhttp-nginx/params"
    [[ -f "${cfile}" && -f "${pfile}" ]] || return 0

    local DOMAIN XHTTP_PATH XHTTP_FINGERPRINT VLESSENC_ENCRYPTION FLOW XHTTP_XMUX_EXTRA
    local CLIENT_UUID
    source "${pfile}"
    CLIENT_UUID=$(grep "^CLIENT_UUID=" "${cfile}" | cut -d= -f2 | tr -d '"')
    [[ -z "${CLIENT_UUID}" ]] && return 0

    local fp="${XHTTP_FINGERPRINT:-firefox}"
    [[ "${fp}" == "chrome" ]] && fp="firefox"
    local extra="${XHTTP_XMUX_EXTRA:-${DEFAULT_XMUX_EXTRA}}"
    local enc="${VLESSENC_ENCRYPTION:-none}"
    local enc_path enc_extra flow_param="" extra_param=""
    enc_path=$(url_encode "${XHTTP_PATH}")
    enc_extra=$(url_encode "${extra}")
    [[ -n "${FLOW:-}" ]] && flow_param="&flow=${FLOW}"
    [[ -n "${enc_extra}" ]] && extra_param="&extra=${enc_extra}"

    echo "vless://${CLIENT_UUID}@${DOMAIN}:443?encryption=${enc}&security=tls&sni=${DOMAIN}&type=xhttp&path=${enc_path}&mode=stream-up&fp=${fp}${flow_param}${extra_param}#${client}-XHTTP"
}

build_reality_uri() {
    local client="$1"
    local cfile="/etc/vpn/xray/clients/${client}.conf"
    local pfile="/usr/local/etc/xray/params"
    [[ -f "${cfile}" && -f "${pfile}" ]] || return 0

    local XRAY_PORT PUBLIC_KEY SERVER_ADDRESS REALITY_SNI REALITY_FINGERPRINT
    local CLIENT_UUID CLIENT_SHORT_ID
    source "${pfile}"
    CLIENT_UUID=$(grep "^CLIENT_UUID=" "${cfile}" | cut -d= -f2 | tr -d '"')
    CLIENT_SHORT_ID=$(grep "^CLIENT_SHORT_ID=" "${cfile}" | cut -d= -f2 | tr -d '"')
    [[ -z "${CLIENT_UUID}" ]] && return 0

    local host="${SUB_DOMAIN:-${SERVER_ADDRESS}}"
    local fp="${REALITY_FINGERPRINT:-firefox}"
    [[ "${fp}" == "chrome" ]] && fp="firefox"
    local sni="${REALITY_SNI:-browser.yandex.com}"

    echo "vless://${CLIENT_UUID}@${host}:${XRAY_PORT}?encryption=none&security=reality&sni=${sni}&fp=${fp}&pbk=${PUBLIC_KEY}&sid=${CLIENT_SHORT_ID}&flow=xtls-rprx-vision&type=tcp#${client}-REALITY"
}

build_hy2_uri() {
    local client="$1"
    local cfile="/etc/vpn/hysteria2/clients/${client}.conf"
    local pfile="/etc/hysteria2/params"
    [[ -f "${cfile}" && -f "${pfile}" ]] || return 0

    local HY2_DOMAIN HY2_PORT HY2_OBFS_PASSWORD
    local CLIENT_PASSWORD
    source "${pfile}"
    CLIENT_PASSWORD=$(grep "^CLIENT_PASSWORD=" "${cfile}" | cut -d= -f2 | tr -d '"')
    [[ -z "${CLIENT_PASSWORD}" ]] && return 0

    local host="${HY2_DOMAIN:-${SUB_DOMAIN}}"
    local obfs_param=""
    if [[ -n "${HY2_OBFS_PASSWORD:-}" ]]; then
        local enc_obfs
        enc_obfs=$(url_encode "${HY2_OBFS_PASSWORD}")
        obfs_param="&obfs=salamander&obfs-password=${enc_obfs}"
    fi
    local enc_pass
    enc_pass=$(url_encode "${CLIENT_PASSWORD}")

    echo "hysteria2://${client}:${enc_pass}@${host}:${HY2_PORT}/?sni=${host}${obfs_param}#${client}-HY2"
}

sync_all() {
    load_sub_params
    mkdir -p "${SUB_ROOT}"
    chmod 711 "${SUB_ROOT}"

    local active_tokens=()
    local count=0

    while IFS='=' read -r client tok; do
        [[ -z "${client}" || "${client}" == \#* || -z "${tok}" ]] && continue
        active_tokens+=("${tok}")

        local uris=()
        local u
        u=$(build_xhttp_uri "${client}")
        [[ -n "${u}" ]] && uris+=("${u}")
        u=$(build_reality_uri "${client}")
        [[ -n "${u}" ]] && uris+=("${u}")
        u=$(build_hy2_uri "${client}")
        [[ -n "${u}" ]] && uris+=("${u}")

        local out_dir="${SUB_ROOT}/${tok}"
        mkdir -p "${out_dir}"
        chmod 755 "${out_dir}"

        local tmp_raw tmp_b64
        tmp_raw=$(mktemp)
        tmp_b64=$(mktemp)

        {
            printf '# profile-title: %s (%s)\n' "${SUB_DOMAIN}" "${client}"
            printf '# profile-update-interval: %s\n' "${UPDATE_INTERVAL_HOURS:-1}"
            printf '# subscription-userinfo: upload=0; download=0; total=0; expire=0\n'
            for line in "${uris[@]}"; do
                printf '%s\n' "${line}"
            done
        } > "${tmp_raw}"

        # Pure base64 feed (URIs only) for legacy clients expecting base64 subscriptions
        {
            for line in "${uris[@]}"; do
                printf '%s\n' "${line}"
            done
        } | base64 -w 0 > "${tmp_b64}"

        mv "${tmp_raw}" "${out_dir}/raw.txt"
        mv "${tmp_b64}" "${out_dir}/sub.b64"
        chmod 644 "${out_dir}/raw.txt" "${out_dir}/sub.b64"
        count=$((count + 1))
    done < "${SUB_TOKENS}"

    # Prune stale token directories not in tokens.conf
    for d in "${SUB_ROOT}"/*; do
        [[ -d "${d}" ]] || continue
        local base keep=false
        base=$(basename "${d}")
        for t in "${active_tokens[@]}"; do
            if [[ "${t}" == "${base}" ]]; then
                keep=true
                break
            fi
        done
        if [[ "${keep}" == "false" ]]; then
            rm -rf "${d}"
        fi
    done

    log_success "Synced ${count} client subscription feeds in ${SUB_ROOT}"
}

list_subscriptions() {
    load_sub_params
    echo ""
    echo -e "${GREEN}=== Client Subscription Feeds ===${NC}"
    echo ""
    if [[ ! -s "${SUB_TOKENS}" ]]; then
        echo -e "  ${YELLOW}No client tokens configured${NC}"
        return
    fi
    while IFS='=' read -r client tok; do
        [[ -z "${client}" || "${client}" == \#* ]] && continue
        local n=0
        [[ -f "${SUB_ROOT}/${tok}/raw.txt" ]] && n=$(grep -c '://' "${SUB_ROOT}/${tok}/raw.txt" || true)
        printf "  %-18s (%d nodes)  https://%s/sub/%s/raw.txt\n" "${client}" "${n}" "${SUB_DOMAIN}" "${tok}"
    done < "${SUB_TOKENS}"
    echo ""
}

main_menu() {
    check_root
    check_os

    while true; do
        echo ""
        echo -e "${GREEN}╔════════════════════════════════════════╗${NC}"
        echo -e "${GREEN}║     VPN Subscriptions Manager          ║${NC}"
        echo -e "${GREEN}╚════════════════════════════════════════╝${NC}"
        echo ""
        if [[ -f "${SUB_PARAMS}" ]]; then
            source "${SUB_PARAMS}"
            echo -e "  Domain:   ${CYAN}${SUB_DOMAIN}${NC}"
            echo -e "  Interval: ${CYAN}${UPDATE_INTERVAL_HOURS}h${NC}"
            echo ""
            echo "  1) Add / ensure client token + sync"
            echo "  2) List all client subscription URLs"
            echo "  3) Sync all subscription feeds now"
            echo "  4) Rotate a client token"
            echo "  5) Revoke a client subscription"
            echo "  6) Rewrite Nginx snippet"
        else
            echo -e "  Status: ${YELLOW}Not initialized${NC}"
            echo ""
            echo "  1) Initialize subscription feeds"
        fi
        echo "  0) Exit"
        echo ""
        read -rp "Select: " choice

        if [[ -f "${SUB_PARAMS}" ]]; then
            case ${choice} in
                1)
                    read -rp "Client name: " cname
                    [[ -n "${cname}" ]] && { ensure_client_token "${cname}" >/dev/null; sync_all; }
                    ;;
                2) list_subscriptions ;;
                3) sync_all ;;
                4)
                    read -rp "Client name to rotate: " cname
                    [[ -n "${cname}" ]] && rotate_client_token "${cname}"
                    ;;
                5)
                    read -rp "Client name to revoke: " cname
                    [[ -n "${cname}" ]] && revoke_client_token "${cname}"
                    ;;
                6) write_nginx_snippet ;;
                0) exit 0 ;;
            esac
        else
            case ${choice} in
                1) init_subscriptions ;;
                0) exit 0 ;;
            esac
        fi
    done
}

case "${1:-}" in
    init) shift; init_subscriptions "$@" ;;
    ensure) shift; check_root; ensure_client_token "$1" ;;
    sync) check_root; sync_all ;;
    list) check_root; list_subscriptions ;;
    rotate) shift; check_root; rotate_client_token "$1" ;;
    revoke) shift; check_root; revoke_client_token "$1" ;;
    *) main_menu ;;
esac
