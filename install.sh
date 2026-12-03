#!/usr/bin/env bash
# ==============================================================================
# QVeil 一键创建代理与多用户热重载运维脚本 (专为 https://github.com/yz9999/QVeil 定制)
# Protocol: qveil/1+h3-pq (Certless Post-Quantum X25519MLKEM768 + HTTP/3 Masquerade)
#
# 一键部署服务端（无需预装 Go，支持 Release 预编译包秒装 + main 源码自动回退编译双保险）：
#   curl -fsSL https://raw.githubusercontent.com/yz9999/QVeil/main/install.sh | sudo bash -s -- -y
#
# 自定义端口与伪装 HTTP/3 域名一键部署：
#   curl -fsSL https://raw.githubusercontent.com/yz9999/QVeil/main/install.sh | \
#     sudo bash -s -- install --port 443 --sni www.cloudflare.com -y
#
# 日常快捷管理命令（安装后已自动注册全局 qveil-ctl）：
#   sudo qveil-ctl show-uri           # 查看所有授权客户端的 qveil:// 一键连接链接
#   sudo qveil-ctl add-user laptop    # 新增用户并通过 SIGHUP 零停机热生效
#   sudo qveil-ctl del-user laptop    # 吊销用户并零停机热生效
#   sudo qveil-ctl status             # 查看运行状态与 /healthz 实时连接指标
#   sudo qveil-ctl logs               # 实时查看服务端日志
#   sudo qveil-ctl uninstall          # 彻底卸载服务、二进制与配置文件
# ==============================================================================

set -euo pipefail

DEFAULT_GH_REPO="yz9999/QVeil"
FALLBACK_GO_VER="1.26.11"

PREFIX="${QVEIL_ROOT_PREFIX:-}"
BIN_DIR="${PREFIX}/usr/local/bin"
ETC_DIR="${PREFIX}/etc/qveil"
SYSTEMD_DIR="${PREFIX}/etc/systemd/system"
SYSCTL_FILE="${PREFIX}/etc/sysctl.d/99-qveil.conf"

SERVER_BIN="${BIN_DIR}/qveil-server"
CLIENT_BIN="${BIN_DIR}/qveil-client"
CTL_BIN="${BIN_DIR}/qveil-ctl"
SERVER_CFG="${ETC_DIR}/server.jsonc"
CLIENT_CFG="${ETC_DIR}/client.jsonc"
PUBKEY_FILE="${ETC_DIR}/public.key"
META_FILE="${ETC_DIR}/node.env"

ACTION="install"
ASSUME_YES=0
GH_REPO="${QVEIL_REPO:-${DEFAULT_GH_REPO}}"
GH_VERSION="${QVEIL_VERSION:-latest}"
GH_BRANCH="${QVEIL_BRANCH:-main}"
LISTEN_PORT=""
SNI_HOST=""
PUBLIC_HOST=""
TX_MBPS="0"
FEC_MODE="auto"
NODE_TAG="QVeil"
CLIENT_URI=""
SOCKS_ADDR="127.0.0.1:1080"
SKIP_SYSTEMD="${QVEIL_SKIP_SYSTEMD:-0}"
CURL_UA_ARGS=()
if [[ -n "${QVEIL_CURL_UA:-}" ]]; then
  CURL_UA_ARGS=(-A "${QVEIL_CURL_UA}")
fi

c_green="\033[32m"
c_cyan="\033[36m"
c_yellow="\033[33m"
c_red="\033[31m"
c_bold="\033[1m"
c_reset="\033[0m"

info()  { printf "${c_cyan}[INFO]${c_reset} %s\n" "$*"; }
ok()    { printf "${c_green}[ OK ]${c_reset} %s\n" "$*"; }
warn()  { printf "${c_yellow}[WARN]${c_reset} %s\n" "$*" >&2; }
die()   { printf "${c_red}[ERR ]${c_reset} %s\n" "$*" >&2; exit 1; }

curl_get() {
  curl "${CURL_UA_ARGS[@]}" "$@"
}

require_root() {
  if [[ -z "${PREFIX}" && "${EUID:-$(id -u)}" -ne 0 ]]; then
    die "请使用 root 权限运行（例如：sudo bash install.sh ...）"
  fi
}

gen_hex8() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 8
  else
    od -An -N8 -tx1 /dev/urandom | tr -d ' \n'
  fi
}

prompt_default() {
  local prompt_text="$1"
  local default_val="$2"
  local reply=""
  if [[ "${ASSUME_YES}" -eq 1 ]]; then
    printf "%s" "${default_val}"
    return 0
  fi
  if [[ -t 1 && -r /dev/tty ]]; then
    printf "%s [%s]: " "${prompt_text}" "${default_val}" > /dev/tty
    read -r reply < /dev/tty || true
  fi
  printf "%s" "${reply:-${default_val}}"
}

detect_goarch() {
  case "$(uname -m)" in
    x86_64|amd64)  printf "amd64" ;;
    aarch64|arm64) printf "arm64" ;;
    *) die "暂不支持的 CPU 架构: $(uname -m)（支持 x86_64 / arm64）" ;;
  esac
}

detect_arch_asset() {
  local goarch
  goarch="$(detect_goarch)"
  if [[ "${goarch}" == "amd64" ]] && [[ -r /proc/cpuinfo ]] && \
     grep -qE '\bavx2\b' /proc/cpuinfo && grep -qE '\bbmi2\b' /proc/cpuinfo; then
    printf "linux-amd64-v3"
  else
    printf "linux-%s" "${goarch}"
  fi
}

detect_public_ip() {
  local ip=""
  for endpoint in "https://api.ipify.org" "https://icanhazip.com" "https://ifconfig.me/ip"; do
    if command -v curl >/dev/null 2>&1; then
      ip="$(curl_get -4fsSL --max-time 3 "${endpoint}" 2>/dev/null | tr -d '[:space:]' || true)"
      [[ -n "${ip}" ]] && { printf "%s" "${ip}"; return 0; }
    fi
  done
  for endpoint in "https://api64.ipify.org" "https://icanhazip.com"; do
    if command -v curl >/dev/null 2>&1; then
      ip="$(curl_get -6fsSL --max-time 3 "${endpoint}" 2>/dev/null | tr -d '[:space:]' || true)"
      [[ -n "${ip}" ]] && { printf "%s" "${ip}"; return 0; }
    fi
  done
  if command -v hostname >/dev/null 2>&1; then
    ip="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  fi
  printf "%s" "${ip:-YOUR_SERVER_IP}"
}

format_uri_host() {
  local h="$1"
  if [[ "${h}" == *:* && "${h}" != \[*\] ]]; then
    printf "[%s]" "${h}"
  else
    printf "%s" "${h}"
  fi
}

urlencode_tag() {
  local raw="$1"
  local out="" i ch hex
  local LC_ALL=C
  for (( i=0; i<${#raw}; i++ )); do
    ch="${raw:i:1}"
    case "${ch}" in
      [a-zA-Z0-9.~_-]) out+="${ch}" ;;
      *) printf -v hex '%%%02X' "'${ch}"; out+="${hex}" ;;
    esac
  done
  printf "%s" "${out}"
}

build_uri() {
  local pubkey="$1" host="$2" port="$3" sni="$4" sid="$5" fec="$6" tx="$7" tag="$8"
  local fmt_host enc_tag query
  fmt_host="$(format_uri_host "${host}")"
  enc_tag="$(urlencode_tag "${tag}")"
  query="fec=${fec}&sid=${sid}&sni=${sni}"
  if [[ -n "${tx}" && "${tx}" != "0" && "${tx}" != "0.0" ]]; then
    query="${query}&tx_mbps=${tx}"
  fi
  printf "qveil://%s@%s:%s?%s#%s" "${pubkey}" "${fmt_host}" "${port}" "${query}" "${enc_tag}"
}

save_self_as_ctl() {
  if [[ -f "${BASH_SOURCE[0]:-}" ]]; then
    install -m 0755 "${BASH_SOURCE[0]}" "${CTL_BIN}"
  else
    # Executed via `curl ... | sudo bash`: fetch install.sh from repo main for `qveil-ctl`
    curl_get -fsSL "https://raw.githubusercontent.com/${GH_REPO}/${GH_BRANCH}/install.sh" -o "${CTL_BIN}" 2>/dev/null && \
      chmod 0755 "${CTL_BIN}" || true
  fi
}

ensure_go_124_or_temp() {
  local work_tmp="$1"
  if command -v go >/dev/null 2>&1; then
    local gv minor
    gv="$(go env GOVERSION 2>/dev/null || go version | awk '{print $3}')"
    minor="$(printf "%s" "${gv}" | sed -E 's/^go1\.([0-9]+).*/\1/' || true)"
    if [[ "${minor}" =~ ^[0-9]+$ && "${minor}" -ge 24 ]]; then
      command -v go
      return 0
    fi
  fi
  local goarch go_tar_url
  goarch="$(detect_goarch)"
  go_tar_url="https://go.dev/dl/go${FALLBACK_GO_VER}.linux-${goarch}.tar.gz"
  info "正在临时拉取官方便携版 Go ${FALLBACK_GO_VER} 工具链用于本地一次性编译（编译后自动清理）..." >&2
  curl_get -fsSL -L "${go_tar_url}" -o "${work_tmp}/go.tar.gz"
  tar -xzf "${work_tmp}/go.tar.gz" -C "${work_tmp}"
  printf "%s/go/bin/go" "${work_tmp}"
}

build_from_github_source_fallback() {
  local work_tmp="$1"
  local src_url="https://github.com/${GH_REPO}/archive/refs/heads/${GH_BRANCH}.tar.gz"
  info "正在从 https://github.com/${GH_REPO} (${GH_BRANCH}) 拉取源码执行零依赖静态编译..."
  local auth_args=()
  if [[ -n "${GITHUB_TOKEN:-}" ]]; then
    auth_args=(-H "Authorization: Bearer ${GITHUB_TOKEN}")
    src_url="https://api.github.com/repos/${GH_REPO}/tarball/${GH_BRANCH}"
  fi
  curl_get -fsSL -L "${auth_args[@]}" "${src_url}" -o "${work_tmp}/src.tar.gz"
  mkdir -p "${work_tmp}/src"
  tar -xzf "${work_tmp}/src.tar.gz" -C "${work_tmp}/src" --strip-components=1

  local go_bin
  go_bin="$(ensure_go_124_or_temp "${work_tmp}")"
  (
    cd "${work_tmp}/src"
    HOME="${work_tmp}" GOCACHE="${work_tmp}/gocache" GOPATH="${work_tmp}/gopath" \
      CGO_ENABLED=0 "${go_bin}" build -trimpath -ldflags="-s -w -buildid=" -o "${SERVER_BIN}" ./cmd/qveil-server
    HOME="${work_tmp}" GOCACHE="${work_tmp}/gocache" GOPATH="${work_tmp}/gopath" \
      CGO_ENABLED=0 "${go_bin}" build -trimpath -ldflags="-s -w -buildid=" -o "${CLIENT_BIN}" ./cmd/qveil-client
  )
  chmod 0755 "${SERVER_BIN}" "${CLIENT_BIN}"
  if [[ ! -x "${CTL_BIN}" && -f "${work_tmp}/src/install.sh" ]]; then
    install -m 0755 "${work_tmp}/src/install.sh" "${CTL_BIN}"
  fi
  save_self_as_ctl
}

install_binaries() {
  mkdir -p "${BIN_DIR}"
  local script_dir=""
  if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
    script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  fi

  # Tier 1: Local pre-built binaries in current/script directory
  for cand_dir in "${PWD}" "${script_dir}" "${PWD}/bin" "${script_dir:+"${script_dir}/bin"}"; do
    [[ -n "${cand_dir}" ]] || continue
    if [[ -x "${cand_dir}/qveil-server" ]]; then
      info "检测到本地二进制 ${cand_dir}/qveil-server，直接安装..."
      install -m 0755 "${cand_dir}/qveil-server" "${SERVER_BIN}"
      if [[ -x "${cand_dir}/qveil-client" ]]; then
        install -m 0755 "${cand_dir}/qveil-client" "${CLIENT_BIN}"
      fi
      save_self_as_ctl
      return 0
    fi
  done

  command -v curl >/dev/null 2>&1 || die "远程拉取需要安装 curl"
  command -v tar  >/dev/null 2>&1 || die "解压归档需要安装 tar"

  local target_arch asset_name work_tmp dl_ok=0
  target_arch="$(detect_arch_asset)"
  work_tmp="$(mktemp -d "${PREFIX:-/tmp}/qveil-setup.XXXXXX")"
  trap 'rm -rf "${work_tmp:-}"' RETURN

  # Tier 2: Pre-compiled static binary from GitHub Releases (https://github.com/yz9999/QVeil/releases)
  for arch_try in "${target_arch}" "linux-amd64"; do
    asset_name="qveil-${arch_try}.tar.gz"
    info "尝试从 GitHub Releases (${GH_REPO} @ ${GH_VERSION}) 下载预编译包 ${asset_name}..."

    if [[ -n "${GITHUB_TOKEN:-}" ]]; then
      local api_url asset_id
      if [[ "${GH_VERSION}" == "latest" ]]; then
        api_url="https://api.github.com/repos/${GH_REPO}/releases/latest"
      else
        api_url="https://api.github.com/repos/${GH_REPO}/releases/tags/${GH_VERSION}"
      fi
      asset_id="$(curl_get -fsSL -H "Authorization: Bearer ${GITHUB_TOKEN}" "${api_url}" 2>/dev/null | \
        grep -B3 "\"name\": \"${asset_name}\"" | grep -m1 '"id":' | tr -dc '0-9' || true)"
      if [[ -n "${asset_id}" ]] && curl_get -fsSL -L \
        -H "Authorization: Bearer ${GITHUB_TOKEN}" \
        -H "Accept: application/octet-stream" \
        "https://api.github.com/repos/${GH_REPO}/releases/assets/${asset_id}" \
        -o "${work_tmp}/${asset_name}" 2>/dev/null; then
        dl_ok=1
        break
      fi
    else
      local pub_url
      if [[ "${GH_VERSION}" == "latest" ]]; then
        pub_url="https://github.com/${GH_REPO}/releases/latest/download/${asset_name}"
      else
        pub_url="https://github.com/${GH_REPO}/releases/download/${GH_VERSION}/${asset_name}"
      fi
      if curl_get -fsSL -L "${pub_url}" -o "${work_tmp}/${asset_name}" 2>/dev/null; then
        dl_ok=1
        break
      fi
    fi
    [[ "${arch_try}" == "linux-amd64" || "${target_arch}" == "linux-arm64" ]] && break
  done

  if [[ "${dl_ok}" -eq 1 ]]; then
    tar -xzf "${work_tmp}/${asset_name}" -C "${work_tmp}"
    local extracted_srv extracted_cli
    extracted_srv="$(find "${work_tmp}" -name "qveil-server" -type f | head -n 1)"
    [[ -n "${extracted_srv}" ]] || die "Release 压缩包内未找到 qveil-server"
    install -m 0755 "${extracted_srv}" "${SERVER_BIN}"
    extracted_cli="$(find "${work_tmp}" -name "qveil-client" -type f | head -n 1 || true)"
    [[ -n "${extracted_cli}" ]] && install -m 0755 "${extracted_cli}" "${CLIENT_BIN}"
    if [[ -f "$(dirname "${extracted_srv}")/install.sh" ]]; then
      install -m 0755 "$(dirname "${extracted_srv}")/install.sh" "${CTL_BIN}"
    fi
    save_self_as_ctl
    return 0
  fi

  # Tier 3: Automatic fallback to pulling https://github.com/yz9999/QVeil main source & building on the spot!
  warn "仓库 ${GH_REPO} 尚未创建 Release 预编译包，自动切换至源码即时静态编译模式..."
  build_from_github_source_fallback "${work_tmp}"
}

apply_kernel_and_firewall() {
  local port="$1"
  mkdir -p "$(dirname "${SYSCTL_FILE}")"
  cat > "${SYSCTL_FILE}" << 'EOF'
# QVeil High-Throughput QUIC/UDP Kernel Buffer Tuning
net.core.rmem_max = 33554432
net.core.wmem_max = 33554432
net.core.rmem_default = 2097152
net.core.wmem_default = 2097152
net.core.netdev_max_backlog = 16384
EOF

  if [[ "${SKIP_SYSTEMD}" -eq 0 && -z "${PREFIX}" ]]; then
    sysctl --system >/dev/null 2>&1 || true

    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
      ufw allow "${port}/udp" >/dev/null 2>&1 || true
      info "已在 UFW 防火墙放行 UDP 端口 ${port}"
    elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
      firewall-cmd --permanent --add-port="${port}/udp" >/dev/null 2>&1 || true
      firewall-cmd --reload >/dev/null 2>&1 || true
      info "已在 Firewalld 放行 UDP 端口 ${port}"
    fi
  fi
}

write_server_systemd() {
  mkdir -p "${SYSTEMD_DIR}"
  cat > "${SYSTEMD_DIR}/qveil-server.service" << EOF
[Unit]
Description=QVeil Go Certless Post-Quantum HTTP/3 Proxy Server (github.com/yz9999/QVeil)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${SERVER_BIN} -c ${SERVER_CFG}
ExecReload=/bin/kill -HUP \$MAINPID
Restart=on-failure
RestartSec=2
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF

  if [[ "${SKIP_SYSTEMD}" -eq 0 && -z "${PREFIX}" ]] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload
    systemctl enable --now qveil-server
    systemctl restart qveil-server
  fi
}

cmd_install_server() {
  require_root
  install_binaries

  local detected_ip
  detected_ip="$(detect_public_ip)"
  PUBLIC_HOST="${PUBLIC_HOST:-$(prompt_default "请输入服务端公网 IP 或绑定的域名" "${detected_ip}")}"
  LISTEN_PORT="${LISTEN_PORT:-$(prompt_default "请输入服务端监听 UDP 端口" "443")}"
  SNI_HOST="${SNI_HOST:-$(prompt_default "请输入伪装与主动探测透明回源的 HTTP/3 域名 (SNI)" "www.cloudflare.com")}"
  TX_MBPS="$(prompt_default "请输入 Brutal 目标带宽 Mbps (0 代表自动 BBR-Lite)" "${TX_MBPS}")"

  local keygen_out priv_key pub_key short_id
  keygen_out="$("${SERVER_BIN}" keygen --host "${PUBLIC_HOST}" --port "${LISTEN_PORT}" --sni "${SNI_HOST}" --tag "${NODE_TAG}")"

  pub_key="$(printf "%s\n" "${keygen_out}" | awk -F': *' '/^\/\/ Public Key/{print $2}' | tr -d '[:space:]')"
  short_id="$(printf "%s\n" "${keygen_out}" | awk -F': *' '/^\/\/ Short ID/{print $2}' | tr -d '[:space:]')"
  priv_key="$(printf "%s\n" "${keygen_out}" | awk -F'"' '/"private_key"/{print $4}' | tr -d '[:space:]')"

  [[ -n "${priv_key}" && -n "${pub_key}" && -n "${short_id}" ]] || die "解析 qveil-server keygen 输出失败"

  mkdir -p "${ETC_DIR}"
  chmod 0700 "${ETC_DIR}"

  cat > "${SERVER_CFG}" << EOF
{
  // QVeil Go Post-Quantum HTTP/3 Server Configuration (https://github.com/yz9999/QVeil)
  "listen": "0.0.0.0:${LISTEN_PORT}",
  "workers": 0,
  "private_key": "${priv_key}",
  "users": [
    {
      "name": "default",
      "short_id": "${short_id}"
    }
  ],
  "masquerade_upstream": "${SNI_HOST}:443",
  "fec_mode": "${FEC_MODE}",
  "fec_k": 4,
  "tx_mbps": ${TX_MBPS},
  "block_private_ips": true,
  "admin_listen": "127.0.0.1:9100"
}
EOF
  chmod 0600 "${SERVER_CFG}"

  printf "%s\n" "${pub_key}" > "${PUBKEY_FILE}"
  chmod 0600 "${PUBKEY_FILE}"

  cat > "${META_FILE}" << EOF
PUBLIC_HOST="${PUBLIC_HOST}"
LISTEN_PORT="${LISTEN_PORT}"
SNI_HOST="${SNI_HOST}"
FEC_MODE="${FEC_MODE}"
TX_MBPS="${TX_MBPS}"
NODE_TAG="${NODE_TAG}"
EOF
  chmod 0600 "${META_FILE}"

  "${SERVER_BIN}" validate -c "${SERVER_CFG}" >/dev/null

  apply_kernel_and_firewall "${LISTEN_PORT}"
  write_server_systemd

  local share_uri
  share_uri="$(build_uri "${pub_key}" "${PUBLIC_HOST}" "${LISTEN_PORT}" "${SNI_HOST}" "${short_id}" "${FEC_MODE}" "${TX_MBPS}" "${NODE_TAG}-default")"
  printf "%s\n" "${share_uri}" > "${ETC_DIR}/default-client.uri"
  chmod 0600 "${ETC_DIR}/default-client.uri"

  printf "\n${c_bold}${c_green}==================== QVeil 代理服务端一键部署完成 ====================${c_reset}\n"
  printf "  项目仓库       : https://github.com/%s\n" "${GH_REPO}"
  printf "  监听地址       : udp://0.0.0.0:%s\n" "${LISTEN_PORT}"
  printf "  伪装回源目标   : %s:443 (免域名 / 免自备证书 / 主动探测透明拼接)\n" "${SNI_HOST}"
  printf "  后量子密钥组   : X25519MLKEM768 (0x11EC) + AES-256-GCM\n"
  printf "  配置文件路径   : %s\n" "${SERVER_CFG}"
  printf "  快捷管理命令   : sudo qveil-ctl {show-uri|add-user|del-user|status|logs|uninstall}\n"
  printf "\n${c_bold}客户端一键连接 URI：${c_reset}\n"
  printf "  ${c_cyan}%s${c_reset}\n\n" "${share_uri}"
  printf "${c_bold}客户端启动命令（提供本地 SOCKS5 TCP + UDP 127.0.0.1:1080）：${c_reset}\n"
  printf "  ./qveil-client -u \"%s\" --socks 127.0.0.1:1080\n" "${share_uri}"
  printf "${c_bold}${c_green}======================================================================${c_reset}\n"
}

cmd_show_uri() {
  require_root
  [[ -f "${SERVER_CFG}" && -f "${PUBKEY_FILE}" && -f "${META_FILE}" ]] || die "尚未检测到已安装的服务端配置 (${SERVER_CFG})"
  # shellcheck disable=SC1090
  source "${META_FILE}"
  local pub_key
  pub_key="$(tr -d '[:space:]' < "${PUBKEY_FILE}")"

  printf "${c_bold}当前已授权客户端链接列表：${c_reset}\n"
  awk '
    /"name"[[:space:]]*:/ {
      line=$0; sub(/.*"name"[[:space:]]*:[[:space:]]*"/, "", line); sub(/".*/, "", line); uname=line
    }
    /"short_id"[[:space:]]*:/ {
      line=$0; sub(/.*"short_id"[[:space:]]*:[[:space:]]*"/, "", line); sub(/".*/, "", line); sid=line
      if (uname != "" && sid != "") { print uname "\t" sid; uname=""; sid="" }
    }
  ' "${SERVER_CFG}" | while IFS=$'\t' read -r uname sid; do
    uri="$(build_uri "${pub_key}" "${PUBLIC_HOST}" "${LISTEN_PORT}" "${SNI_HOST}" "${sid}" "${FEC_MODE}" "${TX_MBPS}" "${NODE_TAG}-${uname}")"
    printf "  [${c_green}%s${c_reset}] %s\n" "${uname}" "${uri}"
  done
}

reload_running_server() {
  "${SERVER_BIN}" validate -c "${SERVER_CFG}" >/dev/null
  if [[ "${SKIP_SYSTEMD}" -eq 0 && -z "${PREFIX}" ]] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet qveil-server; then
    systemctl reload qveil-server
    ok "已通过 SIGHUP 零停机热重载服务端授权列表"
  else
    ok "配置文件通过 qveil-server validate 严格校验"
  fi
}

cmd_add_user() {
  require_root
  local new_user="${1:-}"
  [[ -n "${new_user}" ]] || die "用法: sudo qveil-ctl add-user <用户名>"
  [[ "${new_user}" =~ ^[a-zA-Z0-9._-]+$ ]] || die "用户名仅允许字母、数字、点、下划线或连字符"
  [[ -f "${SERVER_CFG}" && -f "${PUBKEY_FILE}" && -f "${META_FILE}" ]] || die "未找到 ${SERVER_CFG}"

  if grep -q "\"name\"[[:space:]]*:[[:space:]]*\"${new_user}\"" "${SERVER_CFG}"; then
    die "用户 ${new_user} 已存在"
  fi

  local new_sid tmp_cfg
  new_sid="$(gen_hex8)"
  tmp_cfg="$(mktemp "${PREFIX:-/tmp}/qveil-cfg.XXXXXX")"

  awk -v u="${new_user}" -v s="${new_sid}" '
    /"users"[[:space:]]*:[[:space:]]*\[/ {
      print
      print "    {"
      print "      \"name\": \"" u "\","
      print "      \"short_id\": \"" s "\""
      print "    },"
      next
    }
    { print }
  ' "${SERVER_CFG}" > "${tmp_cfg}"

  mv "${tmp_cfg}" "${SERVER_CFG}"
  chmod 0600 "${SERVER_CFG}"
  reload_running_server

  # shellcheck disable=SC1090
  source "${META_FILE}"
  local pub_key uri
  pub_key="$(tr -d '[:space:]' < "${PUBKEY_FILE}")"
  uri="$(build_uri "${pub_key}" "${PUBLIC_HOST}" "${LISTEN_PORT}" "${SNI_HOST}" "${new_sid}" "${FEC_MODE}" "${TX_MBPS}" "${NODE_TAG}-${new_user}")"
  printf "\n${c_bold}新增用户 [%s] 连接 URI：${c_reset}\n  ${c_cyan}%s${c_reset}\n" "${new_user}" "${uri}"
}

cmd_del_user() {
  require_root
  local target_user="${1:-}"
  [[ -n "${target_user}" ]] || die "用法: sudo qveil-ctl del-user <用户名>"
  [[ -f "${SERVER_CFG}" ]] || die "未找到 ${SERVER_CFG}"

  local user_count
  user_count="$(grep -c '"short_id"' "${SERVER_CFG}" || true)"
  [[ "${user_count}" -gt 1 ]] || die "至少需要保留 1 个授权用户，无法删除最后一个用户"

  local tmp_cfg
  tmp_cfg="$(mktemp "${PREFIX:-/tmp}/qveil-cfg.XXXXXX")"
  awk -v target="${target_user}" '
    BEGIN { in_users=0; in_obj=0; buf="" }
    /"users"[[:space:]]*:[[:space:]]*\[/ { in_users=1; print; next }
    in_users && /^[[:space:]]*\],?/ {
      for (i=1; i<=n_kept; i++) {
        if (i < n_kept) {
          printf "%s,\n", kept[i]
        } else {
          printf "%s\n", kept[i]
        }
      }
      in_users=0; n_kept=0; print; next
    }
    in_users {
      if ($0 ~ /\{/) { in_obj=1; buf=$0; next }
      if (in_obj) {
        buf = buf "\n" $0
        if ($0 ~ /\}/) {
          in_obj=0
          sub(/,[[:space:]]*$/, "", buf)
          if (buf !~ ("\"name\"[[:space:]]*:[[:space:]]*\"" target "\"")) {
            kept[++n_kept] = buf
          }
          buf=""
        }
      }
      next
    }
    { print }
  ' "${SERVER_CFG}" > "${tmp_cfg}"

  mv "${tmp_cfg}" "${SERVER_CFG}"
  chmod 0600 "${SERVER_CFG}"
  reload_running_server
  ok "已移除用户 ${target_user}"
}

cmd_install_client() {
  require_root
  install_binaries
  [[ -x "${CLIENT_BIN}" ]] || die "未找到 ${CLIENT_BIN}"
  [[ -n "${CLIENT_URI}" ]] || CLIENT_URI="$(prompt_default "请粘贴服务端生成的 qveil:// 链接" "")"
  [[ "${CLIENT_URI}" == qveil://* ]] || die "必须提供以 qveil:// 开头的有效连接链接"

  mkdir -p "${ETC_DIR}" "${SYSTEMD_DIR}"
  cat > "${CLIENT_CFG}" << EOF
{
  "uri": "${CLIENT_URI}",
  "socks_listen": "${SOCKS_ADDR}"
}
EOF
  chmod 0600 "${CLIENT_CFG}"

  cat > "${SYSTEMD_DIR}/qveil-client.service" << EOF
[Unit]
Description=QVeil Go Local SOCKS5 (TCP + UDP Associate) Tunnel Client
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${CLIENT_BIN} -c ${CLIENT_CFG}
Restart=on-failure
RestartSec=2
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

  if [[ "${SKIP_SYSTEMD}" -eq 0 && -z "${PREFIX}" ]] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload
    systemctl enable --now qveil-client
    systemctl restart qveil-client
  fi
  ok "QVeil 本地 SOCKS5 (TCP + UDP) 客户端服务已部署并监听于 socks5://${SOCKS_ADDR}"
}

cmd_uninstall() {
  require_root
  if [[ "${SKIP_SYSTEMD}" -eq 0 && -z "${PREFIX}" ]] && command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now qveil-server >/dev/null 2>&1 || true
    systemctl disable --now qveil-client >/dev/null 2>&1 || true
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  rm -f "${SYSTEMD_DIR}/qveil-server.service" "${SYSTEMD_DIR}/qveil-client.service" "${SYSCTL_FILE}"
  rm -f "${SERVER_BIN}" "${CLIENT_BIN}" "${CTL_BIN}"
  rm -rf "${ETC_DIR}"
  ok "已彻底卸载 QVeil 服务、二进制与配置文件"
}

print_help() {
  cat << 'EOF'
用法:
  sudo bash install.sh [命令] [选项]

命令:
  install                一键安装并启动 QVeil 服务端（默认绑定仓库 yz9999/QVeil）
  client                 一键部署本地 SOCKS5 (TCP + UDP) 客户端 systemd 服务
  show-uri               显示当前所有授权用户的 qveil:// 分享链接
  add-user <用户名>       新增用户 short_id 并通过 SIGHUP 零停机热生效
  del-user <用户名>       吊销指定用户并通过 SIGHUP 零停机热生效
  reload                 校验配置并发送 SIGHUP 热重载信号
  status                 查看服务端 systemd 运行状态与健康检查
  logs                   实时追踪服务端运行日志
  uninstall              停止并清理 QVeil 二进制、systemd 单元与配置文件

常用选项:
  --repo <owner/repo>    指定 GitHub 仓库（默认 yz9999/QVeil）
  --version <tag>        指定 Release 标签版本（默认 latest）
  --host <IP或域名>       指定生成 qveil:// 链接使用的服务端公网地址（默认自动探测）
  --port <UDP端口>        指定服务端监听 UDP 端口（默认 443）
  --sni <域名>           指定伪装与主动探测透明回源的真实 HTTP/3 域名（默认 www.cloudflare.com）
  --tx-mbps <速率>        Brutal 恒定目标速率 Mbps（默认 0 启用自适应 BBR-Lite）
  --fec <auto|always|off> 自适应异或前向纠错策略（默认 auto）
  --tag <节点名称>        客户端节点显示名称前缀（默认 QVeil）
  --uri <qveil://...>    client 模式下使用的服务端连接 URI
  --socks <IP:Port>      client 模式下本地 SOCKS5 监听地址（默认 127.0.0.1:1080）
  -y, --yes              全程使用默认值/命令行参数，跳过交互式提问
EOF
}

if [[ $# -gt 0 ]]; then
  case "$1" in
    install|client|show-uri|add-user|del-user|reload|status|logs|uninstall|help|-h|--help)
      ACTION="$1"
      shift
      ;;
  esac
fi

POSITIONAL=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo)     GH_REPO="$2"; shift 2 ;;
    --version)  GH_VERSION="$2"; shift 2 ;;
    --host)     PUBLIC_HOST="$2"; shift 2 ;;
    --port)     LISTEN_PORT="$2"; shift 2 ;;
    --sni)      SNI_HOST="$2"; shift 2 ;;
    --tx-mbps)  TX_MBPS="$2"; shift 2 ;;
    --fec)      FEC_MODE="$2"; shift 2 ;;
    --tag)      NODE_TAG="$2"; shift 2 ;;
    --uri)      CLIENT_URI="$2"; shift 2 ;;
    --socks)    SOCKS_ADDR="$2"; shift 2 ;;
    -y|--yes)   ASSUME_YES=1; shift ;;
    -h|--help)  ACTION="help"; shift ;;
    *)          POSITIONAL+=("$1"); shift ;;
  esac
done

case "${ACTION}" in
  install)   cmd_install_server ;;
  client)    cmd_install_client ;;
  show-uri)  cmd_show_uri ;;
  add-user)  cmd_add_user "${POSITIONAL[0]:-}" ;;
  del-user)  cmd_del_user "${POSITIONAL[0]:-}" ;;
  reload)    require_root; reload_running_server ;;
  status)
    systemctl status qveil-server --no-pager || true
    if command -v curl >/dev/null 2>&1; then
      printf "\nHealthz: "
      curl -fsSL --max-time 2 http://127.0.0.1:9100/healthz 2>/dev/null || printf "(admin endpoint disabled or unreachable)\n"
    fi
    ;;
  logs)      journalctl -u qveil-server -f ;;
  uninstall) cmd_uninstall ;;
  help|*)    print_help ;;
esac
