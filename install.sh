#!/usr/bin/env bash
# ==============================================================================
# QVeil 最高防护版一键部署、低延迟 SNI 自动优选、跳端口换 DCID 与 TCP+UDP 双栈脚本
# Repository: https://github.com/yz9999/QVeil
# Protocol  : qveil/1+h3-pq (Strict 1-RTT X25519MLKEM768 + Chrome JA4 + DCID Hop + Dual-Stack)
#
# 一键全自动最高防护部署（自动随机高位双栈主端口 + 4000 跳跃端口 + 就近低延迟 SNI 优选）：
#   curl -fsSL https://raw.githubusercontent.com/yz9999/QVeil/main/install.sh | sudo bash -s -- -y
#
# 自定义端口跳跃范围与跳变间隔部署：
#   curl -fsSL https://raw.githubusercontent.com/yz9999/QVeil/main/install.sh | \
#     sudo bash -s -- install --hop-range 30000-35000 --hop-int 15-40 -y
#
# 日常快捷管理命令（安装后已自动注册全局 qveil-ctl）：
#   sudo qveil-ctl show-uri                  # 查看所有用户的 qveil:// 链接（含双栈与跳跃参数）
#   sudo qveil-ctl probe-sni                 # 实测本机到各大 HTTP/3 源站 RTT 并推荐最低延迟 SNI
#   sudo qveil-ctl set-hop random 15-35      # 一键重新随机更换端口跳跃区间与跳变秒数
#   sudo qveil-ctl change-port               # 一键更换主监听随机安全高位 TCP+UDP 双栈端口
#   sudo qveil-ctl add-user laptop           # 新增用户并通过 SIGHUP 零停机热生效
#   sudo qveil-ctl del-user laptop           # 吊销用户并零停机热生效
#   sudo qveil-ctl status                    # 查看运行状态与实时跳端口/换 DCID/双栈回退指标
#   sudo qveil-ctl uninstall                 # 彻底卸载服务、清理端口跳跃转发规则与配置
# ==============================================================================

set -euo pipefail

DEFAULT_GH_REPO="yz9999/QVeil"
FALLBACK_GO_VER="1.26.11"
RANDOM_PORT_MIN=20000
RANDOM_PORT_MAX=59999

# 明确屏蔽的高危/常见 Web、CDN、代理、面板、数据库与系统端口集合（此外所有 <1024 特权端口一律屏蔽）
BLOCKED_PORTS_LIST=" 80 81 443 1080 1088 1194 1433 1521 1701 1723 1883 2049 2052 2053 2082 2083 2086 2087 2095 2096 2375 2376 3000 3128 3306 3389 4500 5000 5060 5432 5672 5900 6379 6443 7000 7890 7891 8000 8008 8080 8081 8088 8181 8443 8880 8888 9000 9090 9091 9100 9200 9443 10000 11211 27017 51820 "

# 候选 HTTP/3 + TLS 1.3 双栈权威源站列表（用于对抗跨层 RTT 差值主动探测指纹）
SNI_CANDIDATES=("www.cloudflare.com" "www.microsoft.com" "www.apple.com" "dl.google.com" "aws.amazon.com")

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
HOP_RANGE=""
HOP_INTERVAL="15-40"
HOP_BACKEND="kernel"
TRANSPORT_MODE="auto"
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

is_blocked_port() {
  local p="$1"
  [[ "${p}" =~ ^[0-9]+$ ]] || return 0
  if (( p < 1024 || p > 65535 )); then
    return 0
  fi
  if [[ "${BLOCKED_PORTS_LIST}" == *" ${p} "* ]]; then
    return 0
  fi
  return 1
}

# 同时检查 TCP 与 UDP 端口占用（主监听端口同时承载 UDP HTTP/3 与 TCP TLS 1.3 双栈伪装）
is_port_in_use() {
  local p="$1"
  if command -v ss >/dev/null 2>&1; then
    if ss -tuln 2>/dev/null | awk '{print $5}' | grep -qE "[:.]${p}$"; then
      return 0
    fi
  elif command -v netstat >/dev/null 2>&1; then
    if netstat -tuln 2>/dev/null | awk '{print $4}' | grep -qE "[:.]${p}$"; then
      return 0
    fi
  fi
  return 1
}

pick_random_safe_port() {
  local span=$(( RANDOM_PORT_MAX - RANDOM_PORT_MIN + 1 ))
  local attempt rand_num cand
  for (( attempt=0; attempt<64; attempt++ )); do
    rand_num="$(od -An -N2 -tu2 /dev/urandom | tr -d '[:space:]')"
    cand=$(( RANDOM_PORT_MIN + (rand_num % span) ))
    if ! is_blocked_port "${cand}" && ! is_port_in_use "${cand}"; then
      printf "%s" "${cand}"
      return 0
    fi
  done
  printf "38492"
}

# 在 [28000, 46999] 安全无黑名单纯净区间内随机生成 4000 个连续端口跳跃范围（避开 27017 与 51820）
pick_random_hop_range() {
  local rand_num base_start
  rand_num="$(od -An -N2 -tu2 /dev/urandom | tr -d '[:space:]')"
  base_start=$(( 28000 + (rand_num % 15000) ))
  base_start=$(( (base_start / 100) * 100 ))
  printf "%d-%d" "${base_start}" "$(( base_start + 3999 ))"
}

# 实测本机 VPS 到各大 HTTP/3 + TLS 1.3 权威站点的真实 :443 握手 RTT，自动优选同机房/最低延迟源站
# 以抵御 NDSS 2025 跨层 RTT 差值（TLS RTT vs TCP SYN RTT）主动探测指纹分析！
probe_best_local_sni() {
  local verbose="${1:-0}"
  local best_host="www.cloudflare.com"
  local best_us=999999999
  if ! command -v curl >/dev/null 2>&1; then
    printf "%s" "${best_host}"
    return 0
  fi

  local cand t_sec t_us
  for cand in "${SNI_CANDIDATES[@]}"; do
    t_sec="$(curl_get -4 -o /dev/null -s -w '%{time_connect}' --connect-timeout 1 --max-time 2 "https://${cand}" 2>/dev/null || true)"
    if [[ "${t_sec}" =~ ^([0-9]+)\.([0-9]+)$ ]]; then
      local sec_part="${BASH_REMATCH[1]}"
      local frac_part="${BASH_REMATCH[2]}000000"
      frac_part="${frac_part:0:6}"
      t_us=$(( 10#${sec_part} * 1000000 + 10#${frac_part} ))
      if (( t_us > 0 )); then
        if [[ "${verbose}" -eq 1 ]]; then
          printf "  %-22s TCP :443 RTT = %d.%02d ms\n" "${cand}" "$(( t_us / 1000 ))" "$(( (t_us % 1000) / 10 ))" >&2
        fi
        if (( t_us < best_us )); then
          best_us="${t_us}"
          best_host="${cand}"
        fi
      fi
    fi
  done
  printf "%s" "${best_host}"
}

validate_hop_range_spec() {
  local spec="$1"
  if [[ "${spec}" == "off" || "${spec}" == "none" ]]; then
    return 0
  fi
  if [[ ! "${spec}" =~ ^([0-9]{4,5})-([0-9]{4,5})$ ]]; then
    die "端口跳跃范围格式应为 起始端口-结束端口（如 30000-34000）或 off，当前值: ${spec}"
  fi
  local lo="${BASH_REMATCH[1]}"
  local hi="${BASH_REMATCH[2]}"
  if (( lo < 1024 || hi > 65535 || lo >= hi )); then
    die "端口跳跃范围必须在 1024~65535 之间且起始小于结束（禁止包含 <1024 的 80/443 等端口）"
  fi
  if (( lo <= 10000 && hi >= 8000 )); then
    die "端口跳跃范围 ${spec} 覆盖了 8000~10000 常见 Web/代理屏蔽段（含 8080/8443），请选用 >=20000 的高位区间"
  fi
}

resolve_valid_listen_port() {
  local req="${1:-}"
  local exclude_port="${2:-}"
  local default_rand
  default_rand="$(pick_random_safe_port)"
  while [[ -n "${exclude_port}" && "${default_rand}" == "${exclude_port}" ]]; do
    default_rand="$(pick_random_safe_port)"
  done

  if [[ -n "${req}" ]]; then
    if [[ "${req}" == "random" || "${req}" == "rand" || "${req}" == "0" ]]; then
      printf "%s" "${default_rand}"
      return 0
    fi
    if is_blocked_port "${req}"; then
      die "端口 ${req} 已被安全策略屏蔽（禁止使用 <1024 及 80/443/8080/8443 等常见端口），请改用高位端口或 --port random"
    fi
    printf "%s" "${req}"
    return 0
  fi

  if [[ "${ASSUME_YES}" -eq 1 ]] || ! [[ -t 1 && -r /dev/tty ]]; then
    printf "%s" "${default_rand}"
    return 0
  fi

  local ans=""
  while true; do
    printf "请输入服务端主监听 TCP+UDP 双栈端口 (回车采用随机安全端口，已屏蔽 80/443/8080 等) [%s]: " "${default_rand}" > /dev/tty
    read -r ans < /dev/tty || true
    ans="${ans:-${default_rand}}"
    if [[ "${ans}" == "random" || "${ans}" == "rand" ]]; then
      printf "%s" "${default_rand}"
      return 0
    fi
    if is_blocked_port "${ans}"; then
      printf "${c_yellow}[WARN]${c_reset} 端口 %s 属于已屏蔽常见端口，请重新输入！\n" "${ans}" > /dev/tty
      continue
    fi
    if is_port_in_use "${ans}"; then
      printf "${c_yellow}[WARN]${c_reset} 本机端口 %s 已被占用，请更换其他端口！\n" "${ans}" > /dev/tty
      continue
    fi
    printf "%s" "${ans}"
    return 0
  done
}

resolve_valid_hop_range() {
  local req="${1:-}"
  local default_hop
  default_hop="$(pick_random_hop_range)"

  if [[ -n "${req}" ]]; then
    if [[ "${req}" == "random" || "${req}" == "rand" ]]; then
      printf "%s" "${default_hop}"
      return 0
    fi
    validate_hop_range_spec "${req}"
    printf "%s" "${req}"
    return 0
  fi

  if [[ "${ASSUME_YES}" -eq 1 ]] || ! [[ -t 1 && -r /dev/tty ]]; then
    printf "%s" "${default_hop}"
    return 0
  fi

  local ans=""
  while true; do
    printf "请输入防封锁端口跳跃 UDP 范围 (输入 off 关闭，直接回车使用随机区间) [%s]: " "${default_hop}" > /dev/tty
    read -r ans < /dev/tty || true
    ans="${ans:-${default_hop}}"
    if [[ "${ans}" == "random" || "${ans}" == "rand" ]]; then
      printf "%s" "${default_hop}"
      return 0
    fi
    if [[ "${ans}" == "off" || "${ans}" == "none" ]]; then
      printf "off"
      return 0
    fi
    if [[ "${ans}" =~ ^([0-9]{4,5})-([0-9]{4,5})$ ]]; then
      local lo="${BASH_REMATCH[1]}" hi="${BASH_REMATCH[2]}"
      if (( lo >= 1024 && hi <= 65535 && lo < hi )) && ! (( lo <= 10000 && hi >= 8000 )); then
        printf "%s" "${ans}"
        return 0
      fi
    fi
    printf "${c_yellow}[WARN]${c_reset} 请输入 20000-59999 内合法的 起始-结束 区间（如 %s）或 off！\n" "${default_hop}" > /dev/tty
  done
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
  local pubkey="$1" host="$2" port="$3" sni="$4" sid="$5" fec="$6" tx="$7" hop_r="$8" hop_i="$9" mode_v="${10}" tag="${11}"
  local fmt_host enc_tag query
  fmt_host="$(format_uri_host "${host}")"
  enc_tag="$(urlencode_tag "${tag}")"
  query="fec=${fec}"
  if [[ -n "${hop_r}" && "${hop_r}" != "off" && "${hop_r}" != "none" ]]; then
    query="${query}&hop=${hop_r}&hop_int=${hop_i:-15-40}"
  fi
  query="${query}&mode=${mode_v:-auto}&sid=${sid}&sni=${sni}"
  if [[ -n "${tx}" && "${tx}" != "0" && "${tx}" != "0.0" ]]; then
    query="${query}&tx_mbps=${tx}"
  fi
  printf "qveil://%s@%s:%s?%s#%s" "${pubkey}" "${fmt_host}" "${port}" "${query}" "${enc_tag}"
}

save_self_as_ctl() {
  if [[ -f "${BASH_SOURCE[0]:-}" ]]; then
    install -m 0755 "${BASH_SOURCE[0]}" "${CTL_BIN}"
  else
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
  info "正在临时拉取官方便携版 Go ${FALLBACK_GO_VER} 工具链用于本地一次性编译..." >&2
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
    mkdir -p "${work_tmp}/gotmp"
    HOME="${work_tmp}" GOTMPDIR="${work_tmp}/gotmp" GOCACHE="${work_tmp}/gocache" GOPATH="${work_tmp}/gopath" \
      CGO_ENABLED=0 "${go_bin}" build -trimpath -ldflags="-s -w -buildid=" -o "${SERVER_BIN}" ./cmd/qveil-server
    HOME="${work_tmp}" GOTMPDIR="${work_tmp}/gotmp" GOCACHE="${work_tmp}/gocache" GOPATH="${work_tmp}/gopath" \
      CGO_ENABLED=0 "${go_bin}" build -trimpath -ldflags="-s -w -buildid=" -o "${CLIENT_BIN}" ./cmd/qveil-client
  )
  chmod 0755 "${SERVER_BIN}" "${CLIENT_BIN}"
  save_self_as_ctl
}

install_binaries() {
  mkdir -p "${BIN_DIR}"
  local script_dir=""
  if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
    script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  fi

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

  for arch_try in "${target_arch}" "linux-amd64"; do
    asset_name="qveil-${arch_try}.tar.gz"
    info "正在从 GitHub Releases (${GH_REPO} @ ${GH_VERSION}) 下载预编译包 ${asset_name}..."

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
    save_self_as_ctl
    return 0
  fi

  warn "未检测到可用 Release 预编译资产，自动切换至源码即时静态编译模式..."
  build_from_github_source_fallback "${work_tmp}"
}

clear_hop_redirect_rules() {
  if [[ "${SKIP_SYSTEMD}" -ne 0 || -n "${PREFIX}" ]]; then
    return 0
  fi
  if command -v nft >/dev/null 2>&1; then
    nft delete table inet qveil_hop >/dev/null 2>&1 || true
  fi
  for ipt in iptables ip6tables; do
    if command -v "${ipt}" >/dev/null 2>&1; then
      while "${ipt}" -t nat -D PREROUTING -p udp -j QVEIL_HOP >/dev/null 2>&1; do :; done
      "${ipt}" -t nat -F QVEIL_HOP >/dev/null 2>&1 || true
      "${ipt}" -t nat -X QVEIL_HOP >/dev/null 2>&1 || true
    fi
  done
}

setup_kernel_hop_redirect() {
  local main_port="$1"
  local hop_spec="$2"
  [[ -n "${hop_spec}" && "${hop_spec}" != "off" && "${hop_spec}" != "none" ]] || return 0
  [[ "${hop_spec}" =~ ^([0-9]+)-([0-9]+)$ ]] || return 1
  local hop_lo="${BASH_REMATCH[1]}"
  local hop_hi="${BASH_REMATCH[2]}"

  if [[ "${SKIP_SYSTEMD}" -ne 0 || -n "${PREFIX}" ]]; then
    return 0
  fi

  clear_hop_redirect_rules

  if command -v nft >/dev/null 2>&1; then
    if nft -f - >/dev/null 2>&1 << EOF
table inet qveil_hop {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    udp dport { ${main_port}, 27017, 51820 } return
    udp dport ${hop_lo}-${hop_hi} redirect to :${main_port}
  }
}
EOF
    then
      info "已通过 nftables 启用 UDP 端口跳跃内核重定向 (${hop_lo}-${hop_hi} -> ${main_port})"
      return 0
    fi
  fi

  if command -v iptables >/dev/null 2>&1; then
    if iptables -t nat -N QVEIL_HOP >/dev/null 2>&1 && \
       iptables -t nat -A QVEIL_HOP -p udp --dport "${main_port}" -j RETURN && \
       iptables -t nat -A QVEIL_HOP -p udp --dport 27017 -j RETURN && \
       iptables -t nat -A QVEIL_HOP -p udp --dport 51820 -j RETURN && \
       iptables -t nat -A QVEIL_HOP -p udp --dport "${hop_lo}:${hop_hi}" -j REDIRECT --to-ports "${main_port}" && \
       iptables -t nat -A PREROUTING -p udp -j QVEIL_HOP; then
      if command -v ip6tables >/dev/null 2>&1; then
        ip6tables -t nat -N QVEIL_HOP >/dev/null 2>&1 || true
        ip6tables -t nat -A QVEIL_HOP -p udp --dport "${main_port}" -j RETURN >/dev/null 2>&1 || true
        ip6tables -t nat -A QVEIL_HOP -p udp --dport 27017 -j RETURN >/dev/null 2>&1 || true
        ip6tables -t nat -A QVEIL_HOP -p udp --dport 51820 -j RETURN >/dev/null 2>&1 || true
        ip6tables -t nat -A QVEIL_HOP -p udp --dport "${hop_lo}:${hop_hi}" -j REDIRECT --to-ports "${main_port}" >/dev/null 2>&1 || true
        ip6tables -t nat -A PREROUTING -p udp -j QVEIL_HOP >/dev/null 2>&1 || true
      fi
      info "已通过 iptables 启用 UDP 端口跳跃内核重定向 (${hop_lo}:${hop_hi} -> ${main_port})"
      return 0
    fi
  fi

  return 1
}

open_firewall_ports() {
  local main_port="$1"
  local hop_spec="${2:-off}"
  if [[ "${SKIP_SYSTEMD}" -eq 0 && -z "${PREFIX}" ]]; then
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
      ufw allow "${main_port}/udp" >/dev/null 2>&1 || true
      ufw allow "${main_port}/tcp" >/dev/null 2>&1 || true
      if [[ "${hop_spec}" =~ ^([0-9]+)-([0-9]+)$ ]]; then
        ufw allow "${BASH_REMATCH[1]}:${BASH_REMATCH[2]}/udp" >/dev/null 2>&1 || true
      fi
      info "已在 UFW 放行主端口 TCP+UDP 双栈流量及跳跃端口段 UDP 流量"
    elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
      firewall-cmd --permanent --add-port="${main_port}/udp" >/dev/null 2>&1 || true
      firewall-cmd --permanent --add-port="${main_port}/tcp" >/dev/null 2>&1 || true
      if [[ "${hop_spec}" =~ ^([0-9]+)-([0-9]+)$ ]]; then
        firewall-cmd --permanent --add-port="${BASH_REMATCH[1]}-${BASH_REMATCH[2]}/udp" >/dev/null 2>&1 || true
      fi
      firewall-cmd --reload >/dev/null 2>&1 || true
      info "已在 Firewalld 放行主端口 TCP+UDP 双栈流量及跳跃端口段 UDP 流量"
    fi
  fi
}

apply_kernel_sysctl() {
  mkdir -p "$(dirname "${SYSCTL_FILE}")"
  cat > "${SYSCTL_FILE}" << 'EOF'
# QVeil High-Throughput QUIC/UDP & TCP Dual-Stack Kernel Buffer Tuning
net.core.rmem_max = 33554432
net.core.wmem_max = 33554432
net.core.rmem_default = 2097152
net.core.wmem_default = 2097152
net.core.netdev_max_backlog = 16384
EOF
  if [[ "${SKIP_SYSTEMD}" -eq 0 && -z "${PREFIX}" ]]; then
    sysctl --system >/dev/null 2>&1 || true
  fi
}

write_server_config_file() {
  local listen_p="$1" native_hop="$2" priv_k="$3" users_block="$4" sni_h="$5" fec_m="$6" tx_m="$7"
  mkdir -p "${ETC_DIR}"
  chmod 0700 "${ETC_DIR}"
  local hop_line=""
  if [[ -n "${native_hop}" ]]; then
    hop_line="  \"hop_ports\": \"${native_hop}\","$'\n'
  fi
  cat > "${SERVER_CFG}" << EOF
{
  // QVeil Maximum-Protection Dual-Stack (UDP HTTP/3 + TCP TLS 1.3) Server Config (https://github.com/yz9999/QVeil)
  "listen": "0.0.0.0:${listen_p}",
${hop_line}  "disable_tcp": false,
  "enable_0rtt": false,
  "workers": 0,
  "private_key": "${priv_k}",
  "users": [
${users_block}
  ],
  "masquerade_upstream": "${sni_h}:443",
  "fec_mode": "${fec_m}",
  "fec_k": 4,
  "tx_mbps": ${tx_m},
  "block_private_ips": true,
  "admin_listen": "127.0.0.1:9100"
}
EOF
  chmod 0600 "${SERVER_CFG}"
}

save_meta_env() {
  cat > "${META_FILE}" << EOF
PUBLIC_HOST="${PUBLIC_HOST}"
LISTEN_PORT="${LISTEN_PORT}"
HOP_RANGE="${HOP_RANGE}"
HOP_INTERVAL="${HOP_INTERVAL}"
HOP_BACKEND="${HOP_BACKEND}"
TRANSPORT_MODE="${TRANSPORT_MODE}"
SNI_HOST="${SNI_HOST}"
FEC_MODE="${FEC_MODE}"
TX_MBPS="${TX_MBPS}"
NODE_TAG="${NODE_TAG}"
EOF
  chmod 0600 "${META_FILE}"
}

write_server_systemd() {
  mkdir -p "${SYSTEMD_DIR}"
  cat > "${SYSTEMD_DIR}/qveil-server.service" << EOF
[Unit]
Description=QVeil Go Certless Post-Quantum Dual-Stack Proxy Server (github.com/yz9999/QVeil)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStartPre=-${CTL_BIN} apply-hop-rules
ExecStart=${SERVER_BIN} -c ${SERVER_CFG}
ExecReload=/bin/kill -HUP \$MAINPID
ExecStopPost=-${CTL_BIN} clear-hop-rules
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

cmd_apply_hop_rules() {
  [[ -f "${META_FILE}" ]] || exit 0
  # shellcheck disable=SC1090
  source "${META_FILE}"
  if [[ "${HOP_BACKEND:-kernel}" == "kernel" && -n "${HOP_RANGE:-}" && "${HOP_RANGE}" != "off" ]]; then
    setup_kernel_hop_redirect "${LISTEN_PORT}" "${HOP_RANGE}" || true
  fi
}

cmd_probe_sni() {
  info "正在实测本机 VPS 到候选 HTTP/3 + TLS 1.3 权威源站的网络握手延迟..."
  local best
  best="$(probe_best_local_sni 1)"
  ok "推荐使用跨层 RTT 差值最小的就近伪装源站: ${best}"
}

cmd_install_server() {
  require_root
  if [[ -n "${LISTEN_PORT}" ]]; then
    LISTEN_PORT="$(resolve_valid_listen_port "${LISTEN_PORT}")"
  fi
  if [[ -n "${HOP_RANGE}" ]]; then
    HOP_RANGE="$(resolve_valid_hop_range "${HOP_RANGE}")"
  fi

  install_binaries

  local detected_ip best_sni
  detected_ip="$(detect_public_ip)"
  PUBLIC_HOST="${PUBLIC_HOST:-$(prompt_default "请输入服务端公网 IP 或绑定的域名" "${detected_ip}")}"
  if [[ -z "${LISTEN_PORT}" ]]; then
    LISTEN_PORT="$(resolve_valid_listen_port "")"
  fi
  if [[ -z "${HOP_RANGE}" ]]; then
    HOP_RANGE="$(resolve_valid_hop_range "")"
  fi

  if [[ -z "${SNI_HOST}" || "${SNI_HOST}" == "auto" ]]; then
    info "正在自动探测离当前 VPS 延迟最低的同区域 HTTP/3 伪装源站 (抗跨层 RTT 指纹分析)..."
    best_sni="$(probe_best_local_sni 0)"
    if [[ "${SNI_HOST}" == "auto" ]]; then
      SNI_HOST="${best_sni}"
    else
      SNI_HOST="$(prompt_default "请输入远端伪装与主动探测透明回源的域名 (已自动优选最低 RTT)" "${best_sni}")"
    fi
  fi
  TX_MBPS="$(prompt_default "请输入 Brutal 目标带宽 Mbps (0 代表自动 BBR-Lite)" "${TX_MBPS}")"

  local keygen_out priv_key pub_key short_id
  keygen_out="$("${SERVER_BIN}" keygen --host "${PUBLIC_HOST}" --port "${LISTEN_PORT}" --sni "${SNI_HOST}" --tag "${NODE_TAG}")"
  pub_key="$(printf "%s\n" "${keygen_out}" | awk -F': *' '/^\/\/ Public Key/{print $2}' | tr -d '[:space:]')"
  short_id="$(printf "%s\n" "${keygen_out}" | awk -F': *' '/^\/\/ Short ID/{print $2}' | tr -d '[:space:]')"
  priv_key="$(printf "%s\n" "${keygen_out}" | awk -F'"' '/"private_key"/{print $4}' | tr -d '[:space:]')"
  [[ -n "${priv_key}" && -n "${pub_key}" && -n "${short_id}" ]] || die "解析 qveil-server keygen 输出失败"

  local native_hop_cfg=""
  HOP_BACKEND="off"
  if [[ "${HOP_RANGE}" != "off" && "${HOP_RANGE}" != "none" ]]; then
    if setup_kernel_hop_redirect "${LISTEN_PORT}" "${HOP_RANGE}"; then
      HOP_BACKEND="kernel"
    else
      local h_lo="${HOP_RANGE%-*}"
      HOP_RANGE="${h_lo}-$(( h_lo + 31 ))"
      native_hop_cfg="${HOP_RANGE}"
      HOP_BACKEND="native"
      warn "当前系统不支持内核 NAT 转发，已自动切换为 Go 原生多套接字端口跳跃池 (${HOP_RANGE})"
    fi
  fi

  local default_user_json
  default_user_json=$(printf '    {\n      "name": "default",\n      "short_id": "%s"\n    }' "${short_id}")
  write_server_config_file "${LISTEN_PORT}" "${native_hop_cfg}" "${priv_key}" "${default_user_json}" "${SNI_HOST}" "${FEC_MODE}" "${TX_MBPS}"

  printf "%s\n" "${pub_key}" > "${PUBKEY_FILE}"
  chmod 0600 "${PUBKEY_FILE}"
  save_meta_env

  "${SERVER_BIN}" validate -c "${SERVER_CFG}" >/dev/null
  apply_kernel_sysctl
  open_firewall_ports "${LISTEN_PORT}" "${HOP_RANGE}"
  write_server_systemd

  local share_uri
  share_uri="$(build_uri "${pub_key}" "${PUBLIC_HOST}" "${LISTEN_PORT}" "${SNI_HOST}" "${short_id}" "${FEC_MODE}" "${TX_MBPS}" "${HOP_RANGE}" "${HOP_INTERVAL}" "${TRANSPORT_MODE}" "${NODE_TAG}-default")"
  printf "%s\n" "${share_uri}" > "${ETC_DIR}/default-client.uri"
  chmod 0600 "${ETC_DIR}/default-client.uri"

  printf "\n${c_bold}${c_green}==================== QVeil 最高防护版服务端一键部署完成 ====================${c_reset}\n"
  printf "  项目仓库       : https://github.com/%s\n" "${GH_REPO}"
  printf "  双栈主监听端口 : 0.0.0.0:%s (同时监听 UDP HTTP/3 + TCP TLS 1.3 自动防阻断回退)\n" "${LISTEN_PORT}"
  if [[ "${HOP_RANGE}" != "off" ]]; then
    printf "  端口+DCID 跳跃 : UDP %s (每 %ss 四元组与外部 DCID 同步无关联轮换, 模式=%s)\n" "${HOP_RANGE}" "${HOP_INTERVAL}" "${HOP_BACKEND}"
  else
    printf "  端口+DCID 跳跃 : 已关闭\n"
  fi
  printf "  后量子安全等级 : Strict 1-RTT Pure PQ (X25519MLKEM768, 零经典早期数据暴露)\n"
  printf "  就近伪装源站   : %s:443 (Chrome GREASE+扩展洗牌 / TCP+UDP 双栈透明回源)\n" "${SNI_HOST}"
  printf "  快捷管理命令   : sudo qveil-ctl {show-uri|probe-sni|set-hop|change-port|add-user|del-user|status|uninstall}\n"
  printf "\n${c_bold}客户端一键连接 URI（含自动双栈回退与跳端口换 DCID 参数）：${c_reset}\n"
  printf "  ${c_cyan}%s${c_reset}\n\n" "${share_uri}"
  printf "${c_bold}客户端启动命令（本地统一 SOCKS5 TCP + UDP 127.0.0.1:1080）：${c_reset}\n"
  printf "  ./qveil-client -u \"%s\" --socks 127.0.0.1:1080\n" "${share_uri}"
  if [[ "${HOP_RANGE}" != "off" ]]; then
    printf "\n${c_yellow}提示：若云服务器有安全组，请放行入站 TCP+UDP 主端口 %s 以及入站 UDP 跳跃端口段 %s${c_reset}\n" "${LISTEN_PORT}" "${HOP_RANGE}"
  else
    printf "\n${c_yellow}提示：若云服务器有安全组，请放行入站 TCP+UDP 端口 %s${c_reset}\n" "${LISTEN_PORT}"
  fi
  printf "${c_bold}${c_green}============================================================================${c_reset}\n"
}

extract_priv_key() {
  awk -F'"' '/"private_key"/{print $4}' "${SERVER_CFG}" | tr -d '[:space:]'
}

extract_users_json_block() {
  awk '
    /"users"[[:space:]]*:[[:space:]]*\[/ { in_u=1; next }
    in_u && /^[[:space:]]*\],?/ { in_u=0; next }
    in_u { print }
  ' "${SERVER_CFG}"
}

cmd_set_hop() {
  require_root
  [[ -f "${SERVER_CFG}" && -f "${PUBKEY_FILE}" && -f "${META_FILE}" ]] || die "未找到 ${SERVER_CFG}"
  # shellcheck disable=SC1090
  source "${META_FILE}"

  local req_range="${1:-random}"
  local req_int="${2:-${HOP_INTERVAL:-15-40}}"
  ASSUME_YES=1
  HOP_RANGE="$(resolve_valid_hop_range "${req_range}")"
  HOP_INTERVAL="${req_int}"

  clear_hop_redirect_rules
  local native_hop=""
  if [[ "${HOP_RANGE}" == "off" || "${HOP_RANGE}" == "none" ]]; then
    HOP_RANGE="off"
    HOP_BACKEND="off"
  elif setup_kernel_hop_redirect "${LISTEN_PORT}" "${HOP_RANGE}"; then
    HOP_BACKEND="kernel"
  else
    local h_lo="${HOP_RANGE%-*}"
    HOP_RANGE="${h_lo}-$(( h_lo + 31 ))"
    native_hop="${HOP_RANGE}"
    HOP_BACKEND="native"
  fi

  local priv_k users_blk
  priv_k="$(extract_priv_key)"
  users_blk="$(extract_users_json_block)"
  write_server_config_file "${LISTEN_PORT}" "${native_hop}" "${priv_k}" "${users_blk}" "${SNI_HOST}" "${FEC_MODE}" "${TX_MBPS}"
  save_meta_env

  "${SERVER_BIN}" validate -c "${SERVER_CFG}" >/dev/null
  open_firewall_ports "${LISTEN_PORT}" "${HOP_RANGE}"
  if [[ "${SKIP_SYSTEMD}" -eq 0 && -z "${PREFIX}" && "${HOP_BACKEND}" == "native" ]] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet qveil-server; then
    systemctl restart qveil-server
  fi
  ok "端口+DCID 跳跃配置已更新: 范围=${HOP_RANGE}, 跳变间隔=${HOP_INTERVAL}s (模式=${HOP_BACKEND})"
  cmd_show_uri
}

cmd_change_port() {
  require_root
  [[ -f "${SERVER_CFG}" && -f "${PUBKEY_FILE}" && -f "${META_FILE}" ]] || die "未找到已安装的服务端配置 (${SERVER_CFG})"
  # shellcheck disable=SC1090
  source "${META_FILE}"
  local old_port="${LISTEN_PORT}"
  local requested="${1:-${LISTEN_PORT_ARG:-random}}"
  ASSUME_YES=1
  LISTEN_PORT="$(resolve_valid_listen_port "${requested}" "${old_port}")"

  local priv_k users_blk native_hop=""
  priv_k="$(extract_priv_key)"
  users_blk="$(extract_users_json_block)"
  [[ "${HOP_BACKEND:-}" == "native" ]] && native_hop="${HOP_RANGE}"
  write_server_config_file "${LISTEN_PORT}" "${native_hop}" "${priv_k}" "${users_blk}" "${SNI_HOST}" "${FEC_MODE}" "${TX_MBPS}"
  save_meta_env

  "${SERVER_BIN}" validate -c "${SERVER_CFG}" >/dev/null
  if [[ "${HOP_BACKEND:-}" == "kernel" && "${HOP_RANGE:-off}" != "off" ]]; then
    setup_kernel_hop_redirect "${LISTEN_PORT}" "${HOP_RANGE}" || true
  fi
  open_firewall_ports "${LISTEN_PORT}" "${HOP_RANGE:-off}"

  if [[ "${SKIP_SYSTEMD}" -eq 0 && -z "${PREFIX}" ]] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet qveil-server; then
    systemctl restart qveil-server
  fi

  ok "双栈主监听端口已从 ${old_port} 切换至安全端口 ${LISTEN_PORT}"
  cmd_show_uri
}

cmd_show_uri() {
  require_root
  [[ -f "${SERVER_CFG}" && -f "${PUBKEY_FILE}" && -f "${META_FILE}" ]] || die "尚未检测到已安装的服务端配置 (${SERVER_CFG})"
  # shellcheck disable=SC1090
  source "${META_FILE}"
  local pub_key
  pub_key="$(tr -d '[:space:]' < "${PUBKEY_FILE}")"

  printf "${c_bold}当前已授权客户端链接列表 (双栈主端口=%s, 跳跃段=%s, 间隔=%ss, 模式=%s)：${c_reset}\n" \
    "${LISTEN_PORT}" "${HOP_RANGE:-off}" "${HOP_INTERVAL:-15-40}" "${TRANSPORT_MODE:-auto}"
  awk '
    /"name"[[:space:]]*:/ {
      line=$0; sub(/.*"name"[[:space:]]*:[[:space:]]*"/, "", line); sub(/".*/, "", line); uname=line
    }
    /"short_id"[[:space:]]*:/ {
      line=$0; sub(/.*"short_id"[[:space:]]*:[[:space:]]*"/, "", line); sub(/".*/, "", line); sid=line
      if (uname != "" && sid != "") { print uname "\t" sid; uname=""; sid="" }
    }
  ' "${SERVER_CFG}" | while IFS=$'\t' read -r uname sid; do
    uri="$(build_uri "${pub_key}" "${PUBLIC_HOST}" "${LISTEN_PORT}" "${SNI_HOST}" "${sid}" "${FEC_MODE}" "${TX_MBPS}" "${HOP_RANGE:-off}" "${HOP_INTERVAL:-15-40}" "${TRANSPORT_MODE:-auto}" "${NODE_TAG}-${uname}")"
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
  uri="$(build_uri "${pub_key}" "${PUBLIC_HOST}" "${LISTEN_PORT}" "${SNI_HOST}" "${new_sid}" "${FEC_MODE}" "${TX_MBPS}" "${HOP_RANGE:-off}" "${HOP_INTERVAL:-15-40}" "${TRANSPORT_MODE:-auto}" "${NODE_TAG}-${new_user}")"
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
Description=QVeil Go Local SOCKS5 (TCP + UDP Associate) Dual-Stack Client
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
  ok "QVeil 本地 SOCKS5 (TCP + UDP, 支持跳端口换 DCID 与 TCP 自动回退) 客户端服务已监听于 socks5://${SOCKS_ADDR}"
}

cmd_uninstall() {
  require_root
  clear_hop_redirect_rules
  if [[ "${SKIP_SYSTEMD}" -eq 0 && -z "${PREFIX}" ]] && command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now qveil-server >/dev/null 2>&1 || true
    systemctl disable --now qveil-client >/dev/null 2>&1 || true
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  rm -f "${SYSTEMD_DIR}/qveil-server.service" "${SYSTEMD_DIR}/qveil-client.service" "${SYSCTL_FILE}"
  rm -f "${SERVER_BIN}" "${CLIENT_BIN}" "${CTL_BIN}"
  rm -rf "${ETC_DIR}"
  ok "已彻底卸载 QVeil 服务、端口跳跃规则、二进制与配置文件"
}

print_help() {
  cat << 'EOF'
用法:
  sudo bash install.sh [命令] [选项]

命令:
  install                          一键安装服务端（默认随机双栈主端口 + 4000 跳跃端口 + 自动就近低 RTT SNI）
  probe-sni                        实测本机到候选 HTTP/3 权威站点的握手延迟并推荐最优 SNI
  set-hop [random|<起-止>|off] [秒] 动态修改或重新随机生成端口跳跃区间与跳变秒数（如 15-40）
  change-port [random|<端口>]       一键更换服务端主监听 TCP+UDP 双栈端口
  client                           一键部署本地 SOCKS5 (TCP + UDP) 客户端 systemd 服务
  show-uri                         显示当前所有授权用户的 qveil:// 分享链接
  add-user <用户名>                 新增用户 short_id 并通过 SIGHUP 零停机热生效
  del-user <用户名>                 吊销指定用户并通过 SIGHUP 零停机热生效
  reload                           校验配置并发送 SIGHUP 热重载信号
  status                           查看服务端 systemd 状态与跳端口/换 DCID/双栈回退指标
  logs                             实时追踪服务端运行日志
  uninstall                        停止并彻底清理 QVeil 服务、端口跳跃规则与配置文件

常用选项:
  --repo <owner/repo>              指定 GitHub 仓库（默认 yz9999/QVeil）
  --version <tag>                  指定 Release 标签版本（默认 latest）
  --host <IP或域名>                 指定生成 qveil:// 链接使用的服务端公网地址（默认自动探测）
  --port <random|端口>              指定主监听 TCP+UDP 双栈端口（默认 random；严禁 <1024 及 80/443/8080 等）
  --hop-range <random|起-止|off>    指定端口跳跃 UDP 范围（默认 random 自动分配 4000 个纯净高位端口）
  --hop-int <最小秒-最大秒>          客户端双端端口+DCID 随机跳变间隔（默认 15-40）
  --mode <auto|udp|tcp>            客户端外层传输模式（默认 auto：优先 UDP HTTP/3，受阻自动回退 TCP TLS 1.3）
  --sni <auto|域名>                 指定伪装与透明回源域名（默认 auto 自动实测优选最低 RTT 源站）
  --tx-mbps <速率>                  Brutal 恒定目标速率 Mbps（默认 0 启用自适应 BBR-Lite）
  --fec <auto|always|off>           自适应异或前向纠错策略（默认 auto）
  -y, --yes                        全程使用默认值跳过交互提问
EOF
}

if [[ $# -gt 0 ]]; then
  case "$1" in
    install|probe-sni|set-hop|change-port|apply-hop-rules|clear-hop-rules|client|show-uri|add-user|del-user|reload|status|logs|uninstall|help|-h|--help)
      ACTION="$1"
      shift
      ;;
  esac
fi

LISTEN_PORT_ARG=""
POSITIONAL=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo)       GH_REPO="$2"; shift 2 ;;
    --version)    GH_VERSION="$2"; shift 2 ;;
    --host)       PUBLIC_HOST="$2"; shift 2 ;;
    --port)       LISTEN_PORT="$2"; LISTEN_PORT_ARG="$2"; shift 2 ;;
    --hop-range)  HOP_RANGE="$2"; shift 2 ;;
    --hop-int)    HOP_INTERVAL="$2"; shift 2 ;;
    --mode)       TRANSPORT_MODE="$2"; shift 2 ;;
    --sni)        SNI_HOST="$2"; shift 2 ;;
    --tx-mbps)    TX_MBPS="$2"; shift 2 ;;
    --fec)        FEC_MODE="$2"; shift 2 ;;
    --tag)        NODE_TAG="$2"; shift 2 ;;
    --uri)        CLIENT_URI="$2"; shift 2 ;;
    --socks)      SOCKS_ADDR="$2"; shift 2 ;;
    -y|--yes)     ASSUME_YES=1; shift ;;
    -h|--help)    ACTION="help"; shift ;;
    *)            POSITIONAL+=("$1"); shift ;;
  esac
done

case "${ACTION}" in
  install)          cmd_install_server ;;
  probe-sni)        cmd_probe_sni ;;
  set-hop)          cmd_set_hop "${POSITIONAL[0]:-random}" "${POSITIONAL[1]:-}" ;;
  change-port)      cmd_change_port "${POSITIONAL[0]:-}" ;;
  apply-hop-rules)  cmd_apply_hop_rules ;;
  clear-hop-rules)  clear_hop_redirect_rules ;;
  client)           cmd_install_client ;;
  show-uri)         cmd_show_uri ;;
  add-user)         cmd_add_user "${POSITIONAL[0]:-}" ;;
  del-user)         cmd_del_user "${POSITIONAL[0]:-}" ;;
  reload)           require_root; reload_running_server ;;
  status)
    systemctl status qveil-server --no-pager || true
    if command -v curl >/dev/null 2>&1; then
      printf "\nHealthz: "
      curl -fsSL --max-time 2 http://127.0.0.1:9100/healthz 2>/dev/null || printf "(admin endpoint disabled or unreachable)\n"
    fi
    ;;
  logs)             journalctl -u qveil-server -f ;;
  uninstall)        cmd_uninstall ;;
  help|*)           print_help ;;
esac
