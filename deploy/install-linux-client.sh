#!/usr/bin/env bash
set -euo pipefail

# Windhop Headless Linux Client Quick Installer (no GUI / no tray / static musl)
#
# Examples:
#   # Zero-config (configure via Web Console later):
#   sudo bash install-linux-client.sh
#
#   # Pre-configured with server & PSK + LAN Web Console access:
#   sudo bash install-linux-client.sh \
#     --server your.domain.com:8881 \
#     --psk "YOUR_PSK" \
#     --api 0.0.0.0:9090
#
#   # Enable transparent TUN mode on Linux router/server:
#   sudo bash install-linux-client.sh --server your.domain.com:8881 --psk "YOUR_PSK" --tun

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BIN_PATH="${SCRIPT_DIR}/windhop"
INSTALL_BIN="/usr/local/bin/windhop"
CONFIG_DIR="/etc/windhop"
CONFIG_FILE="${CONFIG_DIR}/config.toml"
SERVICE_FILE="/etc/systemd/system/windhop.service"

SERVER=""
PSK=""
SOCKS5="127.0.0.1:1080"
HTTP="127.0.0.1:8080"
API="127.0.0.1:9090"
ENABLE_TUN=0
FORCE_CONFIG=0

usage() {
  cat <<'EOF'
Windhop Headless Linux Client Quick Installer

Options:
  --bin <path>         Path to windhop binary (default: ./windhop)
  --server <host:port> Server address (optional; can configure in Web Console)
  --psk <secret>       Pre-shared key (optional; can configure in Web Console)
  --socks5 <addr>      SOCKS5 listen address (default: 127.0.0.1:1080)
  --http <addr>        HTTP proxy listen address (default: 127.0.0.1:8080)
  --api <addr>         Web Console listen address (default: 127.0.0.1:9090; use 0.0.0.0:9090 for LAN)
  --tun                Auto-enable TUN transparent proxy mode on startup
  --force              Overwrite existing /etc/windhop/config.toml
  -h, --help           Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin)    BIN_PATH="$2"; shift 2 ;;
    --server) SERVER="$2"; shift 2 ;;
    --psk)    PSK="$2"; shift 2 ;;
    --socks5) SOCKS5="$2"; shift 2 ;;
    --http)   HTTP="$2"; shift 2 ;;
    --api)    API="$2"; shift 2 ;;
    --tun)    ENABLE_TUN=1; shift ;;
    --force)  FORCE_CONFIG=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *)        echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root (e.g. sudo bash install-linux-client.sh ...)" >&2
  exit 1
fi

if [[ ! -f "${BIN_PATH}" ]]; then
  if [[ -f "./windhop" ]]; then
    BIN_PATH="./windhop"
  else
    echo "Error: windhop binary not found at ${BIN_PATH}" >&2
    exit 1
  fi
fi

install -m 0755 "${BIN_PATH}" "${INSTALL_BIN}"
echo "[1/3] Installed headless client -> ${INSTALL_BIN}"

mkdir -p "${CONFIG_DIR}"
chmod 0750 "${CONFIG_DIR}"

if [[ -f "${CONFIG_FILE}" && "${FORCE_CONFIG}" -eq 0 ]]; then
  echo "[2/3] Keeping existing ${CONFIG_FILE} (pass --force to overwrite)"
else
  {
    if [[ -n "${SERVER}" ]]; then
      echo "server = \"${SERVER}\""
    fi
    if [[ -n "${PSK}" ]]; then
      echo "psk = \"${PSK}\""
    fi
    echo "socks5_listen = \"${SOCKS5}\""
    echo "http_listen = \"${HTTP}\""
    echo "api_listen = \"${API}\""
    echo "auto_sysproxy = false"
  } > "${CONFIG_FILE}"
  chmod 0600 "${CONFIG_FILE}"
  echo "[2/3] Wrote client config -> ${CONFIG_FILE}"
fi

EXTRA_ARGS="--headless"
if [[ "${ENABLE_TUN}" -eq 1 ]]; then
  EXTRA_ARGS="${EXTRA_ARGS} --tun"
fi

cat > "${SERVICE_FILE}" <<EOF
[Unit]
Description=Windhop Headless Proxy Client
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${INSTALL_BIN} -c ${CONFIG_FILE} ${EXTRA_ARGS}
Restart=on-failure
RestartSec=3s
LimitNOFILE=65536
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now windhop.service
echo "[3/3] Started systemd service -> windhop.service"

echo ""
echo "============================================================"
echo " Windhop Headless Client is running!"
echo " Config      : ${CONFIG_FILE}"
echo " SOCKS5      : socks5h://${SOCKS5}"
echo " HTTP Proxy  : http://${HTTP}"
echo " Web Console : http://${API}/"
echo " SSH Tunnel  : ssh -L 9090:127.0.0.1:9090 user@<this-host>"
echo " Shell Env   : export http_proxy=http://${HTTP} https_proxy=http://${HTTP} all_proxy=socks5h://${SOCKS5}"
echo " Logs        : journalctl -u windhop -f"
echo "============================================================"
