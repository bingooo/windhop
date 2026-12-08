#!/usr/bin/env bash
set -euo pipefail

# Windhop Server Quick Installer (Linux amd64 / arm64, systemd)
#
# Examples:
#   # 1. Fresh VPS (Recommended — built-in auto Let's Encrypt, zero certbot/acme.sh!):
#   sudo bash install-server.sh --domain your.domain.com --port 8881
#
#   # 2. Fresh VPS with email & custom PSK:
#   sudo bash install-server.sh --domain your.domain.com --email you@example.com --port 8881 --psk "my-secret"
#
#   # 3. With existing PEM certificate files (e.g. acme.sh DNS-01 / certbot):
#   sudo bash install-server.sh \
#     --port 8881 \
#     --cert /etc/letsencrypt/live/example.com/fullchain.pem \
#     --key  /etc/letsencrypt/live/example.com/privkey.pem

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BIN_PATH="${SCRIPT_DIR}/windhop-server"
INSTALL_BIN="/usr/local/bin/windhop-server"
CONFIG_DIR="/etc/windhop"
CONFIG_FILE="${CONFIG_DIR}/server.toml"
SERVICE_FILE="/etc/systemd/system/windhop-server.service"

PORT="8881"
DOMAIN=""
EMAIL=""
CERT_PATH=""
KEY_PATH=""
PSK=""
TX_MBPS="100"
RX_MBPS="100"
FALLBACK_ADDR=""
ACME_STAGING=0
SELF_SIGNED=0
FORCE_CONFIG=0

usage() {
  cat <<'EOF'
Windhop Server Quick Installer

Options:
  --bin <path>        Path to windhop-server binary (default: ./windhop-server)
  --domain <domain>   Domain name (uses existing certbot/acme.sh cert if present,
                      otherwise enables built-in auto Let's Encrypt ACME HTTP-01!)
  --email <email>     Optional contact email for built-in Let's Encrypt ACME
  --port <port>       UDP+TCP listen port (default: 8881; any custom port supported)
  --cert <path>       Explicit PEM certificate fullchain path (skips built-in ACME)
  --key <path>        Explicit PEM private key path (skips built-in ACME)
  --psk <secret>      Pre-shared key (auto-generated if omitted)
  --tx-mbps <N>       Server -> Client max Mbps (default: 100)
  --rx-mbps <N>       Client -> Server max Mbps (default: 100)
  --fallback <addr>   Optional HTTP/1.1 fallback backend (e.g. 127.0.0.1:8080)
  --acme-staging      Use Let's Encrypt Staging CA (for dry-run testing)
  --self-signed       Generate a self-signed cert in /etc/windhop/ (testing only)
  --force             Overwrite existing /etc/windhop/server.toml
  -h, --help          Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin)          BIN_PATH="$2"; shift 2 ;;
    --port)         PORT="$2"; shift 2 ;;
    --domain)       DOMAIN="$2"; shift 2 ;;
    --email)        EMAIL="$2"; shift 2 ;;
    --cert)         CERT_PATH="$2"; shift 2 ;;
    --key)          KEY_PATH="$2"; shift 2 ;;
    --psk)          PSK="$2"; shift 2 ;;
    --tx-mbps)      TX_MBPS="$2"; shift 2 ;;
    --rx-mbps)      RX_MBPS="$2"; shift 2 ;;
    --fallback)     FALLBACK_ADDR="$2"; shift 2 ;;
    --acme-staging) ACME_STAGING=1; shift ;;
    --self-signed)  SELF_SIGNED=1; shift ;;
    --force)        FORCE_CONFIG=1; shift ;;
    -h|--help)      usage; exit 0 ;;
    *)              echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root (e.g. sudo bash install-server.sh ...)" >&2
  exit 1
fi

if [[ ! -f "${BIN_PATH}" ]]; then
  if [[ -f "./windhop-server" ]]; then
    BIN_PATH="./windhop-server"
  else
    echo "Error: windhop-server binary not found at ${BIN_PATH}" >&2
    exit 1
  fi
fi

# 1. Install binary
install -m 0755 "${BIN_PATH}" "${INSTALL_BIN}"
echo "[1/4] Installed binary -> ${INSTALL_BIN}"

# 2. Apply recommended QUIC UDP buffer & TCP BBR kernel parameters
cat > /etc/sysctl.d/99-windhop.conf <<'EOF'
net.core.rmem_max = 8388608
net.core.wmem_max = 8388608
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF
sysctl --system >/dev/null 2>&1 || sysctl -p /etc/sysctl.d/99-windhop.conf >/dev/null 2>&1 || true
echo "[2/4] Applied QUIC/BBR sysctl tuning (/etc/sysctl.d/99-windhop.conf)"

# 3. Prepare config directory & TLS mode
mkdir -p "${CONFIG_DIR}"
chmod 0750 "${CONFIG_DIR}"

TLS_MODE=""
if [[ -f "${CONFIG_FILE}" && "${FORCE_CONFIG}" -eq 0 ]]; then
  echo "[3/4] Keeping existing ${CONFIG_FILE} (pass --force to overwrite)"
  TLS_MODE="existing config"
else
  # Auto-detect existing certbot/acme.sh cert if user passed --domain without --cert/--key
  if [[ -z "${CERT_PATH}" && -n "${DOMAIN}" ]]; then
    if [[ -f "/etc/letsencrypt/live/${DOMAIN}/fullchain.pem" ]]; then
      CERT_PATH="/etc/letsencrypt/live/${DOMAIN}/fullchain.pem"
      KEY_PATH="/etc/letsencrypt/live/${DOMAIN}/privkey.pem"
    elif [[ -f "/root/.acme.sh/${DOMAIN}_ecc/fullchain.cer" ]]; then
      CERT_PATH="/root/.acme.sh/${DOMAIN}_ecc/fullchain.cer"
      KEY_PATH="/root/.acme.sh/${DOMAIN}_ecc/${DOMAIN}.key"
    elif [[ -f "/root/.acme.sh/${DOMAIN}/fullchain.cer" ]]; then
      CERT_PATH="/root/.acme.sh/${DOMAIN}/fullchain.cer"
      KEY_PATH="/root/.acme.sh/${DOMAIN}/${DOMAIN}.key"
    fi
  fi

  USE_BUILTIN_ACME=0
  if [[ -n "${CERT_PATH}" && -n "${KEY_PATH}" ]]; then
    TLS_MODE="existing PEM (${CERT_PATH})"
  elif [[ "${SELF_SIGNED}" -eq 1 ]]; then
    CN="${DOMAIN:-windhop.local}"
    CERT_PATH="${CONFIG_DIR}/cert.pem"
    KEY_PATH="${CONFIG_DIR}/key.pem"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
      -keyout "${KEY_PATH}" -out "${CERT_PATH}" -days 365 -nodes \
      -subj "/CN=${CN}" -addext "subjectAltName=DNS:${CN}" >/dev/null 2>&1
    chmod 0600 "${KEY_PATH}"
    TLS_MODE="self-signed (${CERT_PATH})"
  elif [[ -n "${DOMAIN}" ]]; then
    USE_BUILTIN_ACME=1
    TLS_MODE="built-in Let's Encrypt ACME (${DOMAIN})"
  else
    echo "Error: pass --domain <your.domain.com> (recommended, auto Let's Encrypt), OR --cert & --key, OR --self-signed." >&2
    exit 1
  fi

  if [[ -z "${PSK}" ]]; then
    if command -v openssl >/dev/null 2>&1; then
      PSK="$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')"
    else
      PSK="$(head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n')"
    fi
  fi

  {
    echo "quic_listen = \"[::]:${PORT}\""
    echo "tcp_listen = \"[::]:${PORT}\""
    echo "psk = \"${PSK}\""
    if [[ "${USE_BUILTIN_ACME}" -eq 1 ]]; then
      echo "acme_domain = \"${DOMAIN}\""
      if [[ -n "${EMAIL}" ]]; then
        echo "acme_email = \"${EMAIL}\""
      fi
      if [[ "${ACME_STAGING}" -eq 1 ]]; then
        echo "acme_staging = true"
      fi
    else
      echo "cert_path = \"${CERT_PATH}\""
      echo "key_path = \"${KEY_PATH}\""
      echo "cert_reload_secs = 60"
    fi
    echo "congestion = \"auto\""
    echo "max_tx_mbps = ${TX_MBPS}"
    echo "max_rx_mbps = ${RX_MBPS}"
    if [[ -n "${FALLBACK_ADDR}" ]]; then
      echo "fallback_addr = \"${FALLBACK_ADDR}\""
    fi
    echo "log_level = \"info\""
  } > "${CONFIG_FILE}"
  chmod 0600 "${CONFIG_FILE}"
  echo "[3/4] Wrote server config -> ${CONFIG_FILE} (TLS: ${TLS_MODE})"
fi

# 4. Install & start systemd unit
cat > "${SERVICE_FILE}" <<EOF
[Unit]
Description=Windhop Proxy Server (QUIC/Brutal + TLS 1.3 Fallback)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${INSTALL_BIN} -c ${CONFIG_FILE}
Restart=on-failure
RestartSec=3s
LimitNOFILE=65536
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now windhop-server.service
echo "[4/4] Started systemd service -> windhop-server.service"

echo ""
echo "============================================================"
echo " Windhop Server is running!"
echo " Config  : ${CONFIG_FILE}"
echo " TLS     : ${TLS_MODE}"
echo " Port    : ${PORT} (UDP + TCP — remember to open firewall!)"
if [[ "${TLS_MODE}" == built-in* ]]; then
  echo " Note    : Ensure DNS for ${DOMAIN} points here & TCP 80 is free/open for auto ACME."
fi
if [[ -n "${DOMAIN}" ]]; then
  echo " Client  : ${DOMAIN}:${PORT}"
fi
if [[ -n "${PSK}" ]]; then
  echo " PSK     : ${PSK}"
fi
echo " Status  : systemctl status windhop-server"
echo " Logs    : journalctl -u windhop-server -f"
echo "============================================================"
