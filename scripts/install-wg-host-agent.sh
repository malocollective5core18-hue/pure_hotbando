#!/usr/bin/env bash
set -euo pipefail

# Installs the host control agent only after validating the existing WireGuard
# host and HTTPS identity. --check-only runs the same checks without writes,
# service management, or requiring root; tests must use this mode.
CHECK_ONLY=0
if [[ "${1:-}" == "--check-only" ]]; then CHECK_ONLY=1; shift; fi
if [[ "$#" -ne 0 ]]; then echo 'Usage: install-wg-host-agent.sh [--check-only]' >&2; exit 64; fi
if [[ "$CHECK_ONLY" -eq 0 && "$(id -u)" -ne 0 ]]; then echo 'Run with sudo.' >&2; exit 1; fi

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_DIR=/opt/pure_hotbando
ENV_DIR=/etc/hotbando
ENV_FILE="${WG_AGENT_ENV_FILE:-$ENV_DIR/wg-agent.env}"
UNIT=/etc/systemd/system/hotbando-wg-agent.service
for command in wg ip openssl python3 grep sha256sum awk stat; do
  command -v "$command" >/dev/null 2>&1 || { echo "Required command is missing: $command" >&2; exit 1; }
done
if [[ -e "$ENV_FILE" && ( ! -f "$ENV_FILE" || -L "$ENV_FILE" ) ]]; then
  echo 'Existing agent env path is not a regular file; refusing to read or replace it.' >&2
  exit 1
fi

env_value() {
  local name="$1"
  [[ -f "$ENV_FILE" ]] || return 1
  local line
  line="$(grep -m1 -E "^${name}=" "$ENV_FILE" || true)"
  [[ -n "$line" ]] || return 1
  printf '%s' "${line#*=}"
}

if [[ -f "$ENV_FILE" ]]; then
  INTERFACE="$(env_value WG_INTERFACE || true)"
  INTERFACE="${INTERFACE:-wg0}"
  TLS_CERT="$(env_value WG_AGENT_TLS_CERT || true)"
  TLS_KEY="$(env_value WG_AGENT_TLS_KEY || true)"
  TLS_HOSTNAME="$(env_value WG_AGENT_TLS_HOSTNAME || true)"
  NETWORK="$(env_value WG_NETWORK || true)"
  RESERVED_IPS="$(env_value WG_RESERVED_IPS || true)"
  BIND="$(env_value WG_AGENT_BIND || true)"
  CONFIG_FILE="$(env_value WG_CONFIG_FILE || true)"
  CONFIG_FILE="${CONFIG_FILE:-/etc/wireguard/${INTERFACE}.conf}"
  HMAC_SECRET="$(env_value WG_HOST_AGENT_HMAC_SECRET || true)"
  AGENT_PORT="$(env_value WG_AGENT_PORT || true)"
else
  INTERFACE="${WG_INTERFACE:-wg0}"
  CONFIG_FILE="${WG_CONFIG_FILE:-/etc/wireguard/${INTERFACE}.conf}"
  TLS_CERT="${WG_AGENT_TLS_CERT:-}"
  TLS_KEY="${WG_AGENT_TLS_KEY:-}"
  TLS_HOSTNAME="${WG_AGENT_TLS_HOSTNAME:-}"
  NETWORK="${WG_NETWORK:-10.77.0.0/24}"
  RESERVED_IPS="${WG_RESERVED_IPS:-}"
  BIND="${WG_AGENT_BIND:-127.0.0.1}"
  HMAC_SECRET=''
  AGENT_PORT="${WG_AGENT_PORT:-9443}"
fi
NETWORK="${NETWORK:-10.77.0.0/24}"
BIND="${BIND:-127.0.0.1}"
AGENT_PORT="${AGENT_PORT:-9443}"
[[ "$INTERFACE" == 'wg0' ]] || { echo 'The installed HotBando watcher supports only wg0.' >&2; exit 1; }
if [[ "$CHECK_ONLY" -eq 1 && -n "${WG_AGENT_TEST_CONFIG_FILE:-}" ]]; then
  CONFIG_FILE="$WG_AGENT_TEST_CONFIG_FILE"
elif [[ "$CONFIG_FILE" != '/etc/wireguard/wg0.conf' ]]; then
  echo 'WG_CONFIG_FILE must match the installed watcher path /etc/wireguard/wg0.conf.' >&2
  exit 1
fi
if [[ -z "$RESERVED_IPS" ]]; then
  RESERVED_IPS="$(WG_NETWORK="$NETWORK" python3 -c 'import ipaddress,os; n=ipaddress.ip_network(os.environ["WG_NETWORK"]); print(f"{n.network_address+1},{n.network_address+2}")')"
fi
export WG_NETWORK="$NETWORK" WG_RESERVED_IPS="$RESERVED_IPS"

[[ -x "$REPO_DIR/scripts/hotbando-wg-apply" ]] || { echo 'The validated host watcher is missing or not executable.' >&2; exit 1; }
[[ -f "$CONFIG_FILE" ]] || { echo "WireGuard config $CONFIG_FILE is missing." >&2; exit 1; }
ip link show "$INTERFACE" >/dev/null 2>&1 || { echo "WireGuard interface $INTERFACE does not exist or is down." >&2; exit 1; }
wg show "$INTERFACE" >/dev/null 2>&1 || { echo "wireguard-tools cannot inspect interface $INTERFACE." >&2; exit 1; }

if [[ -z "$TLS_CERT" || -z "$TLS_KEY" || -z "$TLS_HOSTNAME" ]]; then
  echo 'Set WG_AGENT_TLS_CERT, WG_AGENT_TLS_KEY, and WG_AGENT_TLS_HOSTNAME (or store them in the existing agent env file).' >&2
  exit 1
fi
[[ -r "$TLS_CERT" && -f "$TLS_CERT" ]] || { echo 'TLS certificate is not a readable regular file.' >&2; exit 1; }
[[ -r "$TLS_KEY" && -f "$TLS_KEY" ]] || { echo 'TLS private key is not a readable regular file.' >&2; exit 1; }
openssl x509 -in "$TLS_CERT" -noout >/dev/null 2>&1 || { echo 'TLS certificate cannot be parsed.' >&2; exit 1; }
openssl x509 -in "$TLS_CERT" -checkhost "$TLS_HOSTNAME" -noout >/dev/null 2>&1 || { echo 'TLS certificate is not valid for WG_AGENT_TLS_HOSTNAME.' >&2; exit 1; }
CERT_PUBLIC_HASH="$(openssl x509 -in "$TLS_CERT" -pubkey -noout | openssl pkey -pubin -outform DER 2>/dev/null | sha256sum | awk '{print $1}')"
KEY_PUBLIC_HASH="$(openssl pkey -in "$TLS_KEY" -pubout -outform DER 2>/dev/null | sha256sum | awk '{print $1}')"
[[ -n "$CERT_PUBLIC_HASH" && "$CERT_PUBLIC_HASH" == "$KEY_PUBLIC_HASH" ]] || { echo 'TLS certificate and private key do not match.' >&2; exit 1; }
WG_AGENT_BIND="$BIND" python3 - <<'PY'
import ipaddress
import os
import sys
try:
    ipaddress.ip_address(os.environ['WG_AGENT_BIND'])
except ValueError:
    print('WG_AGENT_BIND must be a literal IP address.', file=sys.stderr)
    sys.exit(1)
PY
[[ "$AGENT_PORT" =~ ^[0-9]+$ ]] && (( AGENT_PORT >= 1 && AGENT_PORT <= 65535 )) || { echo 'WG_AGENT_PORT must be between 1 and 65535.' >&2; exit 1; }

WG_INTERFACE="$INTERFACE" WG_NETWORK="$NETWORK" WG_RESERVED_IPS="$RESERVED_IPS" WG_HOST_ADDRS="$(ip -o -4 addr show dev "$INTERFACE")" python3 - <<'PY'
import ipaddress
import os
import sys
try:
    network = ipaddress.ip_network(os.environ['WG_NETWORK'], strict=True)
    if network.version != 4 or network.prefixlen > 30:
        raise ValueError()
    expected_host = network.network_address + 1
    found = False
    for field in os.environ.get('WG_HOST_ADDRS', '').split():
        if '/' not in field:
            continue
        address = ipaddress.ip_interface(field)
        if address.ip == expected_host and address.network == network:
            found = True
    if not found:
        raise RuntimeError('interface is missing the configured network host address')
    reserved = os.environ.get('WG_RESERVED_IPS', '').replace(' ', ',').split(',')
    reserved_addresses = set()
    for item in filter(None, (value.strip() for value in reserved)):
        address = ipaddress.ip_address(item.split('/')[0])
        if address not in network:
            raise ValueError('reserved IP is outside WG_NETWORK')
        reserved_addresses.add(address)
    if expected_host not in reserved_addresses or expected_host + 1 not in reserved_addresses:
        raise ValueError('host and existing-router addresses must both be reserved')
except Exception as exc:
    print('WireGuard network/interface validation failed: ' + str(exc), file=sys.stderr)
    sys.exit(1)
PY

if [[ -e "$ENV_FILE" ]]; then
  [[ -f "$ENV_FILE" && ! -L "$ENV_FILE" ]] || { echo 'Existing agent env path is not a regular file; refusing to replace it.' >&2; exit 1; }
  [[ "$(stat -c '%a' "$ENV_FILE")" == '600' ]] || { echo 'Existing agent env file must have mode 0600; secure it manually before install.' >&2; exit 1; }
  [[ "$HMAC_SECRET" =~ ^[a-fA-F0-9]{64}$ ]] || { echo 'Existing agent env file has no valid 256-bit hex HMAC secret; refusing to replace or generate one.' >&2; exit 1; }
  if [[ "$NETWORK" == '10.77.0.0/24' && ",$RESERVED_IPS," != *,10.77.0.2,* ]]; then
    echo 'Existing production WireGuard config must reserve 10.77.0.2 for the registered MikroTik peer.' >&2
    exit 1
  fi
fi

if [[ "$CHECK_ONLY" -eq 1 ]]; then
  echo "Validation passed (no files changed, no service started): interface=$INTERFACE network=$NETWORK bind=$BIND port=$AGENT_PORT TLS-host=$TLS_HOSTNAME"
  exit 0
fi

install -d -m 0750 "$INSTALL_DIR/scripts" "$ENV_DIR" /var/lib/hotbando-wg-agent
install -m 0755 "$REPO_DIR/scripts/hotbando-wg-agent.js" "$INSTALL_DIR/scripts/hotbando-wg-agent.js"
install -m 0755 "$REPO_DIR/scripts/hotbando-wg-apply" /usr/local/bin/hotbando-wg-apply
sed "s|/opt/pure_hotbando|$INSTALL_DIR|g" "$REPO_DIR/scripts/systemd/hotbando-wg-agent.service" > "$UNIT.tmp"
install -m 0644 "$UNIT.tmp" "$UNIT"
rm -f "$UNIT.tmp"
install -d -m 0700 /etc/wireguard/hotbando-peers
if [[ ! -e /etc/wireguard/.wg-status-result ]]; then install -m 0644 /dev/null /etc/wireguard/.wg-status-result; fi

if [[ ! -e "$ENV_FILE" ]]; then
  HMAC_SECRET="$(openssl rand -hex 32)"
  umask 077
  cat > "$ENV_FILE" <<EOF
WG_AGENT_PORT=$AGENT_PORT
WG_AGENT_BIND=127.0.0.1
WG_INTERFACE=$INTERFACE
WG_NETWORK=$NETWORK
WG_RESERVED_IPS=$RESERVED_IPS
WG_HOST_AGENT_HMAC_SECRET=$HMAC_SECRET
WG_AGENT_TLS_CERT=$TLS_CERT
WG_AGENT_TLS_KEY=$TLS_KEY
WG_AGENT_TLS_HOSTNAME=$TLS_HOSTNAME
WG_PEERS_DIR=/etc/wireguard/hotbando-peers
WG_CONFIG_FILE=$CONFIG_FILE
WG_STATUS_FILE=/etc/wireguard/.wg-status-result
WG_APPLY_BIN=/usr/local/bin/hotbando-wg-apply
EOF
  chmod 0600 "$ENV_FILE"
else
  echo "Preserved existing environment file unchanged: $ENV_FILE"
fi

systemctl daemon-reload
systemctl enable --now hotbando-wg-agent.service
echo 'Installed files:'
echo "  $INSTALL_DIR/scripts/hotbando-wg-agent.js"
echo '  /usr/local/bin/hotbando-wg-apply'
echo "  $UNIT"
echo "  $ENV_FILE (preserved if it already existed; mode 0600 required)"
echo 'The service binds to localhost for Cloudflare Tunnel access. Keep the HMAC secret private.'
