#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then echo 'Run with sudo.' >&2; exit 1; fi
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_DIR=/opt/pure_hotbando
ENV_DIR=/etc/hotbando
ENV_FILE="$ENV_DIR/wg-agent.env"
UNIT=/etc/systemd/system/hotbando-wg-agent.service
TLS_CERT="${WG_AGENT_TLS_CERT:-}"
TLS_KEY="${WG_AGENT_TLS_KEY:-}"

if [[ -z "$TLS_CERT" || -z "$TLS_KEY" || ! -r "$TLS_CERT" || ! -r "$TLS_KEY" ]]; then
  echo 'Set WG_AGENT_TLS_CERT and WG_AGENT_TLS_KEY to readable HTTPS certificate files before installing.' >&2
  exit 1
fi
if [[ ! -x "$REPO_DIR/scripts/hotbando-wg-apply" ]]; then
  echo 'The validated host watcher is missing or not executable.' >&2
  exit 1
fi
if [[ ! -f /etc/wireguard/wg0.conf ]]; then
  echo 'WireGuard host config /etc/wireguard/wg0.conf is missing; install and verify the host interface first.' >&2
  exit 1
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
  secret="$(openssl rand -hex 32)"
  umask 077
  cat > "$ENV_FILE" <<EOF
WG_AGENT_PORT=9443
WG_AGENT_BIND=0.0.0.0
WG_INTERFACE=wg0
WG_NETWORK=${WG_NETWORK:-10.7.0.0/16}
WG_HOST_AGENT_HMAC_SECRET=$secret
WG_AGENT_TLS_CERT=$TLS_CERT
WG_AGENT_TLS_KEY=$TLS_KEY
WG_PEERS_DIR=/etc/wireguard/hotbando-peers
WG_STATUS_FILE=/etc/wireguard/.wg-status-result
WG_APPLY_BIN=/usr/local/bin/hotbando-wg-apply
EOF
  chmod 0600 "$ENV_FILE"
else
  echo "Existing $ENV_FILE preserved. Verify its TLS paths and secret before restarting."
fi

systemctl daemon-reload
systemctl enable --now hotbando-wg-agent.service
systemctl --no-pager --full status hotbando-wg-agent.service || true
echo
echo 'Host agent installation requested. Keep the agent HMAC secret private.'
echo "Read the secret on this host with: sudo sed -n 's/^WG_HOST_AGENT_HMAC_SECRET=//p' $ENV_FILE"
echo 'Set that exact value as WG_HOST_AGENT_HMAC_SECRET in Render, along with WG_HOST_AGENT_URL=https://<your-wg-host>:9443 and the matching WG_SERVER_PUBLIC_KEY.'
