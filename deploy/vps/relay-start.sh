#!/usr/bin/env bash
set -euo pipefail
# systemd supplies settings; never source an env file as executable shell code.
destination_args=()
case "${RELAY_DESTINATION_POLICY:-cidrs}" in
 cidrs)
  allow=${RELAY_ALLOW_CIDRS:-${VPS_PUBLIC_IP:+$VPS_PUBLIC_IP/32}}
  [[ -n $allow ]] || { echo 'Explicit relay destination CIDRs required.' >&2; exit 1; }
  destination_args=(-allow-cidrs "$allow")
  ;;
 public-only)
  [[ -z ${RELAY_ALLOW_CIDRS:-} ]] || { echo 'public-only cannot be combined with destination CIDRs.' >&2; exit 1; }
  # Existing relay default denies private, loopback and reserved destinations.
  # Device mTLS, audience tickets and replay protection remain mandatory below.
  ;;
 *) echo 'Unknown relay destination policy.' >&2; exit 1 ;;
esac
fleet_args=()
case "${RELAY_FLEET_ADMISSION:-0}" in
 0) ;;
 1) fleet_args=(-fleet-admission) ;;
 observe) fleet_args=(-fleet-observe-only) ;;
 *) echo 'RELAY_FLEET_ADMISSION must be 0, 1 or observe.' >&2; exit 1 ;;
esac
# FI pilot remains off unless this exact node and fleet mode are pinned.
# The separate CP grant still scopes each use to one device and destination.
pilot_args=()
case "${RELAY_ISOLATED_PILOT:-0}" in
 0) ;;
 1)
  [[ "${RELAY_ID:-}" == F3-FI-01 && "${RELAY_FLEET_ADMISSION:-0}" == 1 && "${RELAY_CONTROL_PLANE:-}" == https://* ]] || {
   echo 'Isolated pilot requires the pinned FI relay, fleet admission and HTTPS control plane.' >&2
   exit 1
  }
  pilot_args=(-isolated-pilot)
  ;;
 *) echo 'RELAY_ISOLATED_PILOT must be 0 or 1.' >&2; exit 1 ;;
esac
exec /opt/neexitlag/bin/relay \
 -listen "${RELAY_LISTEN:-:4433}" -metrics "${RELAY_METRICS:-127.0.0.1:9090}" \
 -cert /etc/neexitlag/relay/server.pem -key /etc/neexitlag/relay/server.key \
 -ca /etc/neexitlag/relay/ca.pem -relay-id "${RELAY_ID:-VPS-01}" \
 -ticket-keys /etc/neexitlag/relay/trust.json -replay-cache /var/lib/neexitlag/replay.json \
 -control-plane "${RELAY_CONTROL_PLANE:-https://127.0.0.1:8443}" \
 -control-plane-ca "${RELAY_CONTROL_PLANE_CA_FILE:-/etc/neexitlag/relay/ca.pem}" \
 -heartbeat-token-file /etc/neexitlag/relay/heartbeat.token "${destination_args[@]}" "${fleet_args[@]}" "${pilot_args[@]}"
