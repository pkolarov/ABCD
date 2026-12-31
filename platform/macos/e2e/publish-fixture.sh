#!/bin/zsh
set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  publish-fixture.sh --domain-key <FILE> --domain-file <FILE> (--bootstrap-peer <MULTIADDR> | --bootstrap-peer-file <FILE>) [--publisher-seed-file <FILE>] [--node-url <URL>] [--accept-timeout-secs <N>] [--run-root <DIR>]
EOF
}

SCRIPT_DIR="${0:A:h}"
REPO_ROOT="${SCRIPT_DIR}/../../.."
E2E_BIN="${REPO_ROOT}/target/debug/dds-macos-e2e"
RUN_ROOT="/tmp/dds-macos-e2e"
DOMAIN_KEY=""
DOMAIN_FILE=""
BOOTSTRAP_PEER=""
BOOTSTRAP_PEER_FILE=""
PUBLISHER_SEED=""
NODE_URL="http://127.0.0.1:5551"
ACCEPT_TIMEOUT=30

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain-key) DOMAIN_KEY="$2"; shift 2 ;;
    --domain-file) DOMAIN_FILE="$2"; shift 2 ;;
    --bootstrap-peer) BOOTSTRAP_PEER="$2"; shift 2 ;;
    --bootstrap-peer-file) BOOTSTRAP_PEER_FILE="$2"; shift 2 ;;
    --publisher-seed-file) PUBLISHER_SEED="$2"; shift 2 ;;
    --node-url) NODE_URL="${2%/}"; shift 2 ;;
    --accept-timeout-secs) ACCEPT_TIMEOUT="$2"; shift 2 ;;
    --run-root) RUN_ROOT="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown arg: $1" >&2; usage; exit 2 ;;
  esac
done

[[ -f "${DOMAIN_KEY}" ]] || { echo "Missing --domain-key" >&2; exit 2; }
[[ -f "${DOMAIN_FILE}" ]] || { echo "Missing --domain-file" >&2; exit 2; }
if [[ -z "${BOOTSTRAP_PEER}" && -n "${BOOTSTRAP_PEER_FILE}" ]]; then
  BOOTSTRAP_PEER="$(<"${BOOTSTRAP_PEER_FILE}")"
fi
[[ -n "${BOOTSTRAP_PEER}" ]] || { echo "Missing bootstrap peer" >&2; exit 2; }
PUBLISHER_SEED="${PUBLISHER_SEED:-${RUN_ROOT}/publisher-seed.hex}"
[[ -f "${PUBLISHER_SEED}" ]] || { echo "Missing ${PUBLISHER_SEED}. Create it with: dds-macos-e2e gen-publisher-seed --out ${PUBLISHER_SEED}" >&2; exit 2; }
[[ -f "${RUN_ROOT}/device-urn.txt" ]] || { echo "Missing ${RUN_ROOT}/device-urn.txt. Run enroll-device.sh first." >&2; exit 1; }
[[ -x "${E2E_BIN}" ]] || { echo "Missing e2e binary at ${E2E_BIN}" >&2; exit 1; }

PACKAGE_ID="com.dds.e2e.marker"
[[ -f "${RUN_ROOT}/packages/${PACKAGE_ID}.pkg" ]] || { echo "Missing ${RUN_ROOT}/packages/${PACKAGE_ID}.pkg" >&2; exit 1; }
[[ -f "${RUN_ROOT}/packages/${PACKAGE_ID}.version" ]] || { echo "Missing ${RUN_ROOT}/packages/${PACKAGE_ID}.version" >&2; exit 1; }
[[ -f "${RUN_ROOT}/packages/${PACKAGE_ID}.sha256" ]] || { echo "Missing ${RUN_ROOT}/packages/${PACKAGE_ID}.sha256" >&2; exit 1; }
PACKAGE_VERSION="$(<"${RUN_ROOT}/packages/${PACKAGE_ID}.version")"
PACKAGE_SHA="$(<"${RUN_ROOT}/packages/${PACKAGE_ID}.sha256")"
PACKAGE_SOURCE="file://${RUN_ROOT}/packages/${PACKAGE_ID}.pkg"

"${E2E_BIN}" publish \
  --domain-key "${DOMAIN_KEY}" \
  --domain "${DOMAIN_FILE}" \
  --bootstrap-peer "${BOOTSTRAP_PEER}" \
  --org-hash dds-macos-e2e \
  --tag dds-macos-e2e \
  --policy-id e2e/macos-two-machine \
  --policy-version 1 \
  --package-id "${PACKAGE_ID}" \
  --package-display-name "DDS macOS E2E Marker" \
  --package-version "${PACKAGE_VERSION}" \
  --package-source "${PACKAGE_SOURCE}" \
  --package-sha256 "${PACKAGE_SHA}" \
  --preference-domain com.dds.e2e \
  --preference-key FleetMessage \
  --preference-value-json '"dds-macos-e2e"' \
  --launchd-label com.dds.e2e.marker \
  --launchd-plist-path "${RUN_ROOT}/LaunchDaemons/com.dds.e2e.marker.plist" \
  --launchd-marker-path "${RUN_ROOT}/launchd-fired.txt" \
  --package-marker-path "${RUN_ROOT}/install-root/software-installed.txt" \
  --out "${RUN_ROOT}/manifest.json" \
  --publisher-seed-file "${PUBLISHER_SEED}"

# Publishing only sends the policy. A node that does not trust the
# publisher drops it, and every later step would wait for nothing.
DEVICE_URN="$(<"${RUN_ROOT}/device-urn.txt")"
ACCEPTED=0
for (( i = 0; i < ACCEPT_TIMEOUT; i++ )); do
  # The policies are inside a signed envelope, base64 in payload_b64.
  if curl -sf "${NODE_URL}/v1/macos/policies?device_urn=${DEVICE_URN}" | plutil -extract payload_b64 raw -o - - 2>/dev/null \
      | base64 -D 2>/dev/null | grep -q 'e2e/macos-two-machine'; then
    ACCEPTED=1
    break
  fi
  sleep 1
done
if [[ ${ACCEPTED} -eq 0 ]]; then
  echo "No node accepted the test policy. Check that trusted_roots contains the publisher URN." >&2
  echo "It is in ${RUN_ROOT}/dds.toml; set it with write-node-config.sh --trusted-root and restart the node." >&2
  exit 1
fi

echo "${RUN_ROOT}/manifest.json"
