#!/bin/sh
# DDS macOS — LaunchDaemon entrypoint of the policy agent.
#
# Without its settings the agent ends at once, and launchd would start it
# again every 10 seconds for ever, with a line in the log each time. So
# wait here until the settings are there, then become the agent.
#
# Setting up a Mac restarts this service, so nobody has to wait for the
# next look.
set -eu

ROOT="/Library/Application Support/DDS"
SETTINGS="${ROOT}/appsettings.json"

# The two settings that a Mac gets when it joins a domain.
has_setting() { tr -d '[:space:]' 2>/dev/null < "${SETTINGS}" | grep -qi "\"$1\":\"$2"; }

waiting=0
until [ -r "${SETTINGS}" ] && has_setting DeviceUrn 'urn:' && has_setting PinnedNodePubkeyB64 '[^"]'; do
    if [ "${waiting}" -eq 0 ]; then
        waiting=1
        if [ -e "${ROOT}/node-data/setup.env" ]; then
            next="Finish the setup of this Mac: sudo dds-bootstrap-domain"
        elif [ -e "${ROOT}/node-data/admission.cbor" ]; then
            next="Finish the setup of this Mac: sudo dds-node provision --resume"
        else
            next="This Mac belongs to no domain yet. Start one: sudo dds-bootstrap-domain, or join one: sudo dds-node provision <path to provision.dds>"
        fi
        echo "$(date '+%Y-%m-%d %H:%M:%S') The policy agent waits, no policies are applied. ${next}" >&2
    fi
    sleep 30
done

exec /usr/local/lib/dds/DdsPolicyAgent.MacOS --contentRoot "${ROOT}"
