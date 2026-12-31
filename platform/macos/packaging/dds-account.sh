#!/bin/zsh
# DDS Account — create/modify/disable/enable/delete a local macOS
# account on managed Macs, via published policy.
#
#   sudo dds-account
#
# Accounts are entries in a policy document (MacOsPolicyDocument,
# macos.local_accounts) that the Policy Agent on each matching Mac
# applies. A new version of a policy REPLACES the old one, and an account
# that is no longer in it gets disabled. So this tool always reads the
# current document, changes the entry of one person, and publishes the
# whole document again.
set -euo pipefail

DDS_COMMON="${0:A:h}/../lib/dds/dds-common.sh"
[[ -r "${DDS_COMMON}" ]] || DDS_COMMON="${0:A:h}/dds-common.sh"
[[ -r "${DDS_COMMON}" ]] || { echo "Error: DDS is not completely installed. Install the DDS package again." >&2; exit 1; }
source "${DDS_COMMON}"

require_root
trap remove_private_files EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

require_running_node

# ---- May this Mac publish? -------------------------------------------

publisher_status() {
  "${DDS_CLI}" --node-url "${NODE_URL}" policy publisher-status --platform macos
}

can_publish() { grep -qE 'Can publish:[[:space:]]*YES' <<< "$1"; }

# Callers use this in a condition, which switches `set -e` off in here:
# every step has to check its own result.
ensure_publisher_authorized() {
  local answer node_urn
  if ! answer="$(publisher_status)"; then
    err "Could not ask the node whether this Mac may publish policy. Nothing was published."
    return 1
  fi
  if can_publish "${answer}"; then
    say "This Mac may publish macOS policy."
    return 0
  fi

  say ""
  say "This Mac is not yet allowed to publish account changes."
  say "An admin has to allow it once, with their security key."
  ask_yes_no "Do that now?" y || return 1

  # Its output ends with the command for the next step, which follows here.
  if ! "${DDS_CLI}" --node-url "${NODE_URL}" policy publisher-init --platform macos >/dev/null; then
    err "This Mac could not register itself as a publisher. Nothing was published."
    return 1
  fi
  node_urn="$(publisher_status | awk '/Node URN:/ { print $3 }')" || node_urn=""
  if [[ -z "${node_urn}" ]]; then
    err "Could not read this Mac's node ID. Nothing was published."
    return 1
  fi

  say ""
  if ! choose_admin; then
    say ""
    say "Or let an admin run this on their own machine:"
    say "  sudo dds-fido2 vouch --subject-urn ${node_urn} --purpose dds:policy-publisher-macos"
    return 1
  fi
  say "This needs an ADMIN's security key (touch + PIN)."
  "${FIDO2_CLI}" vouch --node-url "${NODE_URL}" --subject-urn "${node_urn}" \
    --purpose "dds:policy-publisher-macos" "${ADMIN_ARGS[@]}" || true

  # Ask the node again: only its answer counts.
  answer="$(publisher_status)" || answer=""
  if ! can_publish "${answer}"; then
    say ""
    say "This Mac is still not allowed to publish account changes. An existing admin" >&2
    say "must approve it; nothing was published." >&2
    return 1
  fi
  say ""
  if [[ "${ADMIN_REACH}" == here ]]; then say "Done. This Mac may now publish macOS policy, but only this Mac follows it."
  else say "Done. This Mac may now publish macOS policy."; fi
}

# ---- Macs in the domain ----------------------------------------------

typeset -a DEVICE_URNS DEVICE_LABELS DEVICE_TAGS_OF DEVICE_UNIT_OF
OTHER_DEVICES=0
DEVICES_LEFT_OUT=0

# A mistyped device ID gives a policy that publishes fine and is then
# never applied, so people pick from the domain's own list.
load_devices() {
  local json rows urn label tags unit
  DEVICE_URNS=() DEVICE_LABELS=() DEVICE_TAGS_OF=() DEVICE_UNIT_OF=() OTHER_DEVICES=0 DEVICES_LEFT_OUT=0
  json="$("${DDS_CLI}" --node-url "${NODE_URL}" platform devices --json 2>/dev/null)" || return 1
  rows="$(print -r -- "${json}" | js '
    const sent = list(JSON.parse(input), "devices").filter(d => d && d.device_urn);
    const all = sent.filter(d => goodId(d.device_urn));
    const macs = all.filter(d => !d.os || /mac/i.test(d.os));
    // Many Macs have the same name. Then the end of the device ID tells them
    // apart; dds-status on the Mac shows it.
    const named = n => macs.filter(d => clean(d.hostname) === n).length;
    const name = d => { const n = clean(d.hostname); return n && named(n) < 2 ? n : (n || "(no name)") + " [ID ..." + clean(d.device_urn).slice(-6) + "]"; };
    const lines = macs.map(d => row(d.device_urn,
      [name(d), d.os_version, d.enrolled_at ? "(added " + day(d.enrolled_at) + ")" : "",
       (d.tags || []).length ? "tags: " + d.tags.join(",") : "", d.is_self ? "<- this Mac" : ""].filter(Boolean).join("  "),
      (d.tags || []).join(","), d.org_unit));
    return [row("#other", all.length - macs.length, sent.length - all.length)].concat(lines).join("\n");')" || return 1
  while IFS=$'\x1f' read -r urn label tags unit; do
    if [[ "${urn}" == "#other" ]]; then OTHER_DEVICES="${label}" DEVICES_LEFT_OUT="${tags}"; continue; fi
    [[ -n "${urn}" ]] || continue
    DEVICE_URNS+=("${urn}") DEVICE_LABELS+=("${label}") DEVICE_TAGS_OF+=("${tags}") DEVICE_UNIT_OF+=("${unit}")
  done <<< "${rows}"
}

# Sets PICKED_URNS, one ID per line: IDs of older versions can contain a
# comma. Asks again while any number is wrong: dropping a bad number
# silently once turned "Mac 9 of 4" into "all Macs".
pick_devices() {
  local i n bad
  local -a out
  PICKED_URNS=""
  say_left_out "${DEVICES_LEFT_OUT}"
  if (( ${#DEVICE_URNS} == 0 )); then
    ask "Device IDs (comma-separated, starting with urn:vouchsafe:, Enter = none): "
    PICKED_URNS="${(F)${(s:,:)REPLY}}"
    return 0
  fi
  say ""
  say "  Macs in this domain:"
  for (( i = 1; i <= ${#DEVICE_URNS}; i++ )); do
    printf '  %2d) %s\n' "$i" "${DEVICE_LABELS[$i]}"
  done
  (( OTHER_DEVICES > 0 )) && say "  (${OTHER_DEVICES} other machines are not Macs and are not listed.)"
  while true; do
    ask "Mac number(s), comma-separated (Enter = none): "
    [[ -n "${REPLY}" ]] || return 0
    out=() bad=""
    for n in ${(s:,:)REPLY}; do
      n="${n// /}"
      [[ -n "${n}" ]] || continue
      if [[ "${n}" != <-> ]] || (( n < 1 || n > ${#DEVICE_URNS} )); then
        bad="${n}"
        break
      fi
      (( ${out[(Ie)${DEVICE_URNS[$n]}]} )) || out+=("${DEVICE_URNS[$n]}")
    done
    if [[ -z "${bad}" ]] && (( ${#out} )); then
      PICKED_URNS="${(F)out}"
      return 0
    fi
    say "There is no Mac ${bad:-with that number}. Enter numbers from 1 to ${#DEVICE_URNS}."
  done
}

device_label_for() {
  local i="${DEVICE_URNS[(Ie)$1]}"
  if (( i > 0 )); then print -r -- "${DEVICE_LABELS[$i]%%  *}"; else print -r -- "$1"; fi
}

# ask_targets PROMPT VALUES... — a comma-separated list into REPLY. VALUES
# are the ones in use; a new one is allowed, but confirmed, because a typo
# gives a policy that nothing ever applies.
ask_targets() {
  local prompt="$1" item unknown
  local -aU known
  shift
  known=("$@")
  known=(${known:#})
  (( ${#known} )) && say "  In use now: ${(j:, :)known}"
  while true; do
    ask "${prompt}"
    unknown=""
    for item in ${(s:,:)REPLY}; do
      item="${${item## #}%% #}"
      [[ -z "${item}" ]] || (( ${known[(Ie)${item}]} )) || unknown="${unknown:+${unknown}, }${item}"
    done
    [[ -n "${unknown}" ]] || return 0
    local answer="${REPLY}"
    if ask_yes_no "No Mac has '${unknown}' yet. Use it anyway?" n; then
      REPLY="${answer}"
      return 0
    fi
  done
}

# Sets TAGS, UNITS, URNS. Fails when the person does not want to target
# everything and chose nothing.
ask_scope() {
  local default_pick=y
  TAGS="" UNITS="" URNS=""
  say ""
  say "--- Which Macs? ---"
  say "A Mac is included when it matches ANY of these. Leave a line empty to skip it."
  say "Tags and org units also cover Macs that join later; single Macs do not."
  say "(Every Mac gets a tag when it joins: auto-provisioned, or bootstrap-node.)"
  ask_targets "Device tags (comma-separated, Enter = none): " ${(s:,:)${(j:,:)DEVICE_TAGS_OF}}
  TAGS="${REPLY}"
  ask_targets "Org units (comma-separated, Enter = none): " "${DEVICE_UNIT_OF[@]}"
  UNITS="${REPLY}"
  [[ -n "${TAGS}${UNITS}" ]] && default_pick=n
  if ask_yes_no "Pick from the enrolled device list?" "${default_pick}"; then
    pick_devices
    URNS="${PICKED_URNS}"
  fi
  [[ -n "${TAGS}${UNITS}${URNS}" ]] && return 0
  say ""
  if (( ${#DEVICE_URNS} > 0 )); then
    say "No target chosen: this will apply to ALL ${#DEVICE_URNS} Macs in the domain, and to every Mac that joins later."
  else
    say "No target chosen: this will apply to ALL Macs in the domain, and to every Mac that joins later."
  fi
  ask "Type ALL to continue (Enter = stop): "
  [[ "${REPLY}" == "ALL" ]] && return 0
  say "Stopped. Nothing was published."
  return 1
}

# ---- Policies --------------------------------------------------------

typeset -a POLICY_IDS

# IDs of the policies the Macs see now. Only a help for choosing: a
# switched-off policy is not in here, but fetch_policy finds it.
load_policy_ids() {
  local urn all="" one rows
  POLICY_IDS=()
  for urn in "${(@)DEVICE_URNS[1,25]}"; do
    one="$("${DDS_CLI}" --node-url "${NODE_URL}" platform macos policies --device-urn "${urn}" --json 2>/dev/null)" || continue
    all+="${one}"$'\x1e'
  done
  [[ -n "${all}" ]] || return 0
  rows="$(print -r -- "${all}" | js '
    const ids = [];
    input.split("\u001e").forEach(part => {
      if (!part.trim()) return;
      list(JSON.parse(part), "policies").forEach(p => { if (p.policy_id && goodId(p.policy_id) && ids.indexOf(p.policy_id) < 0) ids.push(p.policy_id); });
    });
    return ids.sort().map(clean).join("\n");')" || return 0
  POLICY_IDS=(${(f)rows})
}

# fetch_policy ID — sets POLICY_FOUND, POLICY_VERSION, POLICY_ENFORCEMENT,
# POLICY_NAME, POLICY_DOC. Fails only when the node could not be asked.
fetch_policy() {
  local json fields
  POLICY_FOUND=0 POLICY_VERSION=0 POLICY_ENFORCEMENT="" POLICY_NAME="" POLICY_DOC=""
  json="$("${DDS_CLI}" --node-url "${NODE_URL}" policy current --platform macos --policy-id "$1" --json)" || return 1
  fields="$(print -r -- "${json}" | js '
    const p = JSON.parse(input);
    if (typeof p.found !== "boolean") throw new Error("unexpected answer");
    if (!p.found) return row("no");
    if (!p.document) throw new Error("no document");
    return row("yes", p.version, p.enforcement || p.document.enforcement, p.document.display_name);')" || return 1
  local found
  IFS=$'\x1f' read -r found POLICY_VERSION POLICY_ENFORCEMENT POLICY_NAME <<< "${fields}"
  [[ "${found}" == yes ]] || { POLICY_VERSION=0; return 0; }
  POLICY_FOUND=1
  POLICY_DOC="$(print -r -- "${json}" | js 'return JSON.stringify(JSON.parse(input).document, null, 2);')"
}

# accounts_in — "alice — Create (Alice A, /bin/zsh)" lines for the
# document on stdin, with everything that an action sets.
accounts_in() {
  js '
    const order = [], by = {};
    // "No" is the normal case for a new account, but news for a change.
    const flag = (a, key, text) => a[key] ? text : a[key] === false && a.action === "Modify" ? "not " + text : "";
    const what = a => {
      const sets = a.action !== "Create" && a.action !== "Modify" ? "" : [a.full_name, a.shell,
        flag(a, "admin", "administrator"), flag(a, "hidden", "hidden")].map(clean).filter(Boolean).join(", ");
      return clean(a.action) + (sets ? " (" + sets + ")" : "");
    };
    ((JSON.parse(input).macos || {}).local_accounts || []).forEach(a => {
      if (!by[a.username]) { by[a.username] = []; order.push(a.username); }
      by[a.username].push(what(a));
    });
    return order.map(u => clean(u) + " — " + by[u].join(", ")).join("\n");'
}

# What the document on stdin does with one account, e.g. "Create, Enable".
actions_for() {
  js 'return ((JSON.parse(input).macos || {}).local_accounts || []).filter(a => a.username === args[0]).map(a => clean(a.action)).join(", ");' "$1"
}

# edit_policy — the current document (or nothing) on stdin, the new one on
# stdout. Every other entry, and every field that was left blank, stays.
# Arguments: id name version enforcement action user full_name shell admin
# hidden scope(keep|new) tags units urns
edit_policy() {
  js '
    const [id, name, version, enforcement, action, user, full, shell, admin, hidden, scope, tags, units, urns] = args;
    const split = s => s.split(",").map(x => x.trim()).filter(Boolean);
    const doc = input.trim() ? JSON.parse(input) : { policy_id: id, display_name: name, version: 1, scope: {}, settings: [], enforcement: enforcement, macos: {} };
    doc.version = Number(version);
    doc.enforcement = enforcement;
    if (scope === "new") doc.scope = { device_tags: split(tags), org_units: split(units), identity_urns: urns.split("\n").map(x => x.trim()).filter(Boolean) };
    if (action === "Keep") return JSON.stringify(doc, null, 2);

    const answered = {};
    if (full) answered.full_name = full;
    if (shell) answered.shell = shell;
    if (admin) answered.admin = admin === "true";
    if (hidden) answered.hidden = hidden === "true";

    doc.macos = doc.macos || {};
    const all = doc.macos.local_accounts || [];
    const mine = all.filter(a => a.username === user);
    const has = what => mine.find(a => a.action === what);
    const entry = (what, from) => Object.assign({}, from || {}, { username: user, action: what });
    let next;
    if (action === "Create") {
      next = [Object.assign(entry("Create"), answered)];
    } else if (action === "Modify") {
      // Changing a Create in place keeps the account for Macs that join later.
      const base = has("Create") || has("Modify");
      next = base ? mine.map(a => a === base ? Object.assign({}, a, answered) : a)
                  : mine.concat([Object.assign(entry("Modify"), answered)]);
    } else if (action === "Delete") {
      next = [entry("Delete")];
    } else if (action === "Disable") {
      // The agent ignores the other fields of a Disable; they are kept so
      // that Enable can bring the original entry back.
      next = [entry("Disable", has("Create") || has("Disable"))];
    } else if (action === "Enable") {
      const off = has("Disable");
      const wasCreate = off && Object.keys(off).length > 2 ? entry("Create", off) : null;
      const base = has("Create") || wasCreate || has("Modify");
      next = (base ? [base] : []).concat([entry("Enable")]);
    } else {
      throw new Error("unknown action");
    }
    const at = all.findIndex(a => a.username === user);
    const others = all.filter(a => a.username !== user);
    others.splice.apply(others, [at < 0 ? others.length : at, 0].concat(next));
    doc.macos.local_accounts = others;
    return JSON.stringify(doc, null, 2);' "$@"
}

describe_scope() {
  local rows kind value
  local -a parts
  rows="$(js '
    const s = JSON.parse(input).scope || {};
    return [].concat((s.device_tags || []).map(x => row("tag", x)), (s.org_units || []).map(x => row("org unit", x)),
      (s.identity_urns || []).map(x => row("mac", x))).join("\n");')" || return 1
  if [[ -z "${rows}" ]]; then
    say "ALL Macs in the domain"
    return 0
  fi
  while IFS=$'\x1f' read -r kind value; do
    [[ "${kind}" == mac ]] && parts+=("$(device_label_for "${value}")") || parts+=("${kind} ${value}")
  done <<< "${rows}"
  say "${(j:, :)parts}"
}

# ---- Questions about the account -------------------------------------

ask_username() {
  while true; do
    ask "Username (for example jsmith, Enter = go back): "
    case "${REPLY}" in
      "") return 1 ;;
      root) say "The root account cannot be managed by DDS." ;;
      _*|daemon|nobody) say "'${REPLY}' is a macOS system account and cannot be managed by DDS." ;;
      *)
        # Not into USERNAME: in zsh that is the current user, and
        # assigning it tries to switch to that user.
        ACCT_USERNAME="${REPLY}"
        [[ "${ACCT_USERNAME}" =~ '^[a-z0-9][a-z0-9._-]*$' ]] && return 0
        say "Username must be lower-case letters, digits, '.', '_' or '-', for example jsmith."
        ;;
    esac
  done
}

# ask_shell PROMPT DEFAULT
ask_shell() {
  while true; do
    ask "$1"
    SHELL_PATH="${REPLY:-$2}"
    [[ -z "${SHELL_PATH}" || "${SHELL_PATH}" =~ '^/[A-Za-z0-9._/-]+$' ]] && return 0
    say "The shell is a full path, for example /bin/zsh."
  done
}

# Three answers: "" leaves the setting as it is.
ask_change() {
  while true; do
    ask "$1 [y = yes, n = no, Enter = leave unchanged]: "
    case "${REPLY}" in
      [Yy]*) REPLY="true"; return 0 ;;
      [Nn]*) REPLY="false"; return 0 ;;
      "") return 0 ;;
    esac
  done
}

ask_enforcement() {
  local default=1
  say ""
  say "--- Enforcement ---"
  if [[ ${POLICY_FOUND} -eq 1 ]]; then
    case "${POLICY_ENFORCEMENT}" in
      Audit) default=2 ;;
      Disabled) default=3 ;;
    esac
    say "The policy is now: ${POLICY_ENFORCEMENT}"
  fi
  say "1) Enforce (the Macs make the change)"
  say "2) Audit (the Macs only write down what they would change)"
  say "3) Disabled (switch this policy off; accounts it created get disabled)"
  while true; do
    ask "Choice [1-3, Enter = ${default}]: "
    case "${REPLY:-${default}}" in
      1) ENFORCEMENT="Enforce"; return 0 ;;
      2) ENFORCEMENT="Audit"; return 0 ;;
      3) ENFORCEMENT="Disabled"; return 0 ;;
      *) say "Please enter 1, 2 or 3." ;;
    esac
  done
}

# Which policy does this account belong in? Sets POLICY_ID and the
# variables of fetch_policy.
ask_policy_id() {
  local id suggested="accounts/${ACCT_USERNAME}" doc_actions
  local -a owners
  load_policy_ids
  say ""
  say "--- Policy ---"
  if [[ "${ACCOUNT_ACTION}" != Create ]]; then
    for id in "${(@)POLICY_IDS[1,25]}"; do
      fetch_policy "${id}" 2>/dev/null || continue
      [[ ${POLICY_FOUND} -eq 1 ]] || continue
      doc_actions="$(print -r -- "${POLICY_DOC}" | actions_for "${ACCT_USERNAME}")" || continue
      [[ -n "${doc_actions}" ]] && owners+=("${id}")
    done
    if (( ${#owners} > 0 )); then
      suggested="${owners[1]}"
      say "${ACCT_USERNAME} is managed by: ${(j:, :)owners}"
    fi
  elif (( ${#POLICY_IDS} > 0 )); then
    say "Existing policies: ${(j:, :)POLICY_IDS}"
    say "Give an existing ID to add ${ACCT_USERNAME} to it, or press Enter for a new one."
  fi
  while true; do
    ask "Policy ID [${suggested}]: "
    POLICY_ID="${REPLY:-${suggested}}"
    [[ "${POLICY_ID}" =~ '^[A-Za-z0-9][A-Za-z0-9._/-]*$' ]] && break
    say "Use letters, digits, '/', '.', '_' or '-', for example accounts/engineering-laptops."
  done
  if ! fetch_policy "${POLICY_ID}"; then
    # Guessing "new policy, version 1" here would replace what we cannot see.
    err "Could not read the current policy '${POLICY_ID}' from the node. Nothing was published."
    return 1
  fi
}

# ---- The one job of this tool ----------------------------------------

change_account() {
  local current_actions="" new_doc before after result line
  local FULL_NAME="" SHELL_PATH="" IS_ADMIN="" IS_HIDDEN="" SCOPE_MODE="new"

  ensure_publisher_authorized || return 1

  say ""
  say "--- What should happen? ---"
  say "1) Create"
  say "2) Modify"
  say "3) Delete"
  say "4) Disable"
  say "5) Enable"
  while true; do
    ask "Choice [1-5, Enter = go back]: "
    case "${REPLY}" in
      1) ACCOUNT_ACTION="Create" ;;
      2) ACCOUNT_ACTION="Modify" ;;
      3) ACCOUNT_ACTION="Delete" ;;
      4) ACCOUNT_ACTION="Disable" ;;
      5) ACCOUNT_ACTION="Enable" ;;
      "") return 0 ;;
      *) say "Please enter a number from 1 to 5."; continue ;;
    esac
    break
  done
  ask_username || return 0

  if [[ "${ACCOUNT_ACTION}" == Delete ]]; then
    say ""
    say "This deletes the account ${ACCT_USERNAME} on every machine in the scope. Their files"
    say "in the home folder are kept. To block sign-in only, choose Disable."
    ask_yes_no "Continue?" n || return 0
  fi

  if ! load_devices; then
    say "(The list of Macs is not available; device IDs have to be typed.)"
  fi
  ask_policy_id || return 1

  if [[ ${POLICY_FOUND} -eq 1 ]]; then
    say ""
    say "'${POLICY_ID}' exists: version ${POLICY_VERSION} (${POLICY_ENFORCEMENT}), for $(print -r -- "${POLICY_DOC}" | describe_scope)."
    current_actions="$(print -r -- "${POLICY_DOC}" | actions_for "${ACCT_USERNAME}")" || current_actions=""
    case "${ACCOUNT_ACTION}:${current_actions}" in
      Create:*Create*|Create:*Modify*|Delete:Delete|Disable:Disable|Enable:*Enable)
        say "It already has: ${ACCT_USERNAME} — ${current_actions}."
        [[ "${ACCOUNT_ACTION}" == Create ]] && say "To change the account itself, choose Modify."
        ask_yes_no "Keep that and change only the target or the enforcement?" n || return 0
        ACCOUNT_ACTION="Keep"
        ;;
      Modify:Delete)
        say "This policy deletes ${ACCT_USERNAME}. To bring the account back, choose Create."
        return 0
        ;;
      Modify:Disable)
        say "This policy disables ${ACCT_USERNAME}. Choose Enable first, then Modify."
        return 0
        ;;
    esac
  elif [[ "${ACCOUNT_ACTION}" != Create ]]; then
    say ""
    say "There is no policy '${POLICY_ID}' yet, so a new one will be made."
    say "If another policy creates ${ACCT_USERNAME}, use the ID of that policy instead:"
    say "otherwise Macs that join later still get the account from it."
    ask_yes_no "Make a new policy?" n || return 0
  fi

  DISPLAY_NAME="${POLICY_NAME}"
  if [[ ${POLICY_FOUND} -eq 0 ]]; then
    ask "Policy display name [${POLICY_ID}]: "
    DISPLAY_NAME="${REPLY:-${POLICY_ID}}"
  fi

  case "${ACCOUNT_ACTION}" in
    Create)
      say ""
      ask "Full name (for example Jane Smith): "
      FULL_NAME="${REPLY}"
      ask_shell "Shell [/bin/zsh]: " /bin/zsh
      IS_ADMIN="false" IS_HIDDEN="false"
      ask_yes_no "Administrator of the Mac?" n && IS_ADMIN="true"
      ask_yes_no "Hide from the login window?" n && IS_HIDDEN="true"
      ;;
    Modify)
      say ""
      ask "Full name (Enter = leave unchanged): "
      FULL_NAME="${REPLY}"
      ask_shell "Shell (Enter = leave unchanged): " ""
      ask_change "Administrator of the Mac?"
      IS_ADMIN="${REPLY}"
      ask_change "Hide from the login window?"
      IS_HIDDEN="${REPLY}"
      if [[ -z "${FULL_NAME}${SHELL_PATH}${IS_ADMIN}${IS_HIDDEN}" ]]; then
        say "Nothing to change. Nothing was published."
        return 0
      fi
      ;;
  esac

  TAGS="" UNITS="" URNS=""
  if [[ ${POLICY_FOUND} -eq 1 ]]; then
    say ""
    if ask_yes_no "Keep the current target ($(print -r -- "${POLICY_DOC}" | describe_scope))?" y; then
      SCOPE_MODE="keep"
    else
      say "Note: Macs that are no longer included will DISABLE the accounts this policy created."
    fi
  fi
  if [[ "${SCOPE_MODE}" == new ]]; then
    ask_scope || return 0
  fi
  ask_enforcement

  # An explicit "current + 1", not the server's --auto-version: when
  # somebody else published in the meantime the node refuses this version,
  # instead of letting it wipe out their change.
  local version=$(( POLICY_VERSION + 1 ))
  if ! new_doc="$(print -r -- "${POLICY_DOC}" | edit_policy "${POLICY_ID}" "${DISPLAY_NAME}" "${version}" "${ENFORCEMENT}" \
      "${ACCOUNT_ACTION}" "${ACCT_USERNAME}" "${FULL_NAME}" "${SHELL_PATH}" "${IS_ADMIN}" "${IS_HIDDEN}" \
      "${SCOPE_MODE}" "${TAGS}" "${UNITS}" "${URNS}")"; then
    err "Could not build the new policy. Nothing was published."
    return 1
  fi
  after="$(print -r -- "${new_doc}" | accounts_in)"

  say ""
  say "--- Please check ---"
  say "Policy:       ${POLICY_ID}, version ${version}"
  say "Applies to:   $(print -r -- "${new_doc}" | describe_scope)"
  say "Enforcement:  ${ENFORCEMENT}"
  if [[ ${POLICY_FOUND} -eq 1 ]]; then
    before="$(print -r -- "${POLICY_DOC}" | accounts_in)"
    say "Accounts now:"
    print -r -- "${before:-(none)}" | sed 's/^/    /'
    say "Accounts after this change:"
  else
    say "Accounts:"
  fi
  print -r -- "${after}" | sed 's/^/    /'
  say ""
  while true; do
    ask "Publish this? [y = yes, v = view the whole document, N = no]: "
    case "${REPLY}" in
      [Yy]*) break ;;
      [Vv]*) print -r -- "${new_doc}" ;;
      *) say "Stopped. Nothing was published."; return 0 ;;
    esac
  done

  private_file
  print -r -- "${new_doc}" > "${TMP_FILE}"
  if ! result="$("${DDS_CLI}" --node-url "${NODE_URL}" policy publish-macos --from-file "${TMP_FILE}" --json)"; then
    # The reason is on stderr already; stdout may hold the server's answer.
    say ""
    say "Nothing was published. If somebody else changed '${POLICY_ID}' in the meantime," >&2
    say "start again: the tool then works with the new version." >&2
    return 1
  fi

  say ""
  print -r -- "${result}" | js '
    const r = JSON.parse(input), out = [];
    if (r.outcome === "unchanged") return "Nothing changed: exactly this policy was already published.";
    out.push("Published version " + (r.version || args[1]) + " of " + args[0] + ".");
    if (r.matching_devices === 0) out.push("WARNING: no machine matches this target yet, so nothing happens until one does.");
    else if (r.matching_devices > 0) {
      const names = (r.matching_hostnames || []).map(clean).filter(Boolean);
      const more = r.matching_devices - names.length;
      out.push("It applies to " + r.matching_devices + (r.matching_devices === 1 ? " machine" : " machines") +
        (names.length ? ": " + names.join(", ") + (more > 0 ? " and " + more + " more" : "") : "") + ".");
    }
    (r.warnings || []).forEach(w => out.push("Note: " + clean(w)));
    return out.join("\n");' "${POLICY_ID}" "${version}" || say "Published version ${version} of ${POLICY_ID}."
  say "The Macs apply it within about a minute."
  say "To check it on a Mac, run there: sudo dds-status"
  if [[ "${ACCOUNT_ACTION}" == Create && "${ENFORCEMENT}" == Enforce ]]; then
    say ""
    say "The account gets a random password that nobody knows. Before ${ACCT_USERNAME} can sign in,"
    say "an administrator must set one on that Mac:"
    say "  sudo sysadminctl -resetPasswordFor ${ACCT_USERNAME} -newPassword -"
  fi
}

while true; do
  say ""
  say "=== DDS Account ==="
  say ""
  say "1) Create/modify/disable/enable/delete a local account"
  say "2) Check / authorize this node to publish policy"
  say "3) Exit"
  say ""
  ask "Choice [1-3]: "
  case "${REPLY}" in
    1) change_account || true ;;
    2) ensure_publisher_authorized || true ;;
    3) exit 0 ;;
    "") ;;
    *) say "Please enter a number from 1 to 3." ;;
  esac
done
