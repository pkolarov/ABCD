#!/bin/zsh
# One stand-in for every program the operator scripts call. It is linked
# under each program's name, writes down how it was called, and answers
# from files in the sandbox ($DDS_TEST_BOX).
#
# A test changes an answer by writing $BOX/on/<program>-<subcommand>:
# that file is sourced instead of the default below.
box="${DDS_TEST_BOX:?}"
tool="${0:t}"
print -r -- "${tool} ${(j: :)${(q-)@}}" >> "${box}/calls"

root="${box}/Application Support/DDS"
node="${root}/node-data"

# The first words that are not options, e.g. "policy-current".
typeset -a words
words=()
skip=0
for a in "$@"; do
  if (( skip )); then skip=0; continue; fi
  case "$a" in
    --node-url) skip=1 ;;
    -*) (( ${#words} )) && break ;;
    *) words+=("$a"); (( ${#words} == 2 )) && break ;;
  esac
done

option() { # option NAME ARGS... -> its value
  local want="$1"; shift
  while (( $# )); do [[ "$1" == "${want}" ]] && { print -r -- "${2:-}"; return 0; }; shift; done
}

for name in "${tool}-${words[1]:-}-${words[2]:-}" "${tool}-${words[1]:-}" "${tool}"; do
  if [[ -f "${box}/on/${name}" ]]; then
    source "${box}/on/${name}"
    exit $?
  fi
done

answer() { [[ -f "${box}/$1" ]] && cat "${box}/$1" || print -r -- "$2"; }

case "${tool}" in
  python3)
    print "xcode-select: note: No developer tools were found, requesting install." >&2
    exit 1 ;;
  sleep|chown|logger|clear) exit 0 ;;
  hostname) [[ "${1:-}" == -s ]] && print testmac || print testmac.local ;;
  sw_vers) print 15.1 ;;
  pkgutil) exit 0 ;;

  launchctl)
    service="${${2:-}#system/}"
    case "$1" in
      enable) ;;
      kickstart|bootstrap)
        [[ "$1" == kickstart ]] && service="${${3:-}#system/}" || service="${${3:-}:t:r}"
        if [[ "$1" == kickstart ]]; then [[ -e "${box}/loaded/${service}" ]] || exit 113
        else [[ -e "${box}/loaded/${service}" ]] && exit 5; fi
        : > "${box}/loaded/${service}"
        if [[ "${service}" == com.dds.node ]]; then
          if [[ -e "${box}/node-cannot-start" ]]; then : > "${box}/node-down"; else rm -f "${box}/node-down"; fi
        fi ;;
      bootout) [[ -e "${box}/loaded/${service}" ]] || exit 3; rm -f "${box}/loaded/${service:?}"; [[ "${service}" == com.dds.node ]] && : > "${box}/node-down"; exit 0 ;;
      print) [[ -e "${box}/loaded/${service}" ]] || exit 113; print "	state = running" ;;
      print-disabled) answer print-disabled "" ;;
    esac ;;

  curl)
    [[ -e "${box}/node-down" ]] && exit 7
    url="${${(M)@:#http*}[1]}" body="" code=200
    file="http/${${${url#http://localhost/}%%\?*}//\//_}"
    [[ "$*" == *--data-binary* ]] && cat >> "${box}/posts" && print >> "${box}/posts"
    [[ -f "${box}/${file}.code" ]] && code="$(<"${box}/${file}.code")"
    [[ -f "${box}/${file}" ]] && body="$(<"${box}/${file}")" || { [[ -f "${box}/${file}.code" ]] || code=404; }
    if [[ "${1:-}" == -sf ]] && (( code >= 400 )); then exit 22; fi
    print -rn -- "${body}"
    [[ "$*" == *%{http_code}* ]] && print -rn -- $'\n'"${code}"
    exit 0 ;;

  security)
    # The keychain is a file of "account<TAB>secret" lines.
    account="$(option -a "$@")" keychain="${box}/keychain"
    case "$1" in
      add-generic-password) print -r -- "${account}	$(option -w "$@")" >> "${keychain}" ;;
      find-generic-password|delete-generic-password)
        line="$(awk -F'\t' -v a="${account}" 'a == "" || $1 == a { print; exit }' "${keychain}" 2>/dev/null)"
        [[ -n "${line}" ]] || { print "SecKeychainSearchCopyNext: The specified item could not be found in the keychain." >&2; exit 44; }
        if [[ "$1" == find-generic-password ]]; then
          [[ "$*" == *" -w"* ]] && print -r -- "${line#*	}"
          exit 0
        fi
        grep -vxF -- "${line}" "${keychain}" > "${keychain}.new"; mv -f "${keychain}.new" "${keychain}" ;;
    esac ;;

  dds-node)
    case "${1:-}" in
      version|--version) print "dds-node 1.8.5" ;;
      init-domain)
        dir="$(option --dir "$@")"
        [[ -e "${dir}/domain.toml" || -e "${dir}/domain_key.bin" ]] && { print "Error: a domain exists already" >&2; exit 1; }
        print -r -- "name = \"$(option --name "$@")\"
id = \"dds-dom:TEST\"
pubkey = \"aabb\"
pq_pubkey = \"ccdd\"" > "${dir}/domain.toml"
        if [[ "$*" == *--fido2* ]]; then print "credential_id" > "${dir}/domain_key.bin"
        else print -r -- "nonce salt ${DDS_DOMAIN_PASSPHRASE:-}" > "${dir}/domain_key.bin"; fi ;;
      gen-node-key) print "peer_id: 12D3KooWTestPeer"; print "kem_pubkey_hex: 0a0b" ;;
      admit|create-provision-bundle)
        key="$(option --domain-key "$@")"; key="${key:-$(option --dir "$@")/domain_key.bin}"
        if grep -q nonce "${key}" && [[ "$(<"${key}")" != "nonce salt ${DDS_DOMAIN_PASSPHRASE:-}" ]]; then
          print "Error: Wrong domain passphrase." >&2; exit 1
        fi
        out="$(option --out "$@")"
        if [[ "$1" == admit ]]; then print "cert for $(option --peer-id "$@") kem $(option --kem-pubkey "$@")" > "${out}"
        else
          print "bundle org=$(option --org "$@") $(grep bootstrap_admin_urn "$(option --config "$@")") bootstrap_peers" > "${out}"
          print "Bundle integrity fingerprint: ab12cd34"
          print "Provision bundle created:\n  file: ${out}\n  sudo dds-node provision ${out}"
        fi ;;
      provision) print "cert" > "${node}/admission.cbor"; print "Provisioned." ;;
      *) exit 2 ;;
    esac ;;

  dds)
    case "${words[1]:-}-${words[2]:-}" in
      policy-publisher-status) answer publisher-status $'Platform: macos\nNode URN: urn:vouchsafe:node.aaa\nCan publish: YES' ;;
      policy-publisher-init) print "Registered this node." ;;
      policy-current)
        id="$(option --policy-id "$@")"
        answer "policies/${id//\//_}" '{"found":false}' ;;
      policy-publish-macos)
        cp "$(option --from-file "$@")" "${box}/published.json"
        version="$(sed -n 's/^  "version": \([0-9]*\).*/\1/p' "${box}/published.json")"
        answer publish-result '{"version":'"${version}"',"previous_version":0,"outcome":"published","matching_devices":2,"matching_hostnames":["mac-a","mac-b"],"warnings":[]}' ;;
      platform-devices) answer devices.json '[]' ;;
      platform-macos) answer device-policies.json '{"policies":[]}' ;;
      cp-enrolled-users) answer people.json '{"users":[]}' ;;
      admin-list) print "Jane Smith  first admin" ;;
      debug-config) exit 0 ;;
      *) print "stub dds: unknown command: $*" >&2; exit 2 ;;
    esac ;;

  dds-fido2)
    case "${words[1]:-}" in
      list-admins) answer admins.json '[]' ;;
      vouch) print "Vouched for $(option --subject-urn "$@")." ;;
      revoke-vouch) print "Removed." ;;
      renew-admin) print "Renewed: your registration is now valid until 2027-12-31." ;;
      new-user) print "Enrolled:"; print "  urn: urn:vouchsafe:$(option --label "$@").new123" ;;
      admin-setup) print "Admin created."; print "  urn: urn:vouchsafe:admin.first1" ;;
    esac ;;
  dds-bootstrap-domain|dds-enroll-admin|dds-admit-node|dds-status|dds-uninstall) print "[ran ${tool}]" ;;
  *) print "stub: unknown program ${tool}" >&2; exit 127 ;;
esac
