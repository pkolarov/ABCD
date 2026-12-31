#!/usr/bin/env python3
"""JSON and config-file work for the DDS operator commands on Linux.

Installed as /usr/share/dds/dds-helper.py and called by the shell wizards
through `helper` in dds-common.sh. The decisions live here, not in inline
snippets, so the tests in platform/linux/tests exercise the shipped code.

Values are passed as arguments, on stdin or in DDS_* environment
variables, never pasted into source text. Names that come from the
network are stripped of control characters before they are printed. An
entry whose ID contains such characters is left out, see good_id.
"""

import hashlib
import json
import os
import re
import sys
import tempfile
import time
import unicodedata

ADMIN_LABEL = "admin"
# An admin is called "DDS Administrator" or "anna (DDS Administrator)".
ADMIN_ENDINGS = ("DDS Administrator", "DDS Administrator)")
ACCOUNT_ACTIONS = ("Create", "Modify", "Delete", "Disable", "Enable")


# ---------------------------------------------------------------- basics


def clean(value, limit=80):
    """Printable, single-line text. Display names are chosen by whoever enrolled."""
    text = "".join(c if c.isprintable() else " " for c in str(value or ""))
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def good_id(value):
    """False for an ID that DDS itself never makes and that could fake a
    second line in a list, or redraw the screen: control and direction
    characters, line separators, quotes. Older versions allowed spaces."""
    return isinstance(value, str) and not any(
        c == '"' or unicodedata.category(c)[0] == "C" or unicodedata.category(c) in ("Zl", "Zp") for c in value
    )


def load_json(text, default=None):
    try:
        return json.loads(text)
    except ValueError:
        return default


def read_json_file(path, default=None):
    try:
        with open(path, encoding="utf-8-sig") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def write_file(path, text, mode=None):
    """Replace `path` in one step so a crash never leaves half a file."""
    if mode is None:
        try:
            mode = os.stat(path).st_mode & 0o777
        except OSError:
            mode = 0o600
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def fail(sentence):
    sys.stderr.write("Error: %s\n" % sentence)
    sys.exit(1)


def csv(text):
    return [part.strip() for part in (text or "").split(",") if part.strip()]


def urn_label(urn):
    """`jsmith` from urn:vouchsafe:jsmith.<hash>."""
    tail = urn.split(":", 2)[-1]
    return tail.rsplit(".", 1)[0] if "." in tail else tail


def day(ts):
    return time.strftime("%Y-%m-%d", time.gmtime(ts))


# ------------------------------------------------------------ small reads


def cmd_field(args):
    """field KEY[.KEY...]: print one value of the JSON object on stdin."""
    value = load_json(sys.stdin.read())
    for key in args[0].split("."):
        value = value.get(key) if isinstance(value, dict) else None
    if value is None:
        return
    if isinstance(value, bool):
        value = "true" if value else "false"
    print(clean(value, 4096) if isinstance(value, str) else value)


ERROR_TEXT = {
    "not_authorized": "This action needs administrator rights. Run it with sudo.",
    "permission_denied": "DDS refused this action.",
    "invalid_request": "The DDS service did not accept the request.",
    "already_enrolled": "This is already registered.",
    "invalid_label": "The name contains characters DDS does not accept.",
    "network_part_down": "The network part of the DDS service is not running.",
    "busy": "The DDS service is busy. Try again in a moment.",
}


def cmd_error_text(_args):
    """error-text: one sentence for the error body on stdin."""
    raw = sys.stdin.read()
    body = load_json(raw, {})
    body = body if isinstance(body, dict) else {}
    text = body.get("message") or ERROR_TEXT.get(body.get("error"))
    code = clean(body.get("error"))
    if text:
        print(clean(text, 500))
    elif code:
        print("The DDS service refused the request [%s]." % code)
    else:
        print("The DDS service refused the request.")


# ------------------------------------------------------- domain key, bundle


def cmd_key_kind(args):
    """key-kind FILE: security-key | passphrase | none | unknown.

    domain_key.bin is a CBOR map with a format number under "v". A join
    file carries the same bytes in its "domain_key" field."""
    try:
        with open(args[0], "rb") as f:
            blob = f.read()
    except OSError:
        print("unknown")
        return
    inside = blob.find(b"\x6adomain_key")
    if inside >= 0:
        blob = blob[inside:]
    m = re.search(rb"\x61v([\x01-\x17])", blob)
    number = m.group(1)[0] if m else 0
    kinds = {1: "none", 4: "none", 2: "passphrase", 5: "passphrase", 3: "security-key"}
    if number not in kinds and b"credential_id" in blob:
        print("security-key")
        return
    print(kinds.get(number, "unknown"))


def cbor_text(blob, key):
    """Value of a text field in a flat CBOR map, or ''."""
    name = key.encode()
    at = blob.find(bytes([0x60 + len(name)]) + name)
    if at < 0:
        return ""
    at += 1 + len(name)
    if at >= len(blob):
        return ""
    head = blob[at]
    if 0x60 <= head <= 0x77:
        size, at = head - 0x60, at + 1
    elif head == 0x78:
        size, at = blob[at + 1], at + 2
    elif head == 0x79:
        size, at = int.from_bytes(blob[at + 1 : at + 3], "big"), at + 3
    else:
        return ""
    return blob[at : at + size].decode("utf-8", "replace")


def cmd_bundle_info(args):
    """bundle-info FILE: domain, admin and fingerprint, tab-separated."""
    try:
        with open(args[0], "rb") as f:
            blob = f.read()
    except OSError:
        sys.exit(1)
    fields = [cbor_text(blob, k) for k in ("domain_name", "bootstrap_admin_urn", "fingerprint")]
    print("\t".join(clean(f, 300) or "-" for f in fields))


# ----------------------------------------------------------- policy agent

# The agent's settings may contain comments and a comma before a closing
# bracket. Texts in quotes are matched first, so they stay as they are.
COMMENT_RE = re.compile(r'("(?:\\.|[^"\\])*")|//[^\n]*|/\*.*?\*/', re.S)
COMMA_RE = re.compile(r'("(?:\\.|[^"\\])*")|,(?=\s*[\]}])', re.S)


def setting(section, name):
    """The agent does not look at upper and lower case in names."""
    for key, value in section.items() if isinstance(section, dict) else []:
        if key.lower() == name.lower():
            return value
    return None


def agent_mode(path):
    """How the policy agent understands its settings:

    unset     it has no IDs of this machine yet and does not start
    audit     it only watches: AuditOnly is true, or not there at all
    enforce   it applies policies
    unknown   the file cannot be read"""
    try:
        with open(path, encoding="utf-8-sig") as f:
            text = f.read()
    except FileNotFoundError:
        return "unset"
    except (OSError, ValueError):
        return "unknown"
    for pattern in (COMMENT_RE, COMMA_RE):
        text = pattern.sub(lambda m: m.group(1) or " ", text)
    cfg = load_json(text)
    if not isinstance(cfg, dict):
        return "unknown"
    section = setting(cfg, "DdsPolicyAgent")
    for name in ("DeviceUrn", "PinnedNodePubkeyB64"):
        value = str(setting(section, name) or "").strip()
        if not value or value.startswith("__"):
            return "unset"
    audit_only = str(setting(section, "AuditOnly")).strip().lower()
    return "enforce" if audit_only == "false" else "audit"


def cmd_agent_mode(args):
    """agent-mode CONFIG: unset | audit | enforce | unknown."""
    print(agent_mode(args[0]))


def cmd_stamp_agent(args):
    """stamp-agent CONFIG TEMPLATE...: put this machine's IDs in the config.

    The agent reads its settings from the DdsPolicyAgent section. Version
    1.8.4 and older wrote them next to it, where they had no effect."""
    path, templates = args[0], args[1:]
    cfg = None
    if os.path.exists(path):
        cfg = read_json_file(path)
        if not isinstance(cfg, dict):
            fail("%s is not valid JSON. Correct it, or delete it to get a new one." % path)
    else:
        for template in templates:
            cfg = read_json_file(template)
            if isinstance(cfg, dict):
                break
        else:
            fail("no template for %s was found. Reinstall the dds-linux package." % path)
    section = cfg.setdefault("DdsPolicyAgent", {})
    if not isinstance(section, dict):
        fail("%s: the DdsPolicyAgent section is not an object." % path)
    for key, value in (
        ("DeviceUrn", os.environ["DDS_DEVICE_URN"]),
        ("PinnedNodePubkeyB64", os.environ["DDS_NODE_PUBKEY"]),
    ):
        section[key] = value
        cfg.pop(key, None)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    mode = None if os.path.exists(path) else 0o644
    write_file(path, json.dumps(cfg, indent=2) + "\n", mode)
    print(agent_mode(path))


def cmd_unstamp_agent(args):
    """unstamp-agent CONFIG: forget this machine's IDs, keep other settings."""
    cfg = read_json_file(args[0])
    if not isinstance(cfg, dict):
        return
    section = cfg.get("DdsPolicyAgent")
    if isinstance(section, dict):
        section["DeviceUrn"] = "__DEVICE_URN__"
        section["PinnedNodePubkeyB64"] = "__NODE_PUBKEY_B64__"
    for key in ("DeviceUrn", "PinnedNodePubkeyB64"):
        cfg.pop(key, None)
    write_file(args[0], json.dumps(cfg, indent=2) + "\n")


# ----------------------------------------------------------- trusted_roots

# The list may span lines; URNs contain neither quotes nor brackets.
ROOTS_RE = re.compile(r"(?m)^[ \t]*trusted_roots[ \t]*=[ \t]*\[([^\]]*)\][^\n]*$")
BOOT_RE = re.compile(r"(?m)^[ \t]*bootstrap_admin_urn[ \t]*=[^\n]*\n?")


def roots_of(text):
    m = ROOTS_RE.search(text)
    if not m:
        return None
    body = "\n".join(line.split("#", 1)[0] for line in m.group(1).splitlines())
    return re.findall(r'"([^"]+)"', body)


def with_roots(text, roots):
    line = "trusted_roots = [%s]" % ", ".join('"%s"' % r for r in roots)
    return ROOTS_RE.sub(lambda _m: line, text, count=1)


def with_first(text, urn):
    """The same text with this first admin, or with none."""
    text = BOOT_RE.sub("", text, count=1)
    if not urn:
        return text
    return ROOTS_RE.sub(lambda m: m.group(0) + '\nbootstrap_admin_urn = "%s"' % urn, text, count=1)


def read_text(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except (OSError, UnicodeDecodeError):
        return ""


def cmd_roots_show(args):
    """roots-show TOML: trusted admins, one per line. Exit 1 without a list."""
    roots = roots_of(read_text(args[0]))
    if roots is None:
        sys.exit(1)
    for urn in roots:
        print(urn)


def cmd_roots_only(args):
    """roots-only TOML [URN]: trust nobody, or only URN as the first admin.

    With nobody, admin setup can run once. With an admin of this machine,
    this admin may give out every right."""
    text = read_text(args[0])
    if roots_of(text) is None:
        fail("no trusted_roots line in %s." % args[0])
    # The first admin is never dropped from the list, so its line has to
    # go too, or the list would not be empty after the restart.
    write_file(args[0], with_first(with_roots(text, args[1:]), args[1] if args[1:] else ""))


def cmd_roots_restore(args):
    """roots-restore TOML BACKUP: put the previous admins back, byte for byte.

    Safe to repeat."""
    path, backup = args
    saved = read_text(backup)
    if roots_of(saved) is None:
        fail("the backup %s has no list of admins." % backup)
    write_file(path, saved)


def cmd_find_first_admin(args):
    """find-first-admin OWN-ADMIN: the domain's first admin, roots on stdin.

    For a machine on which OWN-ADMIN took the place of the first admin. The
    first admin is then the only other one that nobody approved. Prints
    nothing when that is not exactly one."""
    others = [
        r["urn"] for r in root_list(sys.stdin.read()) if r["urn"] != args[0] and not r.get("has_active_admin_vouch")
    ]
    if len(others) == 1:
        print(others[0])


def cmd_set_first_admin(args):
    """set-first-admin TOML URN OWN-ADMIN: URN is the first admin again.

    OWN-ADMIN leaves the list: the node adds it by itself as long as the
    other admins approve it."""
    path, first, own = args
    text = read_text(path)
    roots = roots_of(text)
    if roots is None:
        fail("no trusted_roots line in %s." % path)
    roots = [first] + [urn for urn in roots if urn not in (first, own)]
    write_file(path, with_first(with_roots(text, roots), first))


# ------------------------------------------------------- people and admins


def is_admin_identity(user):
    """An admin made by `admin-setup`, as opposed to a person's own key."""
    return urn_label(user.get("subject_urn") or "") == ADMIN_LABEL or clean(
        user.get("display_name"), 4096
    ).endswith(ADMIN_ENDINGS)


def user_status(user):
    if user.get("is_admin"):
        return "admin"
    if user.get("revoked"):
        return "access removed"
    if user.get("vouched"):
        return "approved"
    return "waiting for approval"


def distinct_lines(rows):
    """rows of (urn, name, text); same-looking lines get part of the ID."""
    seen = {}
    for _urn, name, text in rows:
        seen[(name, text)] = seen.get((name, text), 0) + 1
    for urn, name, text in rows:
        if seen[(name, text)] > 1:
            text = "%s [ID ends in %s]" % (text, urn[-8:])
        print("%s\t%s\t%s" % (urn, name, text))


def entries(raw, key, id_field):
    """The entries of a list from the node that have an ID, or None."""
    data = load_json(raw)
    if isinstance(data, dict):
        data = data.get(key)
    if not isinstance(data, list):
        return None
    return [e for e in data if isinstance(e, dict) and e.get(id_field)]


LISTS = {"users": "subject_urn", "roots": "urn", "devices": "device_urn"}


def shown(raw, key):
    """The same without the entries whose ID cannot be shown, or None."""
    found = entries(raw, key, LISTS[key])
    return found if found is None else [e for e in found if good_id(e[LISTS[key]])]


def cmd_left_out(args):
    """left-out users|roots|devices: a sentence when entries are not shown."""
    raw = sys.stdin.read()
    n = len(entries(raw, args[0], LISTS[args[0]]) or []) - len(shown(raw, args[0]) or [])
    if n:
        print(
            "NOTE: %s not shown, because the ID contains characters that DDS does not use."
            % ("1 entry is" if n == 1 else "%d entries are" % n)
        )
        print("Somebody may have made it to look like another entry. Find out which machine sent it.")


def user_list(raw):
    users = shown(raw, "users")
    if users is None:
        sys.exit(1)
    return users


def cmd_people(args):
    """people waiting|approved|new-admins|everyone, enrolled users on stdin.

    Prints urn, name and a line for the pick-list, tab-separated."""
    want = args[0]
    rows = []
    for user in user_list(sys.stdin.read()):
        status = user_status(user)
        admin_id = is_admin_identity(user)
        if want == "waiting" and (status != "waiting for approval" or admin_id):
            continue
        # The admin of a machine is demoted, not offboarded, and logs in nowhere.
        if want == "approved" and (status not in ("approved", "admin") or admin_id):
            continue
        # A demoted admin has the state "access removed" and can come back.
        if want == "new-admins" and (not admin_id or status == "admin"):
            continue
        urn = user["subject_urn"]
        name = clean(user.get("display_name")) or urn_label(urn)
        label = clean(urn_label(urn))
        # Every admin has the label "admin", so it says nothing.
        text = name if admin_id or label == name else "%s (%s)" % (name, label)
        if admin_id and want == "new-admins":
            text += " - admin ID ending in %s" % urn[-8:]
            text += " (demoted earlier)" if status == "access removed" else ""
        else:
            text += " - %s" % status
        rows.append((urn, name, text))
    rows.sort(key=lambda r: want == "new-admins" and r[2].endswith(" (demoted earlier)"))
    distinct_lines(rows)


def cmd_person(args):
    """person URN: name and status of one person, enrolled users on stdin."""
    for user in user_list(sys.stdin.read()):
        if user["subject_urn"] == args[0]:
            print("%s\t%s" % (clean(user.get("display_name")) or urn_label(args[0]), user_status(user)))
            return
    sys.exit(1)


def cmd_same_person(args):
    """same-person LABEL NAME: who is registered with this label or name already."""
    label, name = (a.casefold() for a in args)
    for user in user_list(sys.stdin.read()):
        have = clean(user.get("display_name"))
        if user.get("revoked") or is_admin_identity(user):
            continue
        if urn_label(user["subject_urn"]).casefold() == label or have.casefold() == name:
            print("%s (%s)" % (have or urn_label(user["subject_urn"]), user_status(user)))
            return


def root_list(raw):
    roots = shown(raw, "roots")
    if roots is None:
        sys.exit(1)
    return roots


def cmd_promoted_admins(_args):
    """promoted-admins: admins that can be demoted, roots on stdin."""
    rows = []
    for root in root_list(sys.stdin.read()):
        if root.get("is_bootstrap") or not root.get("has_active_admin_vouch"):
            continue
        urn = root["urn"]
        name = clean(root.get("display_name")) or urn_label(urn)
        text = name + " - admin ID ending in %s" % urn[-8:]
        rows.append((urn, name, text))
    distinct_lines(rows)


def cmd_other_approvers(args):
    """other-approvers USERS: who else approved, `revoke-vouch` output on stdin.

    One line per admin: the name and the end of the ID."""
    with open(args[0], encoding="utf-8") as f:
        users = shown(f.read(), "users") or []
    names = {u["subject_urn"]: clean(u.get("display_name")) for u in users}
    seen = []
    for urn in re.findall(r"  approved by (.+?)  \(target ", sys.stdin.read()):
        if good_id(urn) and urn not in seen:
            seen.append(urn)
            print("%s, admin ID ending in %s" % (names.get(urn) or "An admin", urn[-8:]))


def cmd_local_admins(args):
    """local-admins CREDENTIALS ROOTS: label, urn and state of each admin here.

    state: trusted   - the domain accepts what this admin signs
           no-rights - approved, but it was never allowed to approve others
           pending   - no other admin approves it (not yet, or not any more)
           here-only - this machine follows it, the others do not
           unknown   - the URN was not recorded (very old setup)

    DDS_READY_ADMIN is the admin that "Make THIS machine able to approve
    things" finished on this machine. DDS_OWN_FIRST_ADMIN is an admin of this
    machine that took the place of the domain's first admin, see
    own_first_admin in dds-common.sh."""
    with open(args[0], encoding="utf-8") as f:
        admins = load_json(f.read(), [])
    with open(args[1], encoding="utf-8") as f:
        roots = {r["urn"]: r for r in root_list(f.read() or "[]")}
    ready = os.environ.get("DDS_READY_ADMIN", "")
    foreign_first = os.environ.get("DDS_OWN_FIRST_ADMIN", "")
    for admin in admins if isinstance(admins, list) else []:
        urn = admin.get("urn") or ""
        root = roots.get(urn)
        if not urn:
            state = "unknown"
        elif not root:
            state = "pending"
        elif root.get("is_bootstrap"):
            state = "here-only" if urn == foreign_first and not root.get("has_active_admin_vouch") else "trusted"
        else:
            state = "trusted" if urn == ready else "no-rights"
        print("%s\t%s\t%s" % (clean(admin.get("label")) or "-", urn or "-", state))


def cmd_admin_key_file(args):
    """admin-key-file URN: name of the file that holds this admin's signing key."""
    print(hashlib.sha256(args[0].encode()).hexdigest() + ".key")


# ---------------------------------------------------------------- devices


def device_list(raw):
    """The machines in a /v1/devices answer. The devices that
    dds-verify-replication registers for its test are not machines: nothing
    ever applies a policy for them."""
    return [d for d in shown(raw, "devices") or [] if "replication-test" not in (d.get("tags") or [])]


def is_linux(device):
    return (device.get("os") or "").lower() in ("linux", "")


def cmd_devices(args):
    """devices [linux]: urn and a line for the pick-list, devices on stdin."""
    for d in device_list(sys.stdin.read()):
        if args and args[0] == "linux" and not is_linux(d):
            continue
        bits = [clean(d.get("hostname")) or "?", clean(d.get("os")), clean(d.get("os_version"))]
        # The enrolment date tells cloned machines and old registrations of
        # the same machine apart; the hostname cannot.
        if d.get("enrolled_at"):
            bits.append("added %s" % day(d["enrolled_at"]))
        if d.get("tags"):
            bits.append("tags: " + clean(",".join(map(str, d["tags"]))))
        if d.get("is_self"):
            bits.append("<- this machine")
        print("%s\t%s" % (d["device_urn"], "  ".join(b for b in bits if b)))


def cmd_self_device(_args):
    """self-device: this machine's device URN, if the node knows it."""
    for d in device_list(sys.stdin.read()):
        if d.get("is_self"):
            print(d["device_urn"])
            return


def in_scope(scope, device):
    """Same rule as `scope_matches` in dds-node: any one match is enough,
    and an empty scope means every device."""
    urns = scope.get("identity_urns") or []
    tags = scope.get("device_tags") or []
    units = scope.get("org_units") or []
    if not urns and not tags and not units:
        return True
    return (
        device["device_urn"] in urns
        or any(t in (device.get("tags") or []) for t in tags)
        or (device.get("org_unit") or None) in units
    )


def scope_text(scope):
    parts = []
    if scope.get("device_tags"):
        parts.append("machines tagged %s" % ", ".join(map(clean, scope["device_tags"])))
    if scope.get("org_units"):
        parts.append("machines in unit %s" % ", ".join(map(clean, scope["org_units"])))
    if scope.get("identity_urns"):
        n = len(scope["identity_urns"])
        parts.append("%d machine%s picked by hand" % (n, "" if n == 1 else "s"))
    return "; ".join(parts) or "ALL machines, including ones added later"


def cmd_scope_match(args):
    """scope-match DOC: number, then names, of the Linux machines in scope."""
    scope = (read_json_file(args[0], {}) or {}).get("scope") or {}
    hits = [d for d in device_list(sys.stdin.read()) if is_linux(d) and in_scope(scope, d)]
    names = sorted({clean(d.get("hostname")) or "?" for d in hits})
    more = "" if len(names) <= 10 else " and %d more" % (len(names) - 10)
    print("%d\t%s%s" % (len(hits), ", ".join(names[:10]), more))


# --------------------------------------------------------- account policies


def cmd_policy_ids(_args):
    """policy-ids: the policy IDs in a `dds platform linux policies --json` list."""
    data = load_json(sys.stdin.read(), [])
    for p in data if isinstance(data, list) else []:
        if isinstance(p, dict) and p.get("policy_id") and good_id(p["policy_id"]):
            print(p["policy_id"])


def current_document(path):
    """(found, document) from `dds policy current --json` output."""
    data = read_json_file(path)
    if not isinstance(data, dict) or not isinstance(data.get("found"), bool):
        return None, {}
    if not data["found"]:
        return False, {}
    doc = data.get("document")
    if not isinstance(doc, dict):
        return None, {}
    if data.get("version") is not None:
        doc = dict(doc, version=data["version"])
    return True, doc


def entries_for(doc, username):
    users = (doc.get("linux") or {}).get("local_users") or []
    return [u for u in users if u.get("username") == username]


def last_action(entries):
    actions = [e.get("action") for e in entries]
    return actions[-1] if actions else ""


def cmd_policy_brief(args):
    """policy-brief CURRENT USERNAME: what the wizard needs to know, one per line.

    found|new|unreadable, version, enforcement, scope in words, this
    account's last action, the other accounts in the policy, and whether
    the policy creates this account (yes/no)."""
    found, doc = current_document(args[0])
    if found is None:
        print("unreadable")
        return
    if not found:
        print("new")
        return
    others = []
    for u in (doc.get("linux") or {}).get("local_users") or []:
        name = clean(u.get("username"))
        if u.get("username") != args[1] and u.get("action") != "Delete" and name not in others:
            others.append(name)
    print("found")
    print(int(doc.get("version") or 0))
    print(clean(doc.get("enforcement")) or "Enforce")
    print(scope_text(doc.get("scope") or {}))
    mine = entries_for(doc, args[1])
    print(last_action(mine))
    print(", ".join(others))
    print("yes" if any(e.get("action") == "Create" for e in mine) else "no")


def cmd_account_field(args):
    """account-field CURRENT USERNAME FIELD: a value the account has now."""
    _found, doc = current_document(args[0])
    for entry in reversed(entries_for(doc, args[1])):
        value = entry.get(args[2])
        if value not in (None, "", []):
            print(", ".join(map(clean, value)) if isinstance(value, list) else clean(value, 300))
            return


def account_entries(username, action, old, changes):
    """The entries for one account after `action`, given its old entries.

    Every field that was not asked for keeps its old value. A machine that
    joins later only sees the newest document, so an account that this
    policy creates keeps its Create entry when it is modified or enabled;
    otherwise new machines would never get the account. A disabled account
    is left with the Disable entry alone: Create, Modify and Enable
    entries allow signing in as the account."""
    fields = {}
    for entry in old:
        fields.update({k: v for k, v in entry.items() if v not in (None, "", [])})
    fields.update(changes)
    fields = {k: v for k, v in fields.items() if v not in (None, "", [])}
    fields.pop("username", None)
    fields.pop("action", None)

    before = {e.get("action") for e in old}
    if before == {"Delete"}:
        before = set()
    created_here = "Create" in before or (before == {"Disable"} and bool(fields))

    if action == "Delete":
        fields = {}
        actions = ["Delete"]
    elif action == "Disable":
        actions = ["Disable"]
    elif action == "Create":
        actions = ["Create"] + [a for a in ("Modify", "Enable") if a in before]
    elif action == "Modify":
        actions = ["Create"] if created_here else []
        actions += ["Modify"] + (["Enable"] if "Enable" in before else [])
    else:
        actions = ["Create", "Modify"] if created_here else []
        actions += ["Enable"]
    return [dict({"username": username, "action": a}, **fields) for a in actions]


def cmd_account_doc(args):
    """account-doc CURRENT OUT: the next version of an account policy.

    Changes one account in the current document and keeps everything else.
    Reads DDS_ACTION, DDS_USERNAME, DDS_POLICY_ID, DDS_FULL_NAME,
    DDS_SHELL, DDS_UID, DDS_GROUPS, DDS_CLAIM (empty: keep, "-": clear),
    and for a new policy, or DDS_NEW_SCOPE=1, DDS_TAGS, DDS_UNITS and
    DDS_DEVICES."""
    env = os.environ.get
    found, doc = current_document(args[0])
    if found is None:
        fail("the current policy could not be read. Nothing was published.")
    username, action = env("DDS_USERNAME", ""), env("DDS_ACTION", "")
    if action not in ACCOUNT_ACTIONS:
        fail("unknown action %s." % action)
    if not found:
        doc = {"policy_id": env("DDS_POLICY_ID"), "display_name": env("DDS_POLICY_ID"), "version": 0}

    changes = {}
    for field, variable in (
        ("full_name", "DDS_FULL_NAME"),
        ("shell", "DDS_SHELL"),
        ("claim_subject_urn", "DDS_CLAIM"),
        ("uid", "DDS_UID"),
        ("groups", "DDS_GROUPS"),
    ):
        text = env(variable, "")
        if text == "-":
            changes[field] = None
        elif text:
            changes[field] = {"uid": int, "groups": csv}.get(field, str)(text)

    linux = doc.get("linux") if isinstance(doc.get("linux"), dict) else {}
    users = linux.get("local_users") or []
    new = account_entries(username, action, entries_for(doc, username), changes)
    # Same place in the list as before; a new account goes to the end.
    at = next((i for i, u in enumerate(users) if u.get("username") == username), len(users))
    rest = [u for u in users if u.get("username") != username]
    linux["local_users"] = rest[:at] + new + rest[at:]
    doc["linux"] = linux

    if not found or env("DDS_NEW_SCOPE") == "1":
        doc["scope"] = {
            "device_tags": csv(env("DDS_TAGS")),
            "org_units": csv(env("DDS_UNITS")),
            # One ID per line: IDs of older versions can contain a comma.
            "identity_urns": [urn for urn in env("DDS_DEVICES", "").split("\n") if urn],
        }
    doc["version"] = int(doc.get("version") or 0) + 1
    doc["enforcement"] = env("DDS_ENFORCEMENT") or doc.get("enforcement") or "Enforce"
    doc.setdefault("settings", [])
    with open(args[1], "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2)
        f.write("\n")


def cmd_publish_result(args):
    """publish-result ENFORCEMENT: what is true now, node answer on stdin."""
    does = {"Audit": "will only report what they would do", "Disabled": "will do nothing (the policy is switched off)"}
    does = does.get(args[0], "will apply it within about two minutes")
    r = load_json(sys.stdin.read(), {})
    r = r if isinstance(r, dict) else {}
    version = r.get("version")
    if r.get("outcome") == "unchanged":
        print("Nothing to do: this is already the published policy (version %s)." % version)
        return
    print("Published%s." % (" as version %s" % version if version is not None else ""))
    n = r.get("matching_devices")
    names = [clean(h) for h in r.get("matching_hostnames") or []]
    if n == 0:
        print("No enrolled Linux machine matches, so nothing happens yet. Machines that match later will apply it.")
    elif isinstance(n, int):
        print(
            "%d machine%s %s%s."
            % (n, "" if n == 1 else "s", does, ": " + ", ".join(names[:10]) if names else "")
        )
    else:
        print("Matching machines %s." % does)
    for w in r.get("warnings") or []:
        print("Note: %s" % clean(w, 300))


# -------------------------------------------------------- enrolling devices


def cmd_device_body(_args):
    """device-body: the enrolment request for this machine, from DDS_* values."""
    env = os.environ.get
    host = env("DDS_HOST", "unknown")
    short = host.split(".", 1)[0]
    body = {
        "label": env("DDS_LABEL") or short,
        "device_id": env("DDS_DEVICE_ID") or "DDS-LINUX-%s" % short.upper(),
        "hostname": host,
        "os": "Linux",
        "os_version": env("DDS_OS_VERSION") or "unknown",
        "tpm_ek_hash": None,
        "tags": csv(env("DDS_TAGS")),
    }
    if env("DDS_UNIT"):
        body["org_unit"] = env("DDS_UNIT")
    print(json.dumps(body))


# ------------------------------------------------------------- dds-status


def ago(seconds):
    if seconds < 90:
        return "just now"
    if seconds < 5400:
        return "%d min ago" % (seconds // 60)
    if seconds < 172800:
        return "%d h ago" % (seconds // 3600)
    return "%d days ago" % (seconds // 86400)


def cmd_applied(args):
    """applied STATE-FILE: one line per policy this machine applied."""
    state = read_json_file(args[0])
    if not isinstance(state, dict):
        print("  (nothing yet)")
        return
    lines = 0
    watched = False
    for kind in ("policies", "software"):
        entries = state.get(kind)
        for name, e in sorted(entries.items()) if isinstance(entries, dict) else []:
            if not isinstance(e, dict):
                continue
            at = e.get("applied_at") or 0
            when = ago(max(0, int(time.time()) - int(at))) if at else ""
            status = e.get("status")
            title = "%s v%s" % (clean(name), clean(e.get("version")))
            why = clean(e.get("last_error"), 300)
            if status == "ok":
                text = "applied %s%s" % (when, ", but not all of it: " + why if why else "")
            elif status == "audit":
                text = "audit %s: %s" % (when, why or "Nothing was changed on this device.")
                watched = True
            elif status == "skipped":
                text = "skipped %s%s" % (when, ": " + why if why else "")
            else:
                text = "FAILED %s: %s" % (when, why or "see the policy agent log")
            print("  %-32s %s" % (title, text.strip()))
            lines += 1
    if watched:
        print("  audit = this machine only writes down what it would change. It changes nothing.")
    if not lines:
        print("  (nothing yet)")


def peers_line(status):
    connected = status.get("connected_peers") or 0
    admitted = status.get("admitted_peers")
    if admitted is None:
        return "%d connected" % connected
    text = "%d connected, %d admitted" % (connected, admitted)
    if connected > admitted:
        text += "  <- %d connected but NOT admitted" % (connected - admitted)
    return text


def cmd_node_status(_args):
    """node-status: /v1/status on stdin, as lines for people."""
    s = load_json(sys.stdin.read())
    if not isinstance(s, dict):
        print("  mesh          : the node did not answer /v1/status")
        return
    print("  peers         : " + peers_line(s))
    print("  trusted roots : %s (admins this node trusts)" % s.get("trusted_roots", 0))
    print(
        "  tokens        : %s in graph, %s in store, %s revoked"
        % (s.get("trust_graph_tokens", 0), s.get("store_tokens", 0), s.get("store_revoked", 0))
    )
    up = s.get("uptime_secs") or 0
    print("  uptime        : %dh%dm" % (up // 3600, (up % 3600) // 60))
    ts = s.get("last_admission_failure_ts")
    if ts:
        print("  last refusal  : %s, a machine failed the admission check" % ago(max(0, int(time.time()) - int(ts))))
    exp = s.get("admission_expires_at")
    if exp:
        print("  valid until   : %s (this machine's admission to the domain)" % day(exp))
    for w in s.get("warnings") or []:
        print("  WARNING       : %s" % clean(w, 300))


def cmd_readiness(_args):
    """readiness: /readyz on stdin (its 503 answer has a body too)."""
    r = load_json(sys.stdin.read())
    if not isinstance(r, dict):
        print("  readiness     : unknown (no answer)")
        return
    c = r.get("checks") or {}
    word = "READY" if r.get("ready") else "NOT READY"
    print("  readiness     : %s (store=%s, peers=%s)" % (word, c.get("store"), c.get("peers")))
    if not r.get("ready") and c.get("peers") not in ("ok", None):
        print("                  No other machine reached yet. Check that the other machine is on")
        print("                  and that TCP port 4001 is open between them.")


def cmd_status_json(args):
    """status-json STATE-FILE: the machine-readable form of dds-status."""
    env = os.environ.get
    state = read_json_file(args[0], {})
    state = state if isinstance(state, dict) else {}
    out = {
        "services": {
            "dds-node": env("DDS_NODE_STATE"),
            "dds-policy-agent": env("DDS_PA_STATE"),
            "dds-watchdog": env("DDS_WD_STATE"),
        },
        "api_socket_present": env("SOCK_PRESENT") == "true",
        "status": load_json(env("DDS_STATUS_JSON", "")),
        "readyz": load_json(env("DDS_READYZ_JSON", "")),
        "policies": state.get("policies") or {},
        "software": state.get("software") or {},
    }
    print(json.dumps(out, indent=2))


def cmd_confirmed(args):
    """confirmed JTI: confirmed | unsettled | missing, replication answer on stdin."""
    answer = load_json(sys.stdin.read(), {})
    answer = answer if isinstance(answer, dict) else {}
    if args[0] in (answer.get("confirmed_jtis") or []):
        print("confirmed")
    elif any(r.get("error") for r in answer.get("results") or []):
        print("unsettled")
    else:
        print("missing")


COMMANDS = {
    name[4:].replace("_", "-"): fn for name, fn in list(globals().items()) if name.startswith("cmd_")
}


def main(argv):
    if len(argv) < 2 or argv[1] not in COMMANDS:
        sys.stderr.write("usage: dds-helper.py %s ...\n" % "|".join(sorted(COMMANDS)))
        sys.exit(2)
    COMMANDS[argv[1]](argv[2:])


if __name__ == "__main__":
    main(sys.argv)
