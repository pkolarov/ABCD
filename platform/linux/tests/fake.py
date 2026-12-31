"""Stand-in for everything outside the operator scripts: dds-node, dds,
dds-fido2, curl, systemctl, rc-service and so on.

lib.sh puts one tiny wrapper per command first on PATH; each calls
`fake.py COMMAND ARGS...`. All of them share one small model of a node in
$SANDBOX/state.json, with the rules that matter for the scripts: the node
reads its admins from dds.toml when it starts, admin-setup works only while
that list is empty and .bootstrap exists, a policy version has to rise.

state.json keys a test can set:
  fail   commands that fail, for example "admit" or "enroll" or "start dds-node"
  stop_after   dds-fido2 command after which the node stops
  hang   commands that write $SANDBOX/reached and then wait
  other keys: see DEFAULTS
"""

import hashlib
import json
import os
import re
import sys
import time

BOX = os.environ["SANDBOX"]
DATA = BOX + "/var/lib/dds"
NODE = DATA + "/node"
TOML = DATA + "/dds.toml"
STATE = BOX + "/state.json"
STORE = DATA + "/admin-credentials.json"

DEFAULTS = {
    "version": "dds-node 9.9.9 (security keys: yes)",
    "services": {},
    "enabled": [],
    "users": [],
    "admin_vouches": [],
    "rights": [],
    "devices": [],
    "policies": {},
    "can_publish": False,
    "loaded_roots": [],
    "loaded_first": "",
    "connected": 0,
    "admitted": 0,
    "ready": True,
    "passphrase": "",
    "fail": [],
    "hang": [],
    "stop_after": "",
    "cron": "",
    "sleeps": 0,
    "vouch_after_sleeps": 0,
    "journal": "",
    "confirm": "confirmed",
}

state = dict(DEFAULTS)
if os.path.exists(STATE):
    with open(STATE) as f:
        state.update(json.load(f))


def save():
    with open(STATE + ".new", "w") as f:
        json.dump(state, f, indent=1)
    os.replace(STATE + ".new", STATE)


def log(line):
    with open(BOX + "/calls.log", "a") as f:
        f.write(line.replace("\n", "\\n") + "\n")


def error(text, code=1):
    sys.stderr.write("Error: %s\n" % text)
    sys.exit(code)


def step(name):
    """A point where a test can make this command fail or wait."""
    if name in state["hang"]:
        with open(BOX + "/reached", "w") as f:
            f.write(name)
        time.sleep(30)
    if name in state["fail"]:
        error("fake failure of " + name)


def option(args, name, default=""):
    return args[args.index(name) + 1] if name in args else default


def read(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return ""


def urn_for(label):
    return "urn:vouchsafe:%s.%s" % (label, hashlib.sha256((label + str(len(state["users"]))).encode()).hexdigest()[:40])


def node_up():
    return state["services"].get("dds-node") == "active"


# --------------------------------------------------------------- services


def start(name):
    if "start " + name in state["fail"]:
        state["services"][name] = "failed"
        save()
        return False
    if name == "dds-node":
        text = read(TOML)
        if not text:
            state["services"][name] = "failed"
            save()
            return False
        m = re.search(r"trusted_roots\s*=\s*\[([^\]]*)\]", text)
        state["loaded_roots"] = re.findall(r'"([^"]+)"', m.group(1)) if m else []
        m = re.search(r'(?m)^bootstrap_admin_urn\s*=\s*"([^"]+)"', text)
        state["loaded_first"] = m.group(1) if m else ""
        # The real node never drops the first admin from its list.
        if state["loaded_first"] and state["loaded_first"] not in state["loaded_roots"]:
            state["loaded_roots"].append(state["loaded_first"])
    state["services"][name] = "active"
    save()
    return True


def systemctl(args):
    names = [a.rsplit(".", 1)[0] for a in args[1:] if not a.startswith("-")]
    if args[0] == "is-active":
        now = state["services"].get(names[0], "inactive")
        if "--quiet" not in args:
            print(now)
        sys.exit(0 if now == "active" else 3)
    if args[0] == "is-enabled":
        sys.exit(0 if names[0] in state["enabled"] else 1)
    if args[0] in ("start", "restart"):
        step(args[0] + " " + names[0])
        sys.exit(0 if start(names[0]) else 1)
    if args[0] == "enable":
        state["enabled"].append(names[0])
        save()
    if args[0] == "enable" and "--now" in args:
        sys.exit(0 if start(names[0]) else 1)
    if args[0] == "disable" and "--now" in args:
        step("disable " + names[0])
        state["services"][names[0]] = "inactive"
        save()
    if args[0] == "cat" and "no " + names[0] in state["fail"]:
        sys.exit(1)


def rc_service(args):
    name, action = args[0], args[1]
    if action == "status":
        sys.exit(0 if state["services"].get(name) == "active" else 3)
    if action == "stop":
        state["services"][name] = "inactive"
        save()
    else:
        step("restart " + name)
        sys.exit(0 if start(name) else 1)


def crontab(args):
    if args[0] == "-l":
        if not state["cron"]:
            sys.exit(1)
        sys.stdout.write(state["cron"])
    else:
        state["cron"] = sys.stdin.read()
        save()


def sleep(args):
    state["sleeps"] += 1
    if state["vouch_after_sleeps"] and state["sleeps"] >= state["vouch_after_sleeps"]:
        state["admin_vouches"] = [u["subject_urn"] for u in state["users"] if u["subject_urn"].startswith("urn:vouchsafe:admin.") and u["subject_urn"] != state["loaded_first"]]
    save()


# ---------------------------------------------------------------- dds-node


def cbor_text(key, value):
    raw = value.encode()
    return bytes([0x60 + len(key)]) + key.encode() + bytes([0x78, len(raw)]) + raw


def unlock():
    """The domain passphrase: from the variable, else asked on the terminal."""
    if b"\x61v\x02" not in open(NODE + "/domain_key.bin", "rb").read():
        return
    given = os.environ.get("DDS_DOMAIN_PASSPHRASE")
    if given is None:
        sys.stderr.write("Domain passphrase: ")
        # Byte by byte: the lines after this one are for somebody else.
        given = b""
        while not given.endswith(b"\n"):
            byte = os.read(0, 1)
            if not byte:
                break
            given += byte
        given = given.decode().rstrip("\n")
    if given != state["passphrase"]:
        error("wrong domain passphrase")


def dds_node(args):
    if not args:
        error("a bare dds-node would start a node", 99)
    command = args[0]
    if command == "--version":
        print(state["version"])
        return
    step(command)
    if command == "init-domain":
        folder = option(args, "--dir")
        if os.path.exists(folder + "/domain.toml") or os.path.exists(folder + "/domain_key.bin"):
            error("this folder already has a domain")
        kind = 3 if "--fido2" in args else 2 if os.environ.get("DDS_DOMAIN_PASSPHRASE") else 1
        state["passphrase"] = os.environ.get("DDS_DOMAIN_PASSPHRASE", "")
        save()
        with open(folder + "/domain.toml", "w") as f:
            f.write('name = "%s"\nid = "dds-dom:abc"\npubkey = "aa11"\npq_pubkey = "bb22"\n' % option(args, "--name"))
        with open(folder + "/domain_key.bin", "wb") as f:
            f.write(b"\xa2\x61v" + bytes([kind]) + b"\x63key\x41\x00")
        print("Domain created:\n  pq_pubkey:   40a1edcf2f955cde\n  scheme:      v2 hybrid")
        if kind == 2:
            print("  protection:  passphrase (the value of DDS_DOMAIN_PASSPHRASE; without it the key is lost)")
    elif command == "gen-node-key":
        print("  peer_id: 12D3KooWfakeNodeA\n  kem_pubkey_hex: c0ffee")
    elif command == "admit":
        unlock()
        with open(option(args, "--out"), "w") as f:
            f.write("pq_kem_pubkey for " + option(args, "--peer-id"))
    elif command == "create-provision-bundle":
        # Like a full disk: what it leaves behind must never be handed out.
        with open(option(args, "--out"), "wb") as f:
            f.write(b"\xa5 half a file")
        unlock()
        admin = re.search(r'(?m)^bootstrap_admin_urn\s*=\s*"([^"]+)"', read(option(args, "--config")))
        with open(NODE + "/domain_key.bin", "rb") as f:
            key = f.read()
        blob = b"\xa5" + cbor_text("domain_name", "acme.corp") + b"\x6adomain_key" + bytes([0x40 + len(key)]) + key
        blob += cbor_text("fingerprint", "ab" * 32) + b"\x6fbootstrap_peers\x80"
        if admin:
            blob += cbor_text("bootstrap_admin_urn", admin.group(1))
        with open(option(args, "--out"), "wb") as f:
            f.write(blob)
    elif command == "provision":
        print("fake: joined with " + args[1])
    else:
        error("unknown command " + command, 2)


# --------------------------------------------------------------- dds-fido2


def dds_fido2(args):
    command = args[0]
    admins = json.loads(read(STORE) or "[]")
    if command == "list-admins":
        if "--json" in args:
            print(json.dumps(admins))
        for a in [] if "--json" in args else admins:
            print("%s  %s" % (a["label"], a["urn"]))
        return
    step(command)
    if not node_up():
        error("the node is not running")
    label = option(args, "--label")
    if command == "admin-setup":
        if state["loaded_roots"] or not os.path.exists(NODE + "/.bootstrap"):
            error("this domain already has an admin")
        urn = urn_for("admin")
        os.remove(NODE + "/.bootstrap")
        os.makedirs(NODE + "/admin_keys", exist_ok=True)
        with open(NODE + "/admin_keys/" + hashlib.sha256(urn.encode()).hexdigest() + ".key", "w") as f:
            f.write("key")
        text = re.sub(r"trusted_roots\s*=\s*\[[^\]]*\]", 'trusted_roots = ["%s"]' % urn, read(TOML), count=1)
        text = re.sub(r"(?m)^(trusted_roots.*)$", lambda m: m.group(1) + '\nbootstrap_admin_urn = "%s"' % urn, text, count=1)
        with open(TOML, "w") as f:
            f.write(text)
        admins.append({"label": label, "urn": urn, "credential_id": "x", "created_at": 1})
        with open(STORE, "w") as f:
            json.dump(admins, f)
        state["loaded_roots"], state["loaded_first"] = [urn], urn
        name = "DDS Administrator" if label == "admin" else "%s (DDS Administrator)" % label
        state["users"].append({"subject_urn": urn, "display_name": name, "vouched": False, "revoked": False})
        save()
        step("after admin-setup")
        print("Admin created\n  urn:           %s\n  label:         %s" % (urn, label))
    elif command == "new-user":
        name = option(args, "--display-name")
        if any(u["display_name"] == name for u in state["users"]) and "--allow-duplicate" not in args:
            error("%s is already registered" % name)
        urn = urn_for(label)
        state["users"].append({"subject_urn": urn, "display_name": name, "vouched": False, "revoked": False})
        save()
        print("User enrolled\n  urn:           " + urn)
    elif command == "renew-admin":
        if len(admins) > 1 and not label:
            error("multiple admin credentials on this box, pass --label")
        signer = next(a["urn"] for a in admins if label in ("", a["label"]))
        if signer not in trusted():
            error("this machine does not trust this admin")
        print("Renewed: %s\nYour registration is now valid until 2027-12-31." % signer)
    elif command in ("vouch", "revoke-vouch"):
        if len(admins) > 1 and not label:
            error("multiple admin credentials on this box, pass --label")
        urn, purpose = option(args, "--subject-urn"), option(args, "--purpose")
        grant = command == "vouch"
        # As the real node: only a trusted admin signs, and one that is not
        # the first admin needs the right to give this approval.
        signer = next(a["urn"] for a in admins if label in ("", a["label"]))
        if signer not in trusted():
            error("this machine does not trust this admin")
        if grant and signer != state["loaded_first"] and "dds:admin-vouch:%s %s" % (purpose, signer) not in state["rights"]:
            error("you are an administrator, but you may not grant " + purpose)
        foreign = urn in state.get("foreign", [])
        if purpose.startswith("dds:admin-vouch:"):
            state["rights"].append("%s %s" % (purpose, urn))
        elif purpose.startswith("dds:policy-publisher"):
            state["can_publish"] = grant
        elif purpose == "dds:admin":
            state["admin_vouches"] = [u for u in state["admin_vouches"] if u != urn or foreign] + ([urn] if grant else [])
        else:
            for user in state["users"]:
                if user["subject_urn"] == urn and not foreign:
                    user["vouched"], user["revoked"] = grant, not grant
        if command == state["stop_after"]:
            state["services"]["dds-node"] = "failed"
        save()
        print("fake: %s %s %s" % (command, purpose, urn))
        if not grant and foreign and state.get("other_admin"):
            # In the words of the real tool, see revoked_text in dds-fido2.
            line = "  %s  approved by %s  (target jti-1)" % (purpose or "dds:session", state["other_admin"])
            if state.get("only_foreign"):
                error("Nothing was taken back. These approvals were given by other admins:\n" + line)
            print(line)


# --------------------------------------------------------------------- dds


def trusted():
    return sorted(set(state["loaded_roots"] + state["admin_vouches"]))


def roots():
    names = {u["subject_urn"]: u["display_name"] for u in state["users"]}
    return [
        {
            "urn": urn,
            "display_name": names.get(urn, ""),
            "is_bootstrap": urn == state["loaded_first"],
            "has_active_admin_vouch": urn in state["admin_vouches"],
        }
        for urn in trusted()
    ]


def in_scope(scope, device):
    wanted = scope["identity_urns"] + scope["device_tags"] + scope["org_units"]
    have = [device["device_urn"], device.get("org_unit")] + device.get("tags", [])
    return not wanted or any(w in have for w in wanted)


def dds(args):
    if args[0] == "--node-url":
        args = args[2:]
    command = " ".join(args[:2])
    if command == "debug config":
        sys.exit(0 if "trusted_roots" in read(args[2]) else 1)
    step(command)
    if not node_up():
        error("the node is not running")
    if command == "cp enrolled-users":
        if "--json" in args:
            # As the node: somebody it trusts is listed as an admin.
            users = [dict(u, is_admin=u["subject_urn"] in trusted()) for u in state["users"]]
            print(json.dumps({"users": users}))
        for u in [] if "--json" in args else state["users"]:
            print("%s  %s" % (u["display_name"], "Approved" if u["vouched"] else "Waiting for approval"))
    elif command == "admin list":
        print(json.dumps({"roots": roots()}))
    elif command == "platform devices":
        print(json.dumps(state["devices"]))
    elif command == "platform linux":
        device = next(d for d in state["devices"] if d["device_urn"] == option(args, "--device-urn"))
        # As in the real node: switched-off policies are left out.
        print(
            json.dumps(
                [
                    {"policy_id": k, "version": d["version"], "enforcement": d["enforcement"]}
                    for k, d in state["policies"].items()
                    if d["enforcement"] != "Disabled" and in_scope(d["scope"], device)
                ]
            )
        )
    elif command == "policy publisher-status":
        print("Publisher status:\n  Node URN:        urn:vouchsafe:node.77\n  Can publish:     %s" % ("YES" if state["can_publish"] else "NO"))
    elif command == "policy publisher-init":
        print("ready")
    elif command == "policy current":
        name = option(args, "--policy-id")
        doc = state["policies"].get(name)
        out = {"found": bool(doc), "platform": "linux", "policy_id": name}
        if doc:
            out.update(version=doc["version"], enforcement=doc["enforcement"], document=doc)
        print(json.dumps(out))
    elif command == "policy publish-linux":
        doc = json.loads(read(option(args, "--from-file")))
        old = state["policies"].get(doc["policy_id"])
        if "race" in state["fail"]:
            old = {"version": doc["version"]}
        if not state["can_publish"]:
            error("this machine may not publish")
        if old and doc["version"] <= old["version"]:
            error("version %s is not newer than the published version %s" % (doc["version"], old["version"]))
        state["policies"][doc["policy_id"]] = doc
        save()
        hits = [d for d in state["devices"] if d["os"] == "Linux" and in_scope(doc["scope"], d)]
        print(
            json.dumps(
                {
                    "version": doc["version"],
                    "outcome": "published",
                    "matching_devices": len(hits),
                    "matching_hostnames": [d["hostname"] for d in hits],
                    "warnings": [],
                }
            )
        )
    else:
        error("fake dds does not know: " + command, 2)


# -------------------------------------------------------------------- curl


def curl(args):
    url = next(a for a in args if a.startswith("http://"))
    path = url.split("localhost", 1)[1]
    if not node_up() or "curl" in state["fail"]:
        sys.exit(7)
    code, body = 200, {}
    if path == "/v1/status":
        body = {
            "connected_peers": state["connected"],
            "admitted_peers": state["admitted"],
            "trusted_roots": len(state["loaded_roots"]),
            "trust_graph_tokens": 5,
            "store_tokens": 6,
            "store_revoked": 0,
            "uptime_secs": 3700,
            "warnings": state.get("warnings", []),
        }
    elif path == "/v1/node/info":
        body = {"node_urn": "urn:vouchsafe:node.77", "peer_id": "12D3KooWfakeNodeA", "node_pubkey_b64": "UFVCS0VZ"}
    elif path == "/v1/devices":
        body = {"devices": state["devices"]}
    elif path == "/readyz":
        code = 200 if state["ready"] else 503
        peers = "ok" if state["ready"] else "no peers observed since startup"
        body = {"ready": state["ready"], "checks": {"node_identity": "ok", "store": "ok", "peers": peers}}
    elif path.startswith("/v1/replication/confirm"):
        jti = path.rsplit("=", 1)[1]
        body = {
            "admitted_connected": state["admitted"],
            "confirmed_jtis": [jti] if state["confirm"] == "confirmed" else [],
            "results": [{"error": "no epoch key"}] if state["confirm"] == "unsettled" else [],
        }
    elif path == "/v1/enroll/device":
        if "enroll" in state["fail"]:
            code, body = 500, {"error": "internal", "message": "The disk of this machine is full."}
        else:
            sent = json.loads(option(args, "-d"))
            urn = "urn:vouchsafe:%s.dev%d" % (sent["label"], len(state["devices"]))
            state["devices"].append(dict(sent, device_urn=urn, is_self=not state["devices"], enrolled_at=1700000000))
            save()
            body = {"urn": urn, "jti": "jti-1"}
    else:
        code, body = 404, {"error": "not_found"}
    if any(re.match(r"-[a-zA-Z]*f", a) for a in args if not a.startswith("--")) and code >= 400:
        sys.exit(22)
    sys.stdout.write(json.dumps(body))
    if "-w" in args:
        sys.stdout.write("\n%d" % code)


def main():
    name, args = sys.argv[1], sys.argv[2:]
    if name not in ("sleep", "hostname", "curl"):
        log(" ".join([name] + args))
    if name == "curl" and "-d" in args:
        log("curl POST " + option(args, "-d"))
    if name == "hostname":
        print("box1")
    elif name == "journalctl":
        print(state["journal"])
    elif name in ("logger", "rc-update"):
        pass
    else:
        globals()[name.replace("-", "_")](args)


main()
