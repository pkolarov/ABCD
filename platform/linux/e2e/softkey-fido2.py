#!/usr/bin/env python3
"""dds-fido2 with a security key made of software. For tests only.

It speaks to a real dds-node the way dds-fido2 does and takes the same
options, but the "key" is a file: no hardware, no PIN, no touch. So a test
can run the operator commands against real nodes. Needs only python3.

  DDS_SOFTKEY   folder with the software keys
  DDS_STORE     file with the admins saved on this machine
  DDS_NODE_URL  unix:<socket>, when --node-url is not given
  DDS_KEY       name of the key that is plugged in (default: key)
"""

import base64
import hashlib
import http.client
import json
import os
import socket
import struct
import sys
import time

RP = "dds.local"

# ---------------------------------------------------------------- Ed25519
# RFC 8032, section 6. Slow and not safe against timing: only for tests.

P = 2**255 - 19
Q = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P


def add(a, b):
    x = (a[1] - a[0]) * (b[1] - b[0]) % P
    y = (a[1] + a[0]) * (b[1] + b[0]) % P
    t, z = 2 * a[3] * b[3] * D % P, 2 * a[2] * b[2] % P
    e, f, g, h = y - x, z - t, z + t, y + x
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def mul(s, p):
    out = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            out = add(out, p)
        p = add(p, p)
        s >>= 1
    return out


GY = 4 * pow(5, P - 2, P) % P
GX = pow((GY * GY - 1) * pow(D * GY * GY + 1, P - 2, P), (P + 3) // 8, P)
if (GX * GX - (GY * GY - 1) * pow(D * GY * GY + 1, P - 2, P)) % P:
    GX = GX * pow(2, (P - 1) // 4, P) % P
if GX & 1:
    GX = P - GX
G = (GX, GY, 1, GX * GY % P)


def pack(p):
    z = pow(p[2], P - 2, P)
    return ((p[1] * z % P) | ((p[0] * z % P & 1) << 255)).to_bytes(32, "little")


def h512(data):
    return int.from_bytes(hashlib.sha512(data).digest(), "little") % Q


def expand(secret):
    h = hashlib.sha512(secret).digest()
    a = int.from_bytes(h[:32], "little") & ((1 << 254) - 8) | (1 << 254)
    return a, h[32:]


def public(secret):
    return pack(mul(expand(secret)[0], G))


def sign(secret, message):
    a, prefix = expand(secret)
    pub = pack(mul(a, G))
    r = h512(prefix + message)
    big_r = pack(mul(r, G))
    return big_r + ((r + h512(big_r + pub + message) * a) % Q).to_bytes(32, "little")


# -------------------------------------------------------------- the "key"


def cbor(v):
    def head(major, n):
        if n < 24:
            return bytes([major << 5 | n])
        if n < 256:
            return bytes([major << 5 | 24, n])
        return bytes([major << 5 | 25]) + struct.pack(">H", n)

    if isinstance(v, int):
        return head(0, v) if v >= 0 else head(1, -1 - v)
    if isinstance(v, bytes):
        return head(2, len(v)) + v
    if isinstance(v, str):
        return head(3, len(v)) + v.encode()
    return head(5, len(v)) + b"".join(cbor(k) + cbor(x) for k, x in v.items())


def b64(raw):
    return base64.b64encode(raw).decode()


def b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def key_path(credential_id):
    return os.path.join(os.environ["DDS_SOFTKEY"], credential_id + ".json")


def auth_data(flags, count, extra=b""):
    return hashlib.sha256(RP.encode()).digest() + bytes([flags]) + struct.pack(">I", count) + extra


def save_key(credential_id, key):
    with open(key_path(credential_id), "w") as f:
        json.dump(key, f)


def make_credential():
    secret, credential = os.urandom(32), os.urandom(16)
    pub = public(secret)
    data = auth_data(0x45, 1, b"\0" * 16 + struct.pack(">H", 16) + credential + cbor({1: 1, 3: -8, -1: 6, -2: pub}))
    client = hashlib.sha256(os.urandom(32)).digest()
    statement = {"alg": -8, "sig": sign(secret, data + client)}
    save_key(b64url(credential), {"secret": secret.hex(), "key": os.environ.get("DDS_KEY", "key"), "count": 1})
    return b64url(credential), cbor({"fmt": "packed", "attStmt": statement, "authData": data}), client


def confirm(credential_id, challenge):
    with open(key_path(credential_id)) as f:
        key = json.load(f)
    if key["key"] != os.environ.get("DDS_KEY", "key"):
        stop("This is not the security key of this admin.")
    client = json.dumps({"type": "webauthn.get", "challenge": challenge, "origin": "https://" + RP}, separators=(",", ":"))
    client_hash = hashlib.sha256(client.encode()).digest()
    # The node refuses a counter that does not rise: the key could be a copy.
    key["count"] += 1
    save_key(credential_id, key)
    data = auth_data(0x05, key["count"])
    return {
        "credential_id": credential_id,
        "authenticator_data": b64(data),
        "client_data_hash": b64(client_hash),
        "client_data_json_b64": b64(client.encode()),
        "signature": b64(sign(bytes.fromhex(key["secret"]), data + client_hash)),
    }


# --------------------------------------------------------------- the node


def stop(text):
    sys.stderr.write("Error: %s\n" % text)
    sys.exit(1)


class Unix(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.connect(URL[len("unix:"):])


def call(method, path, body=None):
    try:
        conn = Unix("localhost", timeout=30)
        conn.request(method, path, body and json.dumps(body), {"Content-Type": "application/json"})
        answer = conn.getresponse()
        data = json.loads(answer.read() or b"{}")
    except OSError as e:
        stop("the node does not answer (%s)" % e)
    if answer.status >= 300:
        stop("%s [%s]" % (data.get("message"), data.get("error")))
    return data


# ------------------------------------------------------------- the command


def option(name, default=None):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default


def saved():
    try:
        with open(os.environ["DDS_STORE"]) as f:
            return json.load(f)
    except OSError:
        return []


URL = option("--node-url", os.environ.get("DDS_NODE_URL", ""))
COMMAND = next((a for a in sys.argv[1:] if a in ("new-user", "admin-setup", "admin-request", "vouch", "revoke-vouch", "renew-admin", "list-admins")), None)


def register(path, label, name):
    credential, attestation, client = make_credential()
    answer = call("POST", path, {
        "label": label, "credential_id": credential, "attestation_object_b64": b64(attestation),
        "client_data_hash_b64": b64(client), "rp_id": RP, "display_name": name, "authenticator_type": "cross-platform",
    })
    print("Done.\n  urn:           %s\n  jti:           %s" % (answer["urn"], answer["jti"]))
    return answer["urn"], credential


def main():
    label = option("--label")
    admins = saved()
    if COMMAND == "list-admins":
        print(json.dumps(admins) if "--json" in sys.argv else "\n".join(a["label"] + "  " + a["urn"] for a in admins))
    elif COMMAND == "new-user":
        register("/v1/enroll/user", label, option("--display-name"))
    elif COMMAND in ("admin-setup", "admin-request"):
        if any(a["label"] == label for a in admins) and "--force" not in sys.argv:
            stop("There is an admin named %s on this machine already." % label)
        if COMMAND == "admin-setup" and not call("GET", "/v1/node/info").get("admin_setup_available"):
            stop("Admin setup is not open on this machine.")
        urn, credential = register(
            "/v1/admin/" + COMMAND[len("admin-"):], "admin", "DDS Administrator" if label in (None, "", "admin") else label + " (DDS Administrator)"
        )
        admins = [a for a in admins if a["label"] != label]
        admins.append({"label": label, "credential_id": credential, "created_at": int(time.time()), "urn": urn})
        with open(os.environ["DDS_STORE"], "w") as f:
            json.dump(admins, f)
    elif COMMAND in ("vouch", "revoke-vouch", "renew-admin"):
        mine = [a for a in admins if label in (None, a["label"])]
        if len(mine) != 1:
            stop("This machine has %d admins with this name. Say which with --label." % len(mine))
        challenge = call("GET", "/v1/admin/challenge")
        body = confirm(mine[0]["credential_id"], challenge["challenge_b64url"])
        body.update(challenge_id=challenge["challenge_id"])
        if COMMAND == "renew-admin":
            path = "renew"
        else:
            path = COMMAND
            body.update(subject_urn=option("--subject-urn"), purpose=option("--purpose"))
        answer = call("POST", "/v1/admin/" + path, {k: v for k, v in body.items() if v is not None})
        print(("Renewed: %s" % json.dumps(answer)) if COMMAND == "renew-admin" else json.dumps(answer))
    else:
        stop("what should I do?")


main()
