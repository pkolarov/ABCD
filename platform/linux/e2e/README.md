# Linux Smoke Runbooks

Check on real machines what the automated tests cannot reach: services, security
keys and two machines that find each other.

- Debian and the package itself: [DEBIAN.md](DEBIAN.md)
- Ubuntu 24.04 as a build machine: [UBUNTU.md](UBUNTU.md)
- Alpine with OpenRC: [ALPINE-UTM.md](ALPINE-UTM.md)

The operator commands have automated tests that need no root, network or security
key:

```bash
bash platform/linux/tests/run-tests.sh
```

One test runs them against real nodes: a second admin is made on a second
machine, promoted, and demoted again. Then the first machine is lost, and the
domain goes on with the backup of `domain_key.bin` and `domain.toml`. It takes
about 5 minutes, needs `python3` and `curl`, and ends with `OK (linux)`:

```bash
cargo build --release -p dds-node -p dds-cli
platform/linux/e2e/two-admins-test.sh
```

## Machines that cannot find each other by themselves

Machines on one local network usually find each other (mDNS). If they do not, and
across networks, a machine needs the address of another one:

1. On the first machine note the peer id from `sudo dds-status`.
2. On the other machine put the address into `/var/lib/dds/dds.toml`, section
   `[network]`, for example
   `bootstrap_peers = ["/ip4/203.0.113.10/tcp/4001/p2p/12D3KooW..."]`.
3. Restart it with `sudo systemctl restart dds-node`, or
   `sudo rc-service dds-node restart` on Alpine.
4. TCP port 4001 has to be open towards the first machine.

`platform/linux/packaging/config/node.anchor.toml` and `node.member.toml` show a
complete configuration for each side.

## Checks on two machines

- `sudo dds-verify-replication` ends with `Replication: OK` on both, with the same
  number of connected and admitted machines.
- After restarting one machine its peer id is unchanged.
- A person approved on one machine shows as approved in `sudo dds-user`, choice 6,
  on the other within about a minute.
- An account policy published on one machine is listed by `sudo dds-status` on the
  other.
