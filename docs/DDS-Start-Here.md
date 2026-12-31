# DDS: Start Here

How to run a DDS domain day to day. You need no other document for the jobs
below. [DDS-Admin-Guide.md](DDS-Admin-Guide.md) is the reference for details.

| I want to… | Go to |
|---|---|
| start a domain | [Job 1](#job-1-start-a-domain) |
| add a second machine | [Job 2](#job-2-add-a-machine) |
| let a person in: enrol, approve, give an account | [Job 3](#job-3-let-a-person-in) |
| remove a person | [Job 4](#job-4-remove-a-person) |
| add a second admin, or approve from a second machine | [Job 5](#job-5-add-a-second-admin) |
| keep the admins' rights from running out (every year) | [Every year: renew the admins](#every-year-renew-the-admins) |
| publish a policy and see that it was applied | [Job 6](#job-6-publish-a-policy-and-check-it) |
| check that everything works | [Job 7](#job-7-check-health) |
| back up and protect the domain key | [Job 8](#job-8-back-up-the-domain-key) |
| renew what ends after 365 days | [Job 9](#job-9-renew-before-the-365-days-end) |
| upgrade from version 1.8.4 | [Job 10](#job-10-upgrade-from-184) |
| take a machine out of the domain | [Job 11](#job-11-take-a-machine-out) |
| understand an error message | [When something fails](#when-something-fails) |

## What you need to know first

| Word | Meaning |
|---|---|
| **Domain** | Your organisation. It has one signing key, the *domain key*. |
| **Machine** (node) | A computer that runs DDS. All machines copy the same facts from each other. There is no central server. |
| **Person** | Somebody with their own security key (FIDO2), for example a YubiKey. |
| **Admin** | A person who may approve others. |
| **Policy** | A signed document that tells machines what to set up, for example an account. |

Three things that are easy to mix up:

1. **Enrol** says who somebody is. It gives no access.
2. **Approve** lets an enrolled person sign in. An admin does it with their own
   security key and its PIN.
3. **An account** on a machine comes from a policy, not from the approval.

**Where you have to be.** An admin can only approve on the machine where that
admin was created, because the admin's signing key is stored there and cannot be
moved.

| Job | Which machine |
|---|---|
| enrol a person | any machine of the domain |
| approve, remove, promote | the machine where *you* were made admin |
| add a machine, renew a certificate | needs `provision.dds` from the first machine, and what opens the domain key: a security key or the passphrase |
| publish a policy | any machine that an admin allowed to publish; the tools ask for this once |

**Which tool.** On Linux and macOS use the commands below in a terminal, with
`sudo`. On Windows use **DDS Console** from the Start menu.

| Linux and macOS | What it is for |
|---|---|
| `sudo dds-domain` | menu: start a domain, add a machine, join, show status, take this machine out |
| `sudo dds-user` | menu: enrol, approve, promote, demote, offboard people |
| `sudo dds-account` | menu: create, change, disable, delete accounts on the machines |
| `sudo dds-status` | is this machine healthy, and which policies were applied here |
| `sudo dds-verify-replication` | do the machines exchange their data |

`dds` and `dds-fido2` are the programs behind the menus, for scripts. On Windows
`dds` works in a terminal opened as administrator.

A change reaches the other machines after about a minute at the latest.

## Job 1: Start a domain

Do this once, on the first machine. You need a security key that has a PIN.

| System | Install | Then run |
|---|---|---|
| Linux (Debian, Ubuntu) | `sudo apt install ./dds-linux_<version>_<arch>.deb` | `sudo dds-bootstrap-domain` |
| macOS | `sudo installer -pkg DDS-Platform-macOS-<version>-<arch>.pkg -target /` | `sudo dds-bootstrap-domain` |
| Windows | open `DDS-<version>-<arch>.msi` | DDS Console → **Start a new DDS domain** |

For Alpine and other Linux systems see
[Linux Deployment](DDS-Admin-Guide.md#linux-deployment).

1. Enter a domain name, for example `acme.corp`, and a short name for the
   organisation, for example `acme`.
2. Choose how to protect the domain key: with a security key (recommended) or
   with a passphrase of at least 12 characters. Touch the key each time it blinks.
   The domain key is needed to add, renew and block machines. If a security key
   protects it and that key is lost, the domain cannot be managed any more. There
   is no spare key.
3. At the end, create the first admin. Linux and macOS ask *Create the first
   admin now?*; Windows continues by itself. If you skipped it, run
   `sudo dds-enroll-admin`, or press **Register admin key** in DDS Console.
4. [Back up the domain](#job-8-back-up-the-domain-key) now: `domain_key.bin`,
   `domain.toml`, **and** the security key or passphrase, stored apart from the
   files.
5. Write down the peer ID of this machine next to its name. You need it to block a
   lost machine. `sudo dds-status` (Windows: `dds status`) shows it.

**It worked when** you see *DDS Domain Bootstrap Complete* and *Admin Enrollment
Complete* (Linux), *… is running on this Mac* and *… is now the first admin of
the domain* (macOS), or *Domain bootstrap complete* (Windows).

If the setup stops half way, run the same command again. It continues where it
stopped. On Windows, DDS Console offers to start over.

## Job 2: Add a machine

You need the file `provision.dds` and what opens the domain key: the security
key used in job 1, or the passphrase. The file is made together with the first
admin. It also says where the first machine is, so that a new machine connects
to it by itself.

**On the first machine**, get the file and its fingerprint:

| System | Do this |
|---|---|
| Linux, macOS | `sudo dds-domain` → **Add another machine to this domain** |
| Windows | DDS Console → Service status → **Save provision bundle...** |

**On the new machine**, install DDS and copy the file to it, then:

| System | Do this |
|---|---|
| Linux, macOS | `sudo dds-node provision /path/to/provision.dds` |
| Windows | double-click `provision.dds`, or DDS Console → **Join an existing DDS domain** |

1. Compare the fingerprint with the one from the first machine. Continue only if
   they are the same.
2. Touch the security key, or enter the passphrase.
3. Write down the **Peer ID** that is shown at the end, next to the name of the
   machine. You need it to block the machine if it is lost.
4. Delete the copies of `provision.dds`. The file contains the locked domain key.

**It worked when** you see *Node Provisioned* (Linux, macOS) or *Joined the
domain successfully* (Windows). `sudo dds-status` then shows at least one
connected and admitted machine.

If it ends with *setup is NOT finished*, do what the message says, then run
`sudo dds-node provision --resume` (Linux, macOS). The new machine learns all people,
approvals and policies by itself. Nobody has to be enrolled again.

**Open the firewall of the first machine.** The other machines connect to it, so
it has to accept TCP port 4001. On Windows the installer does not open anything.
In PowerShell as administrator:

```powershell
New-NetFirewallRule -DisplayName 'DDS TCP 4001' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 4001 -Program 'C:\Program Files\DDS\bin\dds-node.exe' -Profile Private,Domain
New-NetFirewallRule -DisplayName 'DDS UDP 5353' -Direction Inbound -Action Allow -Protocol UDP -LocalPort 5353 -Program 'C:\Program Files\DDS\bin\dds-node.exe' -Profile Private,Domain
```

The other Windows PCs need no rule for this. With both rules on every PC,
machines in one network also reach each other directly, and go on exchanging
data while the first machine is off.

**If no machine is connected** after a minute (`sudo dds-status` on the new
machine):

1. The first machine is on, DDS runs there, and its TCP port 4001 is open.
2. The line `bootstrap_peers` in the [settings file](#files) of the new machine
   has the address the first machine has now, like this:
   `bootstrap_peers = ["/ip4/<address of the first machine>/tcp/4001/p2p/<its peer ID>"]`
   After a change restart DDS ([command](#files)). `sudo dds-status` on the first
   machine shows its peer ID.

**Give the first machine a fixed address**, for example with a DHCP reservation in
your router. If the address changes all the same, correct that line on the other
machines, and delete `provision.dds` on the first machine before you add the next
one, so that the file is made again.

**New machines in another network.** The file holds the address that the first
machine has in its own network. If new machines have to use another one, such as
the public address of your router with port 4001 forwarded to the first machine,
or a VPN address, make the file with that address. On Linux:

```bash
sudo dds-node create-provision-bundle --dir /var/lib/dds/node --org <organisation> --config /var/lib/dds/dds.toml --peer-address /ip4/203.0.113.7/tcp/4001/p2p/<peer ID> --out provision.dds
```

`<organisation>` is `org_hash` in the settings file. On macOS and Windows use the
folders in [Files](#files). The address has to be an IP address, not a name.

## Job 3: Let a person in

The person must be present with **their own** security key. You need your admin
key.

### Linux and macOS

An approval is known to all machines. It opens the Windows logon and programs that
ask DDS. It does **not** open the login of a Linux or macOS computer: there the
person signs in with a password, which an administrator sets (below).

1. `sudo dds-user` → **Enrol a new person**. The person touches their key.
2. The menu asks whether to approve the person now. Say yes, touch **your** key
   and enter its PIN. To do it later, choose **Approve a person for session
   login**.
3. `sudo dds-account` → **Create/modify/disable/enable/delete a local account**
   → Create. It manages the accounts of machines with the same system as the one
   you are on. On Linux it can ask whose account it is. That is optional; press
   Enter for nobody.
4. Choose the machines. A **tag** or an **organization unit** also covers
   machines that join later. Single machines do not grow. Every machine gets a
   tag when it joins: `auto-provisioned` (Linux, macOS), `joined-node` (Windows),
   `bootstrap-node` (the first machine).

**It worked when** *List enrolled people* shows the person as approved, and
`sudo dds-status` on a target machine shows the policy as *applied*.

New accounts have no usable password. An administrator sets one on each machine:

| System | Command |
|---|---|
| Linux | `sudo passwd <user>` |
| macOS | `sudo sysadminctl -resetPasswordFor <user> -newPassword -` |

### Windows

DDS Console → Service status → **Users & Policy...** On a new PC press
**Authorize this machine** first (once). Then follow the numbers on the page:

1. User name and full name.
2. **Register this person's key**. The person touches their key.
3. All computers, or one computer.
4. **Approve (touch admin key)**. You touch your key. This works only on the PC
   where the admin was created.
5. **Publish -- create this account**. The computers create the account by
   themselves, normally within two minutes.

**It worked when** the person signs in at the Windows logon screen with their
security key. No Windows password is needed. Every PC has its own copy of the
account.

This works on PCs in a workgroup, not on PCs that are joined to Active Directory
or Entra ID.

To use a security key for a Windows account that exists already: sign in to it,
then DDS Console → **Set up passwordless sign-in for this account**, or the DDS
icon next to the clock → **Enroll FIDO2 Key...**. An admin approves it with
**Approve Enrollments...** in the same menu.

## Job 4: Remove a person

**1. Take away the access** (on the machine where you are admin):

| System | Do this |
|---|---|
| Linux, macOS | `sudo dds-user` → **Offboard a person entirely**, type `OFFBOARD` |
| Windows | DDS Console → Service status → **Manage people & admins...** → pick the person → **Remove access (offboard)…** |

**It worked when** the person is listed as *Removed*. Sessions that are open end
within a day.

If you see *NOT FINISHED* or *STILL HAS ACCESS*, another admin approved this
person too. The message names who. That admin has to do the same: nobody can take
back somebody else's approval.

Accounts on the machines stay, and their passwords still work. So do step 2, too.

**2. Remove the account:**

- Linux, macOS: `sudo dds-account` → Delete, or Disable to keep the account but
  block the sign-in. Take the policy and the target it suggests. The home folder
  is kept.
- Windows: DDS Console → **Users & Policy...** → *Author any policy* → template
  *Local account*. Enter the policy ID `windows/claim/<user name>`, the user name,
  the same `scope` as before and the action `Delete` or `Disable`.

DDS deletes only accounts that it created. Check the result as in
[job 6](#job-6-publish-a-policy-and-check-it).

## Job 5: Add a second admin

This is also how you make a second machine able to approve. Do it early: with a
single admin, a lost key means that nobody can approve or remove people.

An admin always belongs to one machine. So a second admin needs **another machine**
of the domain. With only one machine, add one first ([job 2](#job-2-add-a-machine)).

1. On the **new admin's machine**:

   | System | Do this there |
   |---|---|
   | Linux, macOS | `sudo dds-user` → **Make THIS machine able to approve things**. The new admin enters the PIN and touches their key four times. |
   | Windows | DDS Console → Service status → **Manage people & admins...**, type the new admin's name, **Make THIS PC able to approve…**. The new admin uses their key or Windows Hello once. |

   It then shows the full admin ID. Until step 2 is done, this admin cannot approve
   anything, also not on this machine.
2. On **your machine**, where you are admin already:

   | System | Do this |
   |---|---|
   | Linux, macOS | `sudo dds-user` → **Promote a person to admin**, pick the new admin, for example *anna (DDS Administrator)* |
   | Windows | DDS Console → Service status → **Manage people & admins...**, pick the new admin, **Make this person an admin…** |

3. Compare **every character** of the ID on both machines. The name and the end of
   an ID can be forged. Only if both are the same, answer `y` (Windows: *Yes*) and
   touch **your** key.

**It worked when** the new admin is in the list of administrators on every machine
(`sudo dds admin list`, or **Manage people & admins...**). Linux and macOS also say
*Promoted* on the new machine.

- Promoting a normal person is not enough: that ID has no signing key on any machine
  and cannot approve anybody. Only an ID made with step 1 can.
- If step 1 is interrupted, start `sudo dds-user` again. It repairs the machine.
- An admin made on Linux or macOS can approve people, promote admins, and allow
  publishing for the own system; one made on Windows can also allow publishing for
  every system. Everything else the first admin must allow
  ([details](DDS-Admin-Guide.md#where-admins-can-vouch-from-machine-bound-signing-keys)).
- **How long it lasts.** One year, then it has to be renewed: see
  [below](#every-year-renew-the-admins). An admin also loses the right when the one
  who approved them loses theirs.
- **To remove an admin:** `sudo dds-user` → **Demote an admin**, or on Windows
  **Manage people & admins...** → **Remove admin rights…**. The first admin cannot be
  removed. People whom only this admin approved cannot sign in any more until another
  admin approves them.

### Every year: renew the admins

An admin's registration ends after 365 days, and so does the approval that made
somebody an admin. `dds status` warns 60 days before. **Renew before the date:
afterwards it cannot be renewed**, and if the first admin's date has passed, an
administrator has to be set up again by hand on every machine.

Put it in your calendar, in this order:

1. **The first admin**, on their machine:

   | System | Do this |
   |---|---|
   | Linux, macOS | `sudo dds-user` → **Renew my administrator rights** |
   | Windows | DDS Console → Service status → **Manage people & admins...** → **Renew my admin rights…** |

   One touch of the key, with its PIN. It says until when the admin can approve
   now.
2. **Every other admin** does the same on their own machine.
3. **The first admin approves every other admin again**: **Promote a person to
   admin** (Windows: **Make this person an admin…**), and compare the ID as above.
   Without this step their right still ends on the old date.

The people you approved do not change; their own year is in
[job 9](#job-9-renew-before-the-365-days-end).

## Job 6: Publish a policy and check it

For accounts use `sudo dds-account` or DDS Console (job 3). For everything else
write a policy file. Example files: `/usr/share/doc/dds-linux/examples/` on Linux,
`/usr/local/share/doc/dds/examples/` on macOS. On Windows use **Insert template**
under *Author any policy* in DDS Console → **Users & Policy...**.
The [Admin Guide](DDS-Admin-Guide.md#policy-management) lists all settings.

**1. Allow this machine to publish** (once per system):

```bash
sudo dds policy publisher-init --platform linux     # or macos, windows, software
```

It prints the next command, with your machine's ID filled in. An admin runs that
command **on the machine where that admin was made**, and touches their key.

**2. Publish:**

```bash
sudo dds policy publish-linux --from-file policy.json --auto-version
```

For the other systems use `publish-macos` and `publish-windows`. In DDS Console:
**Users & Policy...** → *Author any policy* → **Publish policy**.

The answer names the new version and how many machines match now. If it says
*Matching devices now: 0*, check the tag in `scope`. An empty scope means ALL
machines.

**3. See that it was applied**, after about two minutes, on a target machine:

| System | Do this | Good | Bad |
|---|---|---|---|
| Linux, macOS | `sudo dds-status` | the policy, its version and *applied* | *FAILED* and the reason |
| Windows | DDS Console → Service status → tab **Policies and software on this PC** | *Applied* | *Failed*, with the reason |

A failed policy is tried again every minute. *Audit* means that the machine only
reports what it would do.

What is published now: `sudo dds policy current --platform linux --policy-id <policy ID>`.
To withdraw a policy, publish it again with `"enforcement": "Disabled"`. Accounts
that this policy created are then disabled, and what else it had set up is cleaned
up.

## Job 7: Check health

| System | Do this | Good |
|---|---|---|
| Linux, macOS | `sudo dds-status` | the services run, the number of connected and admitted machines is the same, no warning |
| Linux, macOS | `sudo dds-verify-replication` | at the end it says *Replication: OK*; exit code 0 |
| Windows | DDS Console, opened as administrator → **View status / open Tray Agent** → **Check replication** | all services run; at the end it says *Replication: OK* |
| all | `dds status`, on Linux and macOS with `sudo` | no line that starts with *Warning* |

*Replication: OK, but no other machine is connected right now* is normal only when
the domain has one machine. Otherwise see [job 2](#job-2-add-a-machine).
`dds status` warns 60 days before something ends. Look at it once a month.

Logs:

| System | DDS service | Policy agent |
|---|---|---|
| Linux (systemd) | `sudo journalctl -u dds-node -n 50` | `sudo journalctl -u dds-policy-agent -n 50` |
| macOS | `/var/log/dds/dds-node.err` and `/var/log/dds/dds-node.out` | folder `/var/log/dds/` |
| Windows | `C:\ProgramData\DDS\logs\dds-node.log` | Event Viewer, source `DdsPolicyAgent` |

## Job 8: Back up the domain key

Without the domain key no machine can be added, renewed or blocked. It cannot be
made again, and it exists only on the first machine.

1. Copy `domain_key.bin` **and** `domain.toml` from the folder of the first
   machine to two USB sticks:

   | System | Folder |
   |---|---|
   | Linux | `/var/lib/dds/node/` |
   | macOS | `/Library/Application Support/DDS/node-data/` |
   | Windows | `C:\ProgramData\DDS\node-data\` |

2. Store the sticks in two places, for example a safe and another office. Store the
   security key or the passphrase from job 1 with the same care, but **not together**
   with them. The backup is useless without it.

### If the first machine is lost

**(a) Another machine of the domain still works** (Linux or macOS). There, in the
folder with the backup:

| System | Command |
|---|---|
| Linux | `sudo install -m 0600 domain_key.bin /var/lib/dds/node/` |
| macOS | `sudo install -m 600 domain_key.bin "/Library/Application Support/DDS/node-data/"` |

Then run `sudo dds-domain` → **Add another machine to this domain** with the security
key or passphrase of the domain. No restart is needed. From now on this machine adds
and renews machines. If it says that an older version of DDS made a mistake, run
`sudo dds-user` → **Make THIS machine able to approve things** first. The signing key
of the first admin was on the lost machine, so a second admin
([job 5](#job-5-add-a-second-admin)) does the approvals.

**(b) No machine is left.** Install DDS on a new machine. In the folder with the
backup, run the same command with **both** files: `domain_key.bin domain.toml`
instead of `domain_key.bin`. Then:

1. `sudo dds-domain` → **Bootstrap this domain**. Answer `y` to *Is no other machine
   of the domain left?* and give the same short name of the organisation as before.
2. Create the first admin (`sudo dds-enroll-admin`).

People, approvals and policies must be made again.

## Job 9: Renew before the 365 days end

Everything that is signed ends after 365 days. `dds status` warns 60 days before.
Do these steps in those 60 days.

| What ends | What happens then | What to do before |
|---|---|---|
| certificate of a machine that joined | its DDS service stops | on that machine: `sudo dds-node provision --renew /path/to/provision.dds`. Get the file as in job 2. Only the certificate changes, and the registration of the machine if that ends, too. |
| registration of a machine | policies for a tag or an organization unit no longer reach it | see below |
| a person's registration and approval | the person cannot sign in | register the same key again and approve it (job 3). The person gets a new ID, so also publish their account again. |
| an admin | cannot approve or remove anybody | renew: [every year: renew the admins](#every-year-renew-the-admins). After the date it cannot be renewed. |
| a policy or software assignment | machines act as if it was withdrawn: accounts it created are disabled, Windows removes the software | publish the same file again |
| permission to publish | everything of that kind that this machine published stops applying | an admin repeats the approval. `dds status` shows the command |

- **Windows certificate:** in a terminal opened as administrator run
  `dds-node provision --renew E:\provision.dds`, then restart the PC.
- **First machine:** its certificate is valid for 10 years. `--renew` keeps this.
- **Registration of a machine:** on Linux and macOS run
  `sudo dds-node provision --resume` on that machine in the last 60 days (`--renew`
  does it, too). On Windows run
  `powershell -ExecutionPolicy Bypass -File "C:\Program Files\DDS\bin\Enroll-DdsDevice.ps1"`.
  The machine gets a new ID, so change policies that name this single machine. On
  Linux and macOS the command lists them and asks first; in a script add `--yes` to
  `--resume`. The old entry stays on the device list until its date.
- **No policy file at hand?** `sudo dds policy current --platform linux
  --policy-id <policy ID> --json` prints the published one. Save the part after
  `"document":` as the file.

Who is affected: `sudo dds admin list` shows the date of every admin,
`sudo dds cp enrolled-users` of every person whose access ends within 60 days.

## Job 10: Upgrade from 1.8.4

Upgrade one machine after the other. Old and new versions work together.

1. [Back up the domain key](#job-8-back-up-the-domain-key). If an admin's date is
   near, renew the admins after the upgrade, on upgraded machines
   ([how](#every-year-renew-the-admins)).
2. Install the new package over the old one, as in job 1. Do not remove the old
   one first. Running services are restarted.
3. **Linux only:** run `sudo dds-status`. If it says that the machine changes nothing,
   `AuditOnly` is `true` in `/etc/dds/policy-agent.json`, as version 1.8.4 installed
   it. This now stops **all** changes, also for policies marked `Enforce`. To apply
   policies, set it to `false` and run `sudo systemctl restart dds-policy-agent`.
4. Check the machine as in [job 7](#job-7-check-health).

What is different afterwards ([complete list](DDS-Admin-Guide.md#upgrading-from-184)):

- The join file says where the first machine is, and 1.8.4 cannot read such a
  file. Upgrade a machine before it joins, or make the file with
  `dds-node create-provision-bundle … --no-address`.
- A changed policy with the same or a lower version is refused. Add
  `--auto-version` in your scripts.
- A policy or software assignment marked `Disabled` counts as withdrawn.
- **Admins made with 1.8.4 on a second machine:** run `sudo dds-user` → **Make THIS
  machine able to approve things** once on that machine. Until then a later removal of
  this admin has no effect there. `sudo dds-status` warns about it.
- Linux: every policy is applied once more. Changes that somebody made by hand to
  settings from a policy are overwritten.
- Linux: SSH settings from a policy never worked in 1.8.4. They stay off and the
  policy is shown as failed. Check that you can still sign in with these settings,
  then publish it again with `--auto-version`.
- Linux: an account that a policy disables can no longer sign in with an SSH key.
- Windows: software assignments that 1.8.4 could not install are installed now.

## Job 11: Take a machine out

| System | Do this |
|---|---|
| Linux | `sudo dds-domain` → **Decommission this node**. DDS stays installed |
| macOS | `sudo dds-domain` → **Decommission this node**. This also uninstalls DDS |
| Windows | DDS Console → Service status → **Leave domain...** |

To confirm on Linux and macOS, type `WIPE`, or the name of the domain on the machine
with the domain key. That key is deleted too, so make sure that you have the backup
from job 8. Accounts that DDS made stay on the machine.

**If the machine was lost or stolen, block it.** You need its peer ID: from your note
([job 2](#job-2-add-a-machine)), or from `sudo dds-status` (Windows: `dds status`) on
that machine before it is lost. No list of machines shows peer IDs, so without the
note you cannot look it up by name. On the machine with the domain key (Linux paths
shown):

```bash
sudo dds-node revoke-admission --domain-key /var/lib/dds/node/domain_key.bin \
  --domain /var/lib/dds/node/domain.toml --peer-id <peer id> --reason stolen --out revoked.cbor
sudo dds-node import-revocation --data-dir /var/lib/dds/node --in revoked.cbor
sudo systemctl restart dds-node
```

That is enough. The other machines learn it when they connect to this one.

## When something fails

The words can differ a little between the tools. Look for the meaning. The code
in brackets, for example `(code: not_approved)`, is always the same.

| You see | It means | Do this |
|---|---|---|
| *not approved for sign-in, or the approval was removed* (`not_approved`) | enrolled but not approved, or offboarded | approve the person ([job 3](#job-3-let-a-person-in)), wait a minute, try again |
| *You are approved, but no Windows account is set up for you* (`no_account_policy`) | no account policy names this person for this PC, or it has not arrived yet | wait a minute; then check the computer in the policy ([job 3](#job-3-let-a-person-in)) |
| *Two account policies … give you different Windows accounts* (`account_policy_conflict`) | two policies name this person | withdraw one of them ([job 6](#job-6-publish-a-policy-and-check-it)) |
| *belongs to somebody this machine does not trust as an administrator* (`not_a_domain_admin`) | wrong key, or the new admin is not promoted yet | use an admin's key, or finish [job 5](#job-5-add-a-second-admin) |
| *this machine does not hold your administrator signing key* (`admin_key_not_on_this_machine`), *This PC does not have an admin key set up* | you were made admin on another machine | approve there; on Linux and macOS you can also do [job 5](#job-5-add-a-second-admin) for this machine |
| *Admin setup is not open on this machine* | the domain has an admin already | [job 5](#job-5-add-a-second-admin); for the very first admin `sudo dds-enroll-admin` |
| *This security key has no PIN*, or *Approving needs your PIN* (`pin_required`) | approving needs a PIN or fingerprint | set a PIN with the vendor's tool, for a YubiKey `ykman fido access change-pin` |
| *PIN is locked* | too many wrong tries | unplug the key, plug it in, try once more; if it stays locked, the key has to be reset and enrolled again |
| *The security key waited too long*, *was not touched in time*, *That took too long* (`challenge_expired`) | nobody touched the key, or the fingerprint was not recognised | start again, touch the key when it blinks |
| *This security key is already registered as …* (`already_enrolled`) | the key belongs to an existing entry | use that entry. In the last 60 days of a registration the key can be registered again |
| *Nothing was removed … was given by …* (`nothing_to_revoke`) | another admin approved this person | that admin has to remove it ([job 4](#job-4-remove-a-person)) |
| *This key cannot protect a Windows password* | the key model does not support this | use another key |
| *Your DDS stored password may be out of date* | the Windows password was changed | sign in with the password, then DDS icon → **Refresh Stored Password...** |
| *This node may not publish a … policy yet* (`publisher_not_authorized`) | an admin has not allowed it, or the permission ended | [job 6](#job-6-publish-a-policy-and-check-it), step 1 |
| *is already published as version N* (`version_not_newer`) | the file has the same or a lower version | add `--auto-version` |
| the policy is published, but `dds-status` does not show it | the scope does not match this machine | compare tag and unit with `sudo dds platform devices` |
| *audit*, or *this machine changes NOTHING* in `dds-status` | the machine only reports | set `"enforcement": "Enforce"`; on Linux see also [job 10](#job-10-upgrade-from-184), step 3 |
| *the policy agent is not set up* | an older version left it without settings | run the command that `dds-status` names |
| *cannot read … in its own data*, *cannot say yet which policies apply* (`records_unreadable`) | a stored record is damaged. What is applied stays as it is | connect the machine to another one of the domain; that repairs it. With no other machine see [here](DDS-Admin-Guide.md#damaged-records-in-the-store) |
| *setup is NOT finished* | the machine joined, a later step failed | do what it says, then `sudo dds-node provision --resume` |
| *This machine already belongs to a domain* | it joined before | nothing to do; to join another domain do [job 11](#job-11-take-a-machine-out) first |
| *this bundle was made before your first admin existed* | the new machine trusts no admin | Linux: `sudo dds-domain` → **Add another machine**; macOS: `sudo dds-enroll-admin --update-bundle`. Then take the machine out and join it again |
| *admission certificate expired on …* | the 365 days are over | [job 9](#job-9-renew-before-the-365-days-end), first row |
| *The DDS node is not running* | the service is stopped | `sudo dds-status`, on Windows DDS Console → Service status, shows why; see the log ([job 7](#job-7-check-health)). On Windows correct it, then **Start all services** |
| connected, but *not admitted* | the machines do not accept each other | wait a minute; then check the clock and the certificate of both ([job 9](#job-9-renew-before-the-365-days-end)) |
| *You do not have permission*, *needs administrator rights* | started without the rights | run it with `sudo`; on Windows as administrator |

## Files

| | Linux | macOS | Windows |
|---|---|---|---|
| settings of the DDS service | `/var/lib/dds/dds.toml` | `/Library/Application Support/DDS/dds.toml` | `C:\Program Files\DDS\config\node.toml` |
| identity, certificate, domain key | `/var/lib/dds/node/` | `/Library/Application Support/DDS/node-data/` | `C:\ProgramData\DDS\node-data\` |
| join file (first machine) | `/var/lib/dds/provision.dds` | `/Library/Application Support/DDS/provision.dds` | saved from DDS Console |
| restart after a change | `sudo systemctl restart dds-node` | `sudo launchctl kickstart -k system/com.dds.node` | restart the service `DdsNode` |

Check a changed file before the restart: `sudo dds debug config <file>`. It checks
the settings and the certificate of this machine, as the start does.
