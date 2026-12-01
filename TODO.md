# TODO

The aim is to **replace Windows RSAT for about 90% of daily work**, so a domain needs no
Windows admin machine, and to hear about problems before users do. Rare, risky jobs stay with
`samba-tool`. What earlier releases brought is in `CHANGELOG.md`.

Samba is GPLv3 and EasyDC is MIT. Read its source (`python/samba/netcmd/`) and Microsoft's
MS-ADTS to learn what is written, but do not copy its code.

## 0.7.x: after the redesign

- **Launch it.** Post the release on the Samba mailing list, r/sysadmin and r/selfhosted, with
  the screenshots and the one-line Docker install, and let real users shape what comes next.
- **Split the largest templates.** Users (992 lines) and Settings (592) still do too much in one
  file.
- **The last inline styles.** 25 are left; move them into the stylesheet.
- **Make the Release workflow reuse the CI checks**, so the two cannot drift apart.
- **Check HTTPS in the Docker image.**
- **Finish the SYSVOL test on LAB:** check the "EasyDC SYSVOL Test" GPO in GPMC, then delete it.

## 0.8.0: SYSVOL drift detection, then GPO settings

So that a domain needs no Windows machine with GPMC, and an edit cannot quietly reach only
some DCs.

### First: SYSVOL drift detection

Samba does not replicate SYSVOL, so a change made on one DC stays there until the admin's own
sync copies it. EasyDC should show when the DCs disagree. This part is read-only.

- **Compare every DC over SMB**, with the PDC emulator as the reference:
  - each GPO's folder is there;
  - the version in `GPT.INI` matches the directory object;
  - the same files, with the same contents (SHA-256, because sync tools change timestamps);
  - the permissions are what `samba-tool ntacl sysvolcheck` expects;
  - the `scripts` folder, which holds logon scripts;
  - folders in SYSVOL with no GPO in the directory.
- **Give each GPO a clear state on each DC:** in sync, missing, older, newer, different
  contents, wrong permissions, or unknown. A DC that cannot be reached or read is **unknown**,
  never "in sync".
- **Show it where admins look:** a status column on the Group Policy page, a per-DC view of
  each GPO, and a new SYSVOL check on the Health page.
- **Warn after every change.** After a GPO is created, edited or deleted, name the DCs that
  do not have it yet.
- **Protect edits.** Refuse to edit a GPO when another DC holds a newer copy, because the edit
  would split it in two. A DC that is behind or down only gets a warning.
- **Mark sudo rules as urgent.** A rule removed on one DC can still grant access through
  another, so drift in a GPO with sudo rules is shown first.
- **Keep it light.** Pages compare versions and file lists. The full comparison of contents
  runs on request, with a limit on file size and a timeout for each DC.
- **No repair yet.** EasyDC says what differs and where, and the admin's sync fixes it. Add a
  sync only if people ask, because a bad sync can damage policies on every DC.
- **Test on LAB:** a GPO on one DC only, a changed file, an older version, wrong permissions,
  a leftover folder, and a DC that is down.

### Then: edit GPO settings

- **Start with about ten popular settings**, such as logon scripts, mapped drives and common
  security options.
- **Sudo rules for Linux computers.** View, add and remove the rules `samba-gpupdate` applies
  (`samba-tool gpo manage sudoers`). Ask for a password by default, and warn before a
  `NOPASSWD` rule. Test on a real Linux client joined to the domain.
- **Write them as GPMC does:** the policy files, the version in both `GPT.INI` and the
  directory object, and the client extension lists, or clients silently ignore the change.
- **Test every setting on real Windows clients** before it ships.

## 0.8.x: SSH public keys

With the sudo rules from 0.8.0, one place controls who can log in to Linux servers and what
they can do there. Samba's schema has no attribute for SSH keys, and `samba-tool` has no
command for them.

- **Schema, once.** Add the standard `sshPublicKey` attribute and `ldapPublicKey` class.
  Schema additions cannot be deleted, so test on LAB first. EasyDC detects whether the schema
  is ready and, if not, shows the commands to run on the DC, like the functional level guide.
  Do not use `altSecurityIdentities` instead: Kerberos uses it to map certificates to accounts.
- **Keys on each user's page.** Add and remove keys, show fingerprints, reject weak or
  malformed keys, and record every change in the audit log. Never handle private keys.
- **Limit who can write keys to admins.** Anyone who can change this attribute can log in as
  that user on every server.
- **A report** of users with keys, flagging disabled accounts that still have them.
- **Document the Linux side:** SSSD, and `AuthorizedKeysCommand /usr/bin/sss_ssh_authorizedkeys`
  in `sshd`, how long a removed key can stay cached, and that a key login gets no Kerberos
  ticket, so network shares may need `kinit`.
- **Test on a real Linux client:** a key works, a removed key stops working, and disabled and
  locked accounts are refused, because key login skips the password.

## 0.9.0: monitoring and alerts

- **Scheduled health checks**, using the checks EasyDC already has.
- **Email and webhook alerts** for failed replication, expiring certificates, clock skew and
  lost FSMO roles.
- **Alert on SYSVOL drift**, by running the 0.8.0 comparison on a schedule.
- **Respect hidden findings.** Do not alert on a finding someone hid. One hidden until it
  changes alerts again when it comes back.

## 0.9.x: attribute editor

The most common remaining reason to open ADSI Edit.

- **View first.** Every attribute of any object, searchable, with SIDs, GUIDs, dates and flags
  shown in readable form.
- **Then edit, for admins only.** Read the schema to refuse system-only and computed
  attributes, handle multi-valued ones, and show the old and new value before saving.
- **Never show or write secrets**, such as `unicodePwd` and `supplementalCredentials`.
- **Extra warning on attributes that grant access**, such as `userAccountControl`, SPNs and
  delegation. Security descriptors stay read-only here.
- **Record every change** in the audit log, with the old and new value.

## Before 0.10.0: test what Samba allows

The next two releases depend on the answers, so find out on LAB before designing them:

- Can a deleted object be brought back over LDAP, and what does it still have: its SID, GUID,
  password, attributes and group memberships?
- Can EasyDC read the replication data of attributes and group members over LDAP?

## 0.10.0: backup and restore of directory objects

Over LDAP, so it covers the objects but not everything a DC holds. The DC never hands out
password hashes, and an object made again gets a new SID and GUID, so Windows treats it as a
different account. Losing a whole DC or domain stays with `samba-tool domain backup`: link to
it, do not try to replace it.

- **Snapshots.** Keep every object and attribute: users, groups and their members, computers,
  OUs, DNS, GPOs (with their SYSVOL files, over SMB), sites and delegations. Take them on
  request and on a schedule, with a limit on how many are kept.
- **Never store secrets.** Leave out by name whatever the bind account may be able to read:
  password attributes, LAPS passwords, BitLocker recovery keys and gMSA passwords. GPO files
  can hold passwords too (`cpassword`), so check them before saving. Encrypt stored snapshots,
  and let only admins see or download them.
- **Download and compare.** Download a snapshot as LDIF, and compare two snapshots, or a
  snapshot with the directory now, to see what changed.
- **Put back old values** on an object that still exists: a group's members, an OU's
  delegation, a DNS record, a user's attributes. The SID is kept, so this is safe.
- **Undo a deletion.** Bring the object back from *Deleted Objects* (about 180 days) with its
  SID and GUID. Then fill in the attributes and memberships it lost from the latest snapshot.
  The user may still need a new password.
- **Make it again, as a last resort**, when the deleted object is gone. Say plainly that it
  gets a new SID and a new password.
- **Write safely**, with the attribute editor's schema checks.
- **Every restore shows a preview first**, like the health check fixes. Each change is recorded
  in the audit log, and only admins can restore.
- **A docs page** on full DC backup with `samba-tool domain backup`.
- **Test on LAB:** deleted users, groups and OUs, a changed group, a deleted DNS record, and
  a GPO whose files changed.

## 0.11.0: change history

Builds on the snapshots. Comparing two of them shows what changed, but not who did it or
exactly when, and it misses a change that was undone in between.

- **A history page** for the domain and for each object: objects added, deleted, moved or
  renamed, and each changed attribute with its old and new value. Filter by type, object and
  date, and mark changes to admin groups, delegation and GPOs.
- **Check often for changes.** Every few minutes, ask for objects whose `uSNChanged` went up
  since the last check, including deleted ones. These numbers belong to one DC, so keep the
  position per DC with its `invocationId`, and start again from a full snapshot if that
  changes. A value changed and changed back between two checks is still missed, though its
  version number may show that something happened.
- **When, and on which DC,** from the replication data of each attribute and group member.
  Do not rely on `whenChanged`: each DC keeps its own.
- **Who, for changes made in EasyDC,** by matching them to its audit log. Show a name only when
  the match is certain. Anything else is **unknown**, never a guess.
- **Who, for changes made elsewhere, later and optional.** LDAP cannot say. Samba can log it on
  each DC (`dsdb_json_audit`), so EasyDC would need those logs sent to it from every DC.
- **Never store secrets**, not even their old values: the same list and encryption as the
  snapshots. A password change shows only that it happened. Limit how long the history is kept, and who can see it.
- **Test on LAB:** changes made with EasyDC, RSAT and `samba-tool`, on both DCs; a member added
  and removed between two checks; a deleted object; and a DC that is down.

## 1.0: trust

- **Tested upgrades** from older versions.
- **A security review.**
- **Kerberos for SMB.** GPO creation depends on NTLM today, and more domains turn it off.

## Maybe later

- **SSO and a public API**, if users ask for them.

## Not planned

They need DCE/RPC: forcing a sync now (`samba-tool drs replicate`), creating and deleting
DNS zones through Samba's DNS service (which would remove the wait for a samba restart
after deleting a zone), and trusts.
