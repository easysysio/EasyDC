# TODO

The aim is to **replace Windows RSAT for about 90% of daily work**, so a domain needs no
Windows admin machine, and to hear about problems before users do. Rare, risky jobs stay with
`samba-tool`. What earlier releases brought is in `CHANGELOG.md`.

Samba is GPLv3 and EasyDC is MIT. Read its source (`python/samba/netcmd/`) and Microsoft's
MS-ADTS to learn what is written, but do not copy its code. Some of these ideas come from
SAMADCON (AGPL-3.0), Samba Conductor (Apache-2.0), samba-admin-webapp (MIT) and Nelsar Axia
(Apache-2.0): use their docs, not their code or text.

**Order, set on 2026-12-12:** 0.10.0 self-service, 0.11.0 Linux settings on users, 0.12.0
GPO settings, 0.13.0 copy a user, then **1.0.0, the first stable version**, which later work
builds on. Sections for released versions are at the end, for what was tested and what they
left.

## 0.10.0: self-service for domain users

A separate site where people change their own password, contact details and SSH keys. Today
someone whose password has expired is told to change it on a computer in the domain, which a
site with only Linux may not have.

### First: what to find out on LAB

- **A separate, limited bind account**, used only by self-service, with only the rights it
  needs: to write phone, mobile, office and SSH keys, on users in OUs the admin chooses. It
  cannot reset passwords or change groups. Find the fewest rights it needs, including to send
  a password change and to read the password policy that applies to a user, which the lockout
  limits need. If it cannot read that policy, find another safe way before going on. Never
  fall back to EasyDC's main bind account. This limits the damage from a bug, but not from
  someone who takes over EasyDC, because one program holds both accounts. Only a separate
  program would fully protect them, so decide whether that is worth it.
- **Changing a password with the old one.** Delete the old `unicodePwd` and add the new one in
  one request, which makes it a change and not a reset. Check that Samba enforces the history and
  minimum age, and that a wrong old password counts towards the lockout.
- **An expired password, or one that must be changed.** The user cannot sign in to the DC, so
  check that the limited account can send the change with the user's old password, and that
  over LDAP Samba says "expired" only when the password is right. Never rely on Kerberos for
  this: Samba Conductor found that it can say "expired" before checking the password.
- **A new password that has not replicated yet.** Use the same DC to change the password and
  to check it afterwards.

### What LAB showed (Samba 4.19.5, 2026-12-20)

- **The limited account needs only the four field writes.** A password change with the old
  password uses the *Change Password* right, which AD gives to Everyone, so it needs no
  delegation. It was refused a reset (`unicodePwd` without the old one) and `pwdLastSet`.
- **Reading the policy needs nothing extra.** Any signed-in account, the limited one and the user
  included, can read `msDS-ResultantPSO`, that PSO's settings, the domain's policy,
  `badPwdCount`, `lockoutTime`, `msDS-User-Account-Control-Computed` and
  `msDS-UserPasswordExpiryTimeComputed`. Windows lets only admins read PSOs, so do not count on
  this outside Samba.
- **Every account can write its own phone number** with no delegation, through AD's default
  SELF rights on *Personal Information*. Check which of the four fields that covers.
- **Samba enforces the rules on a change.** A reused password (history), one changed too soon
  (minimum age) and one too short all come back as rc 19, `0000052D`, with the reason in the
  text.
- **A wrong old password counts towards the lockout.** Three wrong changes sent by the limited
  account locked the user (rc 19, `00000056` each time). A change with the right old password
  while locked gives `00000775`, and a sign-in gives `data 775`. So anyone who can reach the
  page can lock an account out unless EasyDC stops first.
- **"Must change" is only reported with the right password.** With `pwdLastSet` 0, a sign-in
  with the right password gives `data 773` and a wrong one `data 52e`. The limited account can
  then change it with the old password.
- **"Expired" is also only reported with the right password.** Tested on 2026-12-21 with a
  PSO of one day and one minute, since Samba ignores a maximum age under one day.
  `msDS-User-Account-Control-Computed` shows 8388608 (password expired). A sign-in with the
  right password gives `data 532` on both DCs, and a wrong one `data 52e`. The limited account
  can change it with the old password; a wrong old password gives rc 19 `00000056`, as before.
  After the change the flag clears and the expired old password still signs in, for the hour
  below.
- **The old password keeps working for an hour.** After a change or a reset, Samba accepts the
  old password for LDAP sign-ins for 60 minutes (`old password allowed period`), though not as
  the old password of a new change. Self-service sign-in must not take a successful sign-in to
  mean the password is current. Decide how sessions and the docs handle that hour.
- **The same DC takes the new password at once; another DC about 6 seconds later.** Until
  then, the other DC answers the new password with `data 52e`, a wrong password, and still
  takes the old one, for the hour above. So sign in and change on the same DC. Whether those
  failed tries count towards the lockout on the other DC is not tested: Samba keeps no count
  when there is no lockout limit.

### Decided (2026-12-22)

- **One program.** Self-service is a second listener in EasyDC, not a separate program. Its
  code stays in its own module, with its own state, sessions and cookie, so it could be split
  out later.
- **The hour the old password still works.** For 60 minutes after a password's last change
  (`pwdLastSet`), no SSH key can be added, except in the session that made the change, since
  it typed the new password. Phone, mobile and office can still be changed. The page says
  when keys can be added again.

### The site

- **Its own port, 4000**, serving only self-service pages, so a firewall can let users reach it
  and block EasyDC itself. It can be changed, like `EASYDC_PORT`. Add it to the Docker image,
  `compose.yaml`, the packages and the docs.
- **Its own sign-in.** A separate page, cookie name, sessions table and wrong-password limits,
  so nothing here can open an EasyDC page or pause an EasyDC sign-in. Cookies ignore the port,
  so the names must differ. Sessions are short, hold the account's GUID and never its password,
  and end when the password changes or the account is disabled.
- **Off until an admin turns it on** for a domain. Users need HTTPS (EasyDC's own, or a proxy's),
  and the DC needs `ldaps://`. With several domains, people sign in as `user@domain`.
- **Not for admin accounts.** Refuse both bind accounts, and every account only an EasyDC
  admin may change. Check again on every change, not only at sign-in.
- **Protect people from lockouts.** Anyone who can open the page could lock others out of the
  domain by guessing. Count tries per account, not per name typed (`ann`, `LAB\ann` and
  `ann@lab.test` are one), and include every old password typed in a change. Stop before the
  domain's limit, or the limit of the password policy that applies to the user. Limit tries
  per address too.
- **Say the same thing** for a wrong password, an unknown user and an account that may not use
  it.
- **Check where each change comes from.** Another port on the same host is the same site, so
  `SameSite=Strict` does not stop one site from posting to the other. EasyDC already refuses
  that (`src/origin.rs`): use the same check here.

### What people can do

- **Change their password**, with the current one, and see the rules that apply before they
  type. This works at sign-in too, when the password has expired. Forgotten passwords are left
  out (see *Maybe later*).
- **Edit their phone, mobile and office.** Their name, email, job title, department and manager
  are shown but stay with admins, because apps use some of them to tell who someone is.
- **Add and remove their SSH keys**, with the same checks as the SSH keys tab. This is a separate
  setting, off by default, and needs the schema change. Adding a key asks for the current
  password again, because a key keeps working after a password change. After a password
  change, show the keys, so one nobody knows can be removed.
- **The limited bind account saves the details and keys**, because AD does not let users write
  their own keys. Take the account only from the session, never from the request, and write
  only the fields listed here.
- **Record every change** in the audit log, marked as self-service, with the key's fingerprint
  and never a password.

### Before it ships

- **Tests** that a self-service session opens no EasyDC page and an EasyDC session opens no
  self-service page, that the EasyDC pages are not on port 4000, and that nobody can change
  another account.
- **A security review** of this part, because every domain user can reach it.
- **Test on LAB:** right, wrong, reused and too new passwords; expired, locked and disabled
  accounts; a password policy for one group; an admin account; and a key added here that signs
  in on the Linux client.
- **A docs page**, with the firewall and reverse proxy setup.

## 0.11.0: Linux settings and lockouts

- **Linux settings on a user:** login shell, home folder, UID and GID. SSSD often makes its own
  IDs and ignores these, so say when they apply. Changing a UID can cut people off from their
  files: check for duplicates, and warn with the old and new value. Admins only. Test on LAB,
  with and without SSSD's ID mapping.
- **UIDs and GIDs done properly:** suggest the next free ID, and add a health check for users
  or groups that share one. Duplicates mix up file permissions without any error, above all
  across NFS shares.
- **Show lockouts on every DC.** Each DC keeps its own count of wrong passwords, and the Users
  page reads from one. For a user, show every DC's count, last wrong password and lockout time,
  to help find which DC gets the wrong passwords. A DC that cannot be reached is **unknown**.

## 0.12.0: GPO links, then GPO settings

So that a domain needs no Windows machine with GPMC.

### First: GPO links, and GPOs that do nothing

- **Change a link:** enable or disable it, enforce it, and set the order of an OU's links.
  Today EasyDC only shows whether a link is enabled or enforced.
- **Block inheritance** on an OU, and show where it is on.
- **Find GPOs that do nothing:** no active links, the half with the settings turned off, or
  settings whose client extension is not listed. The last two need the files in SYSVOL.

### Then: edit GPO settings

- **Protect edits.** Refuse to edit a GPO when another DC holds a newer copy, because the edit
  would split it in two. A DC that is behind or down only gets a warning.
- **Back up the GPO before each edit**, in a format `samba-tool gpo restore` accepts, and stop
  if the backup fails. GPO files can hold passwords (`cpassword`), so encrypt backups, let only
  admins see or download them, and limit how many are kept.
- **Start with about ten popular settings**, such as logon scripts, mapped drives and common
  security options.
- **Write them as GPMC does:** the policy files, the version in both `GPT.INI` and the
  directory object, and the client extension lists, or clients silently ignore the change.
- **Never leave an edit half saved.** Check first that every file and the directory object can
  be changed. If a step still fails, undo the earlier ones, and name anything that could not be
  undone. If the settings are saved but the version is not, clients miss the change.
- **Handle hidden and read-only files.** GPMC hides some policy files, such as `scripts.ini`.
  List them, and keep their attributes when saving: a normal overwrite of a hidden file can
  fail with "access denied". Test deleting a GPO with read-only files too.
- **Keep what EasyDC does not edit**, including item-level targeting, which decides who gets a
  setting. It has about 28 types of rules, which can be nested, so keep them exactly as they
  are. Never add a `cpassword`.
- **Test against files made by GPMC**, with every registry value type, including multi-line
  (`REG_MULTI_SZ`).
- **Test every setting on real Windows clients** before it ships.

## 0.13.0: copy a user

- **Create a user from an existing one**, such as a disabled template account. Copy its groups
  (each can be left out), department, company, manager and account options, but nothing
  personal, such as its phone, email, SSH keys or SPNs, and never its password.
- **Check permissions as for any other change.** Adding the groups needs Edit on Groups, and
  only an admin can copy membership of a powerful group, direct or nested. Check the primary
  group too, and do not copy options that grant access, such as delegation. Do not carry over
  *password not required* either.
- **If a group cannot be added**, keep the new user and name the group.

## 1.0.0: the first stable version

After 0.13.0. Later work builds on it.

- **Say what stable means**, in the docs: that every 1.x upgrades from 1.0.0 with its
  database and settings kept, how long a 1.x release gets security fixes, and that what
  changes in a minor release is listed in the changelog.
- **Tested upgrades** from older versions.
- **A security review.**
- **Kerberos for SMB.** GPO creation depends on NTLM today, and more domains turn it off. If
  EasyDC also uses Kerberos for LDAPS, test TLS channel binding, which Samba can require.
- **Ask for the password or 2FA code again** before changing admin accounts or groups, so a
  stolen session is not enough. Make it work for domain sign-ins too, which have no EasyDC
  TOTP, and limit wrong tries.

## 1.1.0: monitoring and alerts

- **Scheduled health checks**, using the checks EasyDC already has.
- **Email and webhook alerts** for failed replication, expiring certificates, clock skew and
  lost FSMO roles.
- **Mail settings** for them: an SMTP server, with TLS and its certificate checked, a sender
  address and a test button. The SMTP password is never shown again.
- **Alert on SYSVOL drift**, by running the 0.8.0 comparison on a schedule.
- **Respect hidden findings.** Do not alert on a finding someone hid. One hidden until it
  changes alerts again when it comes back.
- **A read-only status API for monitoring tools** such as Uptime Kuma, Zabbix or Prometheus:
  each server's health, from the last scheduled check, so a monitoring tool asking every
  minute does not run the checks against the DCs each time. Use API tokens, as in "A write
  API" below, that can only read this. Hidden findings count as they do on the Health page.
  Never include secrets, and give the URL a version, such as `/api/v1/`.
- **Best-effort online/offline for computers and servers.** Active Directory has no live
  presence attribute, so EasyDC cannot read one; it would mean EasyDC itself probing each
  host (ping, or a TCP connect to a port) when a page is opened or on a schedule. Treat it
  as best-effort only: firewalls drop ICMP, an idle or off-site machine may not answer, and
  probing many hosts is slow. The DC pages already do this for DCs over LDAPS/445; this would
  extend it to member computers, beside the last-sign-in time EasyDC already shows, which
  (from `lastLogonTimestamp`) is "seen lately", not "up now". Raised 2026-12-12.
- **DNS on each DC**, with the scheduled checks: ask every DC for the domain's SRV records and
  for an outside name, and keep the answer and how long it took. That gives a graph of each
  DC's DNS response time and an alert when one stops answering. With a blocker as the DCs'
  forwarder (see Maybe later), also ask for a name it should block, to show it is in use and
  up. Raised 2026-12-12.

- **Also send the audit log to the system log** (the journal, or the container's output), never
  with secrets. Admins can forward it to another server, where someone who takes over EasyDC
  cannot erase what was already sent. A tamper-evident log can come later.

## 1.2.0: attribute editor

The most common remaining reason to open ADSI Edit.

- **View first.** Every attribute of any object, searchable, with SIDs, GUIDs, dates and flags
  shown in readable form.
- **Then edit, for admins only, and only attributes on a short list.** Editing is off until an
  admin turns it on. Check each value, and add more attributes when people ask for them. A
  general editor could let someone gain admin rights. Read the schema to refuse system-only
  and computed attributes, handle multi-valued ones, and show the old and new value before
  saving.
- **Never show or write secrets**, such as `unicodePwd` and `supplementalCredentials`, LAPS
  passwords, BitLocker recovery keys and gMSA passwords. Hide them by name, whatever the bind
  account can read.
- **Never put attributes that grant access on the list**, such as `userAccountControl`, SPNs,
  delegation, `sIDHistory` and `adminCount`. They and security descriptors stay read-only here.
- **Record every change** in the audit log, with the old and new value.
- **Do the same for EasyDC's other edits**, such as users, groups, policies and GPO links.
  Today the audit log has no field for them. Never record secrets, and limit the size of long
  values. Change history (1.4.0) needs this to match changes to the audit log.

## Before 1.3.0: test what Samba allows

The next two releases depend on the answers, so find out on LAB before designing them:

- Can a deleted object be brought back over LDAP, and what does it still have: its SID, GUID,
  password, attributes and group memberships?
- Can EasyDC read the replication data of attributes and group members over LDAP?

## 1.3.0: backup and restore of directory objects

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
- **A docs page** on full DC backup with `samba-tool domain backup`. Include a practice restore
  on an isolated network, because a restored DC must never reach the real domain. Say which
  account to use, because a limited one may not be able to save SYSVOL permissions. Check them
  after the restore, with the same care about `sysvolcheck` as in 0.8.0.
- **Test on LAB:** deleted users, groups and OUs, a changed group, a deleted DNS record, and
  a GPO whose files changed.

## 1.4.0: change history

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

## 1.x, not yet ordered: who gets a GPO

- **Show which GPOs should apply** to a user or computer, in what order, and why others do not.
  Use links and their order, enforced links, blocked inheritance, sites, turned-off halves and
  security filtering. Say that this is only a **prediction**, and list what it cannot check,
  such as WMI filters and loopback. A GPO whose result depends on one of those is **unknown**.
- **Security filtering: show it first, then edit it.** This chooses who a GPO applies to.
  Computers usually still need Read access, even for user settings, so warn before that is
  removed. Update the folder's permissions too, and undo the change if one part fails. Test
  with real Windows clients.
- **Copy a GPO, without its links**, after 0.8.0 editing. It needs a new GUID, new folder
  permissions, and its own version numbers and paths. Never copy a saved password
  (`cpassword`): refuse, and name the file. Remove everything if a step fails.

## 1.x, not yet ordered: the Linux side of the domain

Samba AD is mostly chosen by networks with both Windows and Linux, often run by Linux admins.
RSAT serves the Windows side; nothing gives a Linux admin a good view of theirs. Both of these
are read-only. Check the SSSD details on the LAB client first.

- **"Why can't alice sign in to server X?"** One page that checks each likely cause: disabled,
  expired, locked out on any DC, password expired, no UID or SSH key where one is needed, not
  allowed on that server (see Who can sign in where), the server's own join broken, or a clock that is off.
  Say what each answer is based on, and which ones EasyDC cannot see from AD, such as the
  server's own `sssd.conf`.
- **Linux computers:** the distribution and version that joining stores in AD, and whether the
  join looks healthy. SSSD changes the computer's password regularly, so one unchanged for
  months probably has a broken join; check on LAB how often it changes. Show the exact join
  commands for a new server, with the domain's values filled in, an OU chosen, and the access
  line from Who can sign in where.

## 1.x, not yet ordered: who can sign in where

AD has no rule like "these users may use these systems" that both Windows and Linux enforce.
**Log On To** (`userWorkstations`) is a short list of names for Windows clients, and SSSD
ignores it. So each computer is set up once to allow only an access group, and from then on
access is managed from either side.

- **Test it on LAB first**, on the Linux client: an access group, the `sssd.conf` line that
  allows only its members, nested groups, a computer's own group together with its OU's, and
  how long a removal takes to apply.
- **Access groups**, created by EasyDC: one per system (`access-web01`) or per OU of systems
  (`access-linux-prod`). Each computer's line accepts both its own group and its OU's.
- **Both sides, one source.** An **Access** tab on users and groups (the systems they can sign
  in to, and through which group) and on computers and OUs (who can sign in, and from where).
  All of them change the same group membership, read from AD each time, so they never
  disagree, and a change made with RSAT or `samba-tool` shows too. When adding someone to a
  computer, ask whether it is for that computer or its whole OU.
- **Who may change access:** a new **Access** area for delegated staff, the guard on admin
  accounts, and the audit log.
- **Warn when a computer with access groups moves to another OU**: its `sssd.conf` does not
  change with it, and EasyDC cannot see that file.
- **Say what it cannot do**, on the pages and in the docs: computers cache membership (SSSD for
  about 90 minutes by default, Windows until the next sign-in), someone already signed in
  stays signed in, local accounts such as root are not affected, and a computer that was
  never set up lets in whoever it did before. Show how to force a refresh.
- **Windows:** the same groups in a GPO's sign-in rights on the computers' OU, with GPO editing
  from 0.12.0. Needs a Windows client to test.
- **With the sudo rules**, show who can sign in to a system and who is an admin there, in one
  place.
- **Then access for a limited time**, such as "bob on db01 for 4 hours", with the scheduler
  from 1.1.0. If EasyDC is down when it ends, remove it as soon as EasyDC is back, and say
  so on the page.

## Any time: launch and upkeep

- **Launch it.** Post the release on the Samba mailing list, r/sysadmin and r/selfhosted, with
  the screenshots and the one-line Docker install, and let real users shape what comes next.
  Add a few short guides to the website, so people searching for the task find EasyDC, such as
  "Reset an AD password without RSAT" and "Manage Samba AD from a browser".
- **Finish the SYSVOL test on LAB:** checked from WIN10LAB on 2026-12-18. `Get-GPO` and
  `Get-GPOReport` read "EasyDC SYSVOL Test", and `icacls` found that Windows could not read the
  permissions EasyDC 0.6.0 to 0.7.3 wrote (error 58), which **Repair permissions** now fixes.
  A GPO made by the current EasyDC reads fine. Left: repair it on TESTDC2 with the button,
  check it there with `icacls`, run GPMC's **Detect Now** on it, then delete it.
- **Keep a short list of known Samba problems that affect EasyDC features**, with the affected
  versions, what goes wrong, what to do and a source. Add one only after reproducing it, or
  when Samba's code clearly shows the fix. For a distribution's package, say it may be
  affected and the distribution may have fixed it. Never fail the check for one. Start after
  the 0.7.4 tests, perhaps with the permissions new files in a GPO inherit, if reproduced.
  The CI DC from 0.7.6 can reproduce them.

## Maybe later

- **SSO**, if users ask for it.
- **A write API**, if users ask for one, such as creating and disabling users from an HR system
  or a script. Its value over `samba-tool` or LDAP is that a script gets EasyDC's rules
  without the bind password. A token with full rights is as powerful as an admin session and
  lasts much longer, so it needs these from the start:
  - **API tokens** created by an admin, each with its own role or delegated areas, shown once,
    stored as a hash, with an expiry date, and easy to revoke. Show when each was last used.
  - **The same rules as the web pages:** the same access checks, the guard on admin accounts,
    and the audit log, under the token's name.
  - **A limit on calls** per token, and a versioned URL (`/api/v1/`) so upgrades do not break
    scripts.
- **An Ansible collection**, on top of the write API: Linux admins automate with Ansible.
- **Kerberos keytabs for Linux services**: create a service account with its SPN, and download
  a keytab for Nginx, Apache, PostgreSQL or NFS, built by EasyDC with no shell on the DC.
  Admin only, shown once, and logged.
- **Sign in with your own AD account, as an option.** Changes would be made with each person's
  own rights through Kerberos, not the bind account. Look at it with Kerberos for SMB (1.0.0).
  Keep today's way, which lets helpdesk staff work without rights in the domain. Scheduled
  checks would still need a service account, and self-service its own design. If AD groups
  decide what someone may do in EasyDC, name each group by its SID or full DN, never its name
  alone, since anyone who can create a group could make one with the same name. Check often
  that the account is still enabled and still in the group, and end its session when not.
- **Use another DC when the main one is down.** EasyDC already knows the domain's other DCs.
  Check each one's certificate, send the bind password only to DCs of the same domain, and
  show which DC EasyDC is using.
- **Show LAPS passwords and BitLocker recovery keys**, after 1.2.0. The bind account may be
  able to read them all, so this needs its own permission, off by default. Read one only when
  someone asks for it, and record who viewed which, but never the password or key itself.
- **Reset a forgotten password by email**, in self-service, with the mail settings from 1.1.0.
  It would have its own setting, off by default. Settle these first:
  - **Can people read the email?** If their mailbox uses their domain password, they may not be
    able to when they forget it. A separate recovery address would help, but needs its own rules
    for who can set and change it.
  - **Who can change the address?** Whoever can read the email, or change the address in the
    directory, could take over the account. Someone with rights only to change addresses would
    gain the power to reset passwords. Say so next to the setting.
  - **Password rules.** This is a reset, so Samba may skip the password history and minimum age.
    Check on LAB whether its "policy hints" LDAP control makes it apply the history. If not, say
    so next to the setting.

  If it is built:
  - **Who can use it.** Not admin accounts, EasyDC's bind account, or accounts that are disabled,
    expired or may not change their password. Not accounts with no address, or one that another
    account also has. Check again when the link is used.
  - **The request.** Ask for the username, and send the link only to that account's address,
    which people cannot change in self-service. Give the same answer, just as fast, whether or
    not the account exists: send the email in the background, and record why none was sent in
    the audit log. Limit requests per account, per address they come from and in total.
  - **The link.** Random, with only its hash stored, for 15 minutes. A new one cancels the old,
    and it stops working if the password or email address changes. Build it from a site address
    set by an admin, never the request's `Host` header, which an attacker can fake. Keep it out
    of logs, including the audit log, and out of the `Referer` header.
  - **Only a successful reset uses up the link.** Opening it does not, because mail filters open
    links to check them, and neither does a new password the DC refuses. Two tries at the same
    time must not both work.
  - **A second factor**, if self-service has one by then. Ask anyone who has set it up.
  - **A recovery address**, if there is one, must be confirmed first, with a 72-hour wait before
    it gets reset links. Tell the old address when it changes.
  - **After a reset.** Unlock the account, end its self-service sessions, and do not sign the
    user in: they use the new password. Email them about every password or SSH key change in
    self-service, never with a password in it.
  - **Test** used, old, replaced and altered links, a fake `Host` header, and a locked account.
    Review its security, and document the mail setup.
- **Invitation links**, so new users set their own first password. They need the mail settings
  (1.1.0) and the same safe links as a reset. They also need an account that can set that
  password, so they cannot use self-service's limited one as it is.
- **Security keys (WebAuthn)** as a second factor.
- **Full-domain backups with practice restores**, from EasyDC. Creating them needs a helper
  with high rights on a DC, which EasyDC does not need today. Until then, the 1.3.0 docs page
  covers it.
- **A guide to ad blocking with Pi-hole or AdGuard Home.** Clients keep asking the DCs, and
  each DC sends outside names to the blocker (`dns forwarder` in `smb.conf`), so domain names
  never reach it. Not the other way round, which puts the blocker in front of every sign-in.
  The blocker then sees only the DCs as clients, and if it is down, outside names stop
  resolving unless a second forwarder is named, which skips the blocking. Test it on LAB.
  Raised 2026-12-12.
- **A guide to using Kea DHCP with Samba AD DNS**, if users need it (easysysio/EasyDC#3), so DNS
  records stay up to date as devices get their addresses. The Samba wiki only covers ISC DHCP,
  which is no longer maintained. Test it on LAB first. EasyDC itself will not manage DHCP
  servers: Samba has none, and Kea has its own web interface, Stork.

## Not planned

They need DCE/RPC: forcing a sync now (`samba-tool drs replicate`), creating and deleting
DNS zones through Samba's DNS service (which would remove the wait for a samba restart
after deleting a zone), and trusts.

**DNS query counts, a log of every query, and ad blocking inside EasyDC.** Samba's own DNS keeps
no counts or query log that EasyDC could read, only a debug log in a file on each DC. A query
log would be everyone's browsing history inside an admin tool. Blocking would put EasyDC in the
path of every lookup, so an EasyDC restart would stop name resolution for the whole network;
today the domain keeps working when EasyDC is down. Pi-hole or AdGuard Home does both, as the
DCs' forwarder. Raised 2026-12-12.

# Released

Kept for what was tested, and the few items each one left.

## 0.9.x: SSSD on a DC

**Seen on a real two-DC domain on 2026-12-12** (Samba 4.19.5, Ubuntu 24.04): the Linux guide
was followed on both DCs. `realm join` gave the second DC's account a new password at once,
kept only in `/etc/krb5.keytab`, and its `secrets.ldb` stayed at the old key version, 2
against 3. Replication kept working on the tickets the DCs already had, then failed both
ways with 1326. `showrepl` with no `-U` failed against the DC itself; with
`--use-kerberos=off` it worked. The first DC had been joined in 2025-12 and kept working:
its account is still at key version 2, so that join seemingly did not change its password,
and SSSD never renewed it. Why the two joins differed is not known. Put right by one new password on the account on both DCs and in
`secrets.ldb` with `secretsdb_self_join`, then a restart of Samba on the other DC, which held
old tickets and failed with error 31 until then. Samba's join stores the realm in
`secrets.ldb` in lower case.

- **Explain error 1326 on the Replication page.** **Done.**
- **Warn in the Linux guide that its steps are not for a DC.** **Done**, with how to confirm
  and how the DC was put right, in `docs/managing.md`.
- **Maybe:** a health check that reads, on each DC, the key version of its own account on
  every DC, and warns when a DC changed its own password without the change reaching the
  others. EasyDC cannot read `secrets.ldb`, so it cannot see the mismatch itself.

## 0.9.0: sudo rules from the directory

**Decided on 2026-12-05:** sudo's own `sudoRole` schema, read by SSSD, rather than Samba's GPO
sudo rules (`samba-tool gpo manage sudoers`). SSSD reads `sudoRole` objects natively, so a
client joined as in `docs/linux-login.md` needs only `sudo` in SSSD's services and
`sudoers: files sss` in `nsswitch.conf`. SSSD caches the rules, so they keep working while a DC
is down, and nothing is in SYSVOL, so nothing can drift. Samba's GPO sudo rules would need
`samba-gpupdate` on every client and depend on SYSVOL being the same everywhere. Like the SSH
key attribute, the schema change cannot be undone; this is sudo's own standard schema, and the
user already accepted one schema change for SSH keys.

**Tested on LAB on 2026-12-11**, Samba 4.19.5 and the Ubuntu 24.04 client (`testclient`,
SSSD as in `docs/linux-login.md`). The schema files are `src/sudo-attributes.ldif` and
`src/sudo-class.ldif`, made from sudo's `docs/schema.ActiveDirectory` without the
`distinguishedName` and `instanceType` lines, and applied with `ldbmodify` as for SSH keys
(`Modified 10 records`, then `1`). They reached TESTDC2 at once. What was found:

- **SSSD saw no rules at first.** sudo's schema gives `sudoRole` no
  `defaultSecurityDescriptor`, so a rule gets only inherited permissions, and none of them let
  the client's computer account read it: Pre-Windows 2000 Compatible Access may read users and
  groups, not `sudoRole`. Fixed by giving `OU=SUDOers` "Authenticated Users may read",
  inherited (`(A;CI;RPLCLORC;;;AU)`), the same read access users and groups have.
- **Nested groups work:** `%group` for a group the user is in only through another.
- **`!authenticate` works** (`NOPASSWD`), and a rule for another host is left out.
- **A host rule needs the short name too.** `sudoHost: testclient.lab.test` alone did not
  match, because sudo compares with `gethostname()` (`testclient`) unless `fqdn` is set.
  Adding `testclient` made it match.
- **How fast changes arrive, with SSSD's defaults:** a new or edited rule in about 12
  minutes; an edit that removes a rule's users in about 3 (at most 15, the smart refresh). A
  **deleted rule kept working** for 20 minutes and more: the smart refresh asks for changed
  rules and does not see deletions, so it lasts until the full refresh, up to 6 hours.
  `sss_cache -R` on the client removed it at once.
- **`sss_cache -R` does not fetch a new rule** (2026-12-12). It marks the cached rules as
  expired, and SSSD reads again only those that match the user, so with none cached it asks for
  nothing. `sss_cache -E` leaves sudo rules out altogether. `systemctl restart sssd` reads every
  rule again after about 10 seconds, and the new rules were there.
- **A group with a space and capitals works** (2026-12-12): `%domain admins`, as EasyDC writes
  it, and `%Domain Admins`, as another tool might, were both listed for Administrator, and
  their commands ran as root. The client calls the group `domain admins`.
- **A disabled account kept using a rule without a password** from its open session for
  about 21 minutes. SSSD's account check uses its cached copy of the user, up to
  `entry_cache_timeout` (90 minutes). Then sudo said "PAM account management error". To stop
  someone at once: `sss_cache -u <user>` on the servers they use.
- **End dates work with no client setting:** SSSD passes `sudoNotAfter` on and sudo enforces
  it (`sudo_timed` is not needed). Samba only accepts AD's form, `20261210000000.0Z`, and
  refuses the `20261210000000Z` sudo's docs use. `sudo -l` still lists an ended rule, with
  `NOTAFTER=`.
- **DCs down:** with one down, SSSD used the other at once; with both down, the rules stayed
  listed and a rule without a password still ran, account check included. `sss_cache -R`
  with no DC keeps the rules, so it is safe at any time.
- **Client setup on Ubuntu:** `libsss-sudo` must be installed. `nsswitch.conf` already had
  `sudoers: files sss` without it, so sudo printed "unable to load libsss_sudo.so" until it
  was.
- **Not tested:** how long a user taken out of a group keeps a rule (likely the same 90-minute
  user cache as a disabled account), and a Windows DC.

**Built:** the schema guide (`sudo.rs`, the two files), `OU=SUDOers` made with the read
access, the Sudo rules page with add, edit, turn off and delete, the warnings, the audit log, the
docs, and a DC test that CI runs against Samba 4.19, 4.22 and 4.23 with the schema added. Tested
on LAB through the page: a rule for `testclient` written by both names, the warnings, and the
audit log. The user, group and computer panels show the rules that reach them (tested on LAB:
directly, nested through Administrators, and through the primary group, Domain Users). The
health checks below are built as two: who the rules name, and rules that do nothing. **Ubuntu 26.04
as a client, tested on 2026-12-12:** testclient upgraded from 24.04 to 26.04.1 ended up on
`sudo-rs` 0.2.13 (alternatives in auto mode, priority 50 against 40 for `sudo.ws`). A rule from
the directory that worked before the upgrade was then missing from `sudo -l` and refused. After
`update-alternatives --set sudo /usr/bin/sudo.ws` (sudo 1.9.17p2) it applied again, and still did
after a reboot. The docs say so.

What this changes in the plan:

- **The schema, as for SSH keys:** detect `sudoRole`. Without it, the page is a guide with the
  two files for the forest, applied on the schema master with schema updates allowed. Back up
  first: it cannot be undone. Consider adding a `defaultSecurityDescriptor` that lets
  Authenticated Users read to the class file, for domains that do not have the schema yet,
  and test it on LAB26.
- **`OU=SUDOers`, made on first use, gets the read permission above.** Without it no client
  sees any rule. Rules elsewhere are listed too, since SSSD searches the whole domain, with a
  warning when the computers cannot read one.
- **A Sudo rules page:** list, add, edit and delete rules. For each: a name; who (users and
  groups picked from the directory); on which hosts (all, or computers from the domain,
  written as both the short name and the DNS name); which commands (all, or absolute paths,
  with a `!` exclusion shown plainly); run as (root by default); options; order; and valid
  from and until, written as `YYYYMMDDHHMMSS.0Z`. A rule past its end date is shown as ended.
- **Removing a rule says how long it lasts.** Deleting at once leaves it working for up to 6
  hours. Offer to turn it off first by removing its users, which clients see within 15
  minutes, and say to run `sss_cache -R` on the servers to make it immediate. Decide whether
  EasyDC deletes the turned-off rule later by itself.
- **Admins only**, as for SSH keys: a sudo rule is root on the servers it names. Every change
  in the audit log, with what changed.
- **Warn before saving** a rule without a password (`!authenticate`), all commands for a big
  group such as Domain Users, all commands on all hosts, a `!` exclusion (easy to get around:
  say so), or a user or group that does not exist.
- **Say what disabling does not do at once.** Disabling a user, or taking them out of a group,
  stops their sudo rules only when SSSD refreshes the user, up to 90 minutes. Say so where a
  user with sudo rules is disabled, with `sss_cache -u`.
- **Where people look:** a user's panel shows the rules that reach them, directly or through
  groups, and where; a computer's panel the rules for that host; a group's panel the rules that
  name it.
- **Health checks:** a rule giving all commands to a big group, a rule naming a user or group
  that no longer exists, a disabled account that a rule still names, a rule past its end date,
  and a rule the computers cannot read.
- **Docs:** the client steps in `docs/linux-login.md` (`libsss-sudo`, `sudo` in SSSD's
  services, `sudoers: files sss`), with how long a change takes, `sss_cache -R` and
  `sss_cache -u`, and a section in `docs/managing.md`.
- **CI:** the DC tests add the schema to the throwaway DCs, then add, change and remove a rule.
- **Samba's GPO sudo rules** are only shown: SYSVOL drift detection marks the GPOs that hold
  them. EasyDC does not edit them.

## 0.8.0: SYSVOL drift detection

Released on 2026-12-09. GPO links and editing GPO settings moved to the next section, with
**Protect edits**, which needs editing first.

So that an edit cannot quietly reach only some DCs.

### SYSVOL drift detection

Samba does not replicate SYSVOL, so a change made on one DC stays there until the admin's own
sync copies it. EasyDC should show when the DCs disagree. This part is read-only.

**Started:** each DC's SYSVOL is read over SMB, all at once, and every GPO gets a state against
the PDC emulator's copy, from versions and file lists: the SYSVOL column and a per-DC view on
the Group Policy page, the summary line, and the *SYSVOL on every DC* health check. It also
finds folders with no GPO, a wrong stored path, a version in the directory that differs from
`GPT.INI`, the `scripts` folder, and GPOs with sudo rules. LAB found TESTDC2 with no
`Policies` folder at all: its SYSVOL was never copied. **Contents and permissions on request
are done:** a button in a GPO's details reads every file's SHA-256 and every owner and access
list on every DC, tested on LAB with a file changed at the same size and Authenticated Users
taken off `Machine` on TESTDC2 (both found, and both missed by the quick check, as they
should be), and by a DC test on LAB and LAB26. Still to do: the two LAB
tests left below, which do not hold up the release. **The warning
after a change is done:** after a create or delete, the page names the DCs without the change,
from the same comparison.

- **Compare every DC over SMB**, with the PDC emulator as the reference:
  - each GPO's folder is there;
  - the version in `GPT.INI` matches the directory object;
  - the same files, with the same contents (SHA-256, because sync tools change timestamps);
  - the permissions, but not by `samba-tool ntacl sysvolcheck`'s rules alone. On Samba 4.23.6
    it reports a GPO `samba-tool` has just made, because its files inherit their permissions.
    SAMADCON found the same with edited GPOs. Work out the rules from GPOs edited in GPMC;
  - the path stored in the GPO (`gPCFileSysPath`) matches its GUID. Report one that does not,
    and never follow it: reads, edits and deletes all use the path built from the GUID;
  - the `scripts` folder, which holds logon scripts;
  - folders in SYSVOL with no GPO in the directory.
- **Give each GPO a clear state on each DC:** in sync, missing, older, newer, different
  contents, wrong permissions, or unknown. A DC that cannot be reached or read is **unknown**,
  never "in sync".
- **Show it where admins look:** a status column on the Group Policy page, a per-DC view of
  each GPO, and a new SYSVOL check on the Health page.
- **Warn after every change.** After a GPO is created, edited or deleted, name the DCs that
  do not have it yet.
- **Mark sudo rules as urgent.** A rule removed on one DC can still grant access through
  another, so drift in a GPO with sudo rules is shown first.
- **Keep it light.** Pages compare versions and file lists. The full comparison of contents
  runs on request, with a limit on file size and a timeout for each DC.
- **No repair yet.** EasyDC says what differs and where, and the admin's sync fixes it. Add a
  sync only if people ask, because a bad sync can damage policies on every DC.
- **Test on LAB:** a GPO on one DC only, a changed file, an older version, wrong permissions,
  a leftover folder, a DC that is down, a GPO edited in GPMC (not drift once synced), and a
  GPO whose stored path is wrong. **Done on 2026-12-07**, with TESTDC's `Policies` copied to
  TESTDC2 over SMB, owner, group and DACL included: a GPO on one DC only (missing), a newer
  and an older `GPT.INI`, an extra file and a changed size (different), a leftover folder (and
  the warning after deleting a GPO whose folder TESTDC2 still had), and a wrong
  `gPCFileSysPath`. Each was undone, and LAB is in sync. Wrong permissions and a file changed
  at the same size were done the same way once the comparison on request was built. **Left:**
  a DC that is down, which needs Samba stopped on TESTDC2; and GPMC, which needs Windows.

## 0.7.7: certificates, and what 0.7.6 left

Released on 2026-12-05.

The LDAPS health check reads the certificate of one DC, the one in the server's LDAP URL, and
only when EasyDC can already connect. An expired certificate should be named as the reason
wherever it stops something, and every DC EasyDC may use should be checked.

### Certificates

- **Say when a DC's certificate has expired.** With Skip TLS verification off, an expired
  certificate makes the connection fail before the health check runs, so every page of the
  server, Health included, says "this machine does not trust the certificate of {host}, or it
  does not match that name". When the certificate has expired, say that it expired and on
  which date, and how to replace it (`/var/lib/samba/private/tls/`, then restart samba). Do
  the same for a certificate that is not valid yet, which a wrong clock gives. Still try no
  other DC: it is a setting to fix. Reproduce it on the CI DC with an expired certificate.
  **Done**, tested with a local TLS server giving an expired, a not yet valid and an untrusted
  certificate. Samba's own certificate lasts 700 days (LAB, LAB26 and DC1 show it).
  Still to try on LAB26: that Samba makes a new certificate when the old files are moved out.
- **Check every DC's certificate**, not just the one in the server's LDAP URL: since 0.7.6
  EasyDC may use any writable DC when its own does not answer. One line per DC, warning 30
  days before a certificate expires and failing when one has. A DC that cannot be reached is
  named, but does not fail this check: the DC checks report it. **Done**, tested on LAB (both
  DCs read, dates as `openssl` gives them).
- **Read the certificate on the server's own port.** The check always reads port 636,
  whatever the LDAP URL says. Use the URL's port for an `ldaps://` URL. **Done.**
- **Warn before EasyDC's own HTTPS certificate expires.** A generated certificate renews
  itself 30 days before it expires, but an uploaded one only shows its expiry on the Settings
  page. Tell admins on the Overview when it expires within 30 days or has expired, as the
  two-factor notice does. **Done**, seen on the Overview with an uploaded certificate of 10
  days; a generated one is named only when EasyDC failed to renew it.

### DNS

- **A name Samba tombstoned.** When a name's last record is removed through a dynamic update
  or scavenging, Samba keeps the name with `dNSTombstoned=TRUE` and one type 0 record.
  EasyDC's record list skips such names, and adding a record to one adds it beside the
  tombstone without clearing the flag, so the new record is not listed or served. **Done:**
  reproduced on LAB with `nsupdate -g` (`samba-tool dns delete` deletes the whole name
  instead, on 4.19.5). Adding or editing now removes the tombstone and sets the flag to FALSE
  in the same change; a name already damaged is listed as **Not served**. Checked with `dig`
  on both LAB DCs, and a DC test makes the same state for CI.

### Code

- **Split the largest templates.** Users (992 lines) and Settings (592) still do too much in one
  file. **Done:** Users (1165 lines by then) is five files, none over 320 lines: the page, its
  dialogs, the details panel, the panel's tab scripts, and import. Settings is five: the page,
  and the Accounts, HTTPS and Audit log tabs and the certificate dialogs. The pages render the
  same, apart from separate script tags.
- **The last inline styles.** 25 are left; move them into the stylesheet. **Done:** they are
  classes in easydc.css, OU depths included (to 12 levels), and a test keeps style attributes
  out of the templates.
- **Name the group an admin was put in.** The admin guard names the first powerful group it
  finds, so a member of Domain Admins shows as "is in Administrators" (true, through nesting,
  but less clear). Prefer a group the account is directly in. **Done:** a group the account
  is directly in is named first; otherwise the first powerful group it is in through others.
  LAB26 showed the old wording; a DC test now checks it.

## 0.7.6: another DC when one is down, and the small items

Released on 2026-12-03. The tombstoned DNS name and the Code items moved to 0.7.7.

The small items from 0.7.x, and EasyDC keeps working when the server's DC is down. Copy the
database first: remembering the domain's DCs is a database change.

### First: copy the database

- **Copy EasyDC's database before an upgrade changes it.** Copy it safely with SQLite (not
  just the file), only when a change is needed, and stop if that fails. Only EasyDC's account
  may read the copies. Keep a few, and document how to go back. Do this before the next
  database change. **Done:** the database records its version in SQLite's `user_version`,
  copies go to `db-backups/` (the five newest are kept), and a test fails when the tables
  change without a new version. Tried with a database from 0.7.4, which still runs on it
  afterwards.

### Use another DC when the server's DC does not answer

Today each server is one LDAP URL, so when that DC is down every page fails, and domain users
cannot even sign in to EasyDC, just when the admin needs it most.

- **Remember the domain's DCs.** Each time EasyDC connects, save the DNS names of the DCs the
  directory lists, in EasyDC's database, so the list survives a restart.
- **Fall back only when the DC cannot be reached:** refused, no route, name not found, or no
  answer in time. Try the other DCs with the same account, TLS setting and port. **Never** try
  another DC when the sign-in is refused: a wrong password would count against the bind account
  on every DC and could lock it out.
- **Only DCs the directory names**, never DNS SRV records or names from anywhere else, so the
  bind password goes only where the 0.7.5 fix allows.
- **Say so on every page:** "dc1 is not answering, so EasyDC is using dc2." Remember a DC that
  is down for about a minute, so each page does not wait for it, and go back to the server's
  own DC as soon as it answers.
- **Domain users signing in to EasyDC** use the same fallback.
- **Record which DC a change was made on** in the audit log while EasyDC uses another DC.
- **The Health page still fails** the server's own DC when it is down, even when another
  answers.
- **Certificates:** Samba makes its own certificate on each DC, so a machine that trusts one
  DC's certificate may not trust another's. Say this when a fallback fails on its certificate,
  and in the docs. The DC pages that reach other DCs already have the same limit.
- **Test on LAB**, which has two DCs: stop Samba on the server's DC, then load pages, sign in
  as a domain user, make a change, and start Samba again.
- **Done, tested on LAB on 2026-12-03.** With Samba stopped on testdc, every page used testdc2
  and said so, the health check failed the server's DC, and a user created then (and a create
  refused by the password policy) had the audit note. The user replicated to testdc once it was
  back, and EasyDC went back to testdc within the minute. The test found two gaps, both fixed:
  pages that load their data afterwards showed no banner, and the functional level was read
  only from the server's own DC. Not tested: a domain user signing in during a fallback, and a
  DC that is switched off rather than stopped. Unit tests cover the list, the order DCs are
  tried in, forgetting it, the audit note, the health check and a run where no DC answers.

### CI and the release

- **Test against a real Samba DC in CI.** The unit tests use no DC, and LAB and LAB26 run
  only 4.19.5 and 4.23.6. The Anonymous Logon member in 0.7.5 showed how much the version
  matters. Start a throwaway DC with one version, test the changes EasyDC makes to it, then add
  more versions. Include GPO folder permissions, and use the results for the known problems
  in 0.7.x.
  - **Done.** The first run passed on all three versions (4.19.5, 4.22.11, 4.23.6) on
    2026-12-03. `src/dc_tests.rs` has five tests, ignored unless
    `EASYDC_TEST_DC` is set: a user from creation to deletion (with domain sign-in, disabled and
    a new password), a group and its members, a password policy for one user, a DNS record, and
    a GPO with its SYSVOL folder and permissions. All five pass against LAB26. CI's `samba` job
    provisions a DC in a container for Samba 4.19 (Ubuntu 24.04), 4.22 (Debian 13) and 4.23
    (Ubuntu 26.04) and runs them.
  - Later: the DC fallback with two DCs, the SSH key schema, and more of what EasyDC changes.
- **Make the Release workflow reuse the CI checks**, so the two cannot drift apart. **Done:**
  Release calls `ci.yml` as its first job, so a tag runs everything a push does.
- **Check HTTPS in the Docker image.**

### Show each DC's Samba version

**Done.** Tested on LAB (4.19.5 on both DCs) and LAB26 (4.23.6). The warning for different
series is covered by unit tests only, since no lab domain mixes series.

No version is free of problems, and distributions add fixes without changing the version
Samba reports: LAB says `4.19.5-Ubuntu`, without Ubuntu's package revision. So do not recommend
one version, or call a distribution's package out of date because of its number.

- **Show each DC's Samba version** on the Domain Controllers page and in the health check. Ask
  each DC for `vendorVersion` in its rootDSE, by name, or it is not returned. Do not use
  `operatingSystemVersion`, which is not the Samba version. If a DC cannot be reached or gives
  no version, show **unknown**. Check `vendorName` too, so a Windows DC is not taken for Samba.
- **Warn when DCs run different series**, such as 4.19 and 4.23. This is normal during an
  upgrade, so the warning can be hidden. Show different builds of one series, but do not warn:
  their numbers cannot show which one has more fixes. Never count **unknown** as a match.
- **General update advice:** install the distribution's latest Samba updates. Anyone who built
  Samba themselves needs the latest release of a series Samba still supports. Link to Samba's
  security page. EasyDC does not go online to check.

### DNS

**Done**, both tested on LAB: the PTR record added, left alone when one existed, and skipped
without a reverse zone, each checked with `dig` on both DCs; and the records the DCs need
marked in `lab.test`, with an unconfirmed change refused. LAB now has the reverse zone
`7.168.192.in-addr.arpa` from that test.

- **Offer a PTR record** with a new A or AAAA record, when a matching reverse zone exists. Use
  the most specific zone, and never change an existing PTR. If the PTR fails, keep the new
  record and say so.
- **Warn before changing DNS records the DCs need**, such as their own host, SRV and
  `<GUID>._msdcs` records, or a zone's SOA and NS. Today only whole system zones are
  protected. Work out which records they are, not just names starting with `_`, so DKIM,
  DMARC and ACME records stay easy to edit.

## 0.7.5: the bind password, five security checks, and the old password

Released on 2026-12-03.

- **Ask for the bind password again** when a server's address changes, or when its edit would
  stop checking or encrypting the connection: **Skip TLS verification** turned on, or an
  `ldap://` address. Today an EasyDC admin can point a server at another host and keep the
  saved password, and EasyDC then sends it there when it signs in, so a stolen admin session
  becomes the domain's long-lived password. Changing only the name needs no password. Record a
  refusal in the audit log, and test that the saved password is never sent to the new address.
  **Done.**
- **Five more security checks:** accounts without Kerberos pre-authentication, user accounts
  with SPNs (worse on an admin), a krbtgt password older than a year, Guest enabled, and
  Everyone or Anonymous in Pre-Windows 2000 Compatible Access. **Done.** Tested on LAB26
  (4.23.6): a new domain passes all five, and each warns or fails when it should. LAB (4.19.5)
  shows none of them. Samba linked Anonymous Logon as the object under WellKnown Security
  Principals, not as a `CN=S-1-5-7` foreign security principal, so members are matched by SID;
  `samba-tool group listmembers` does not show that member.
- **Say that a reset password still works for a while.** Samba accepts the old password for NTLM
  sign-ins for `old password allowed period` minutes after a change or reset, 60 by default.
  **Done**, in the docs and the reset dialog. Tested on LAB26: after a reset in EasyDC, both the
  old and the new password signed in over NTLM.

## 0.7.4: GPO folder permissions and site links

Released on 2026-12-02. Tested on LAB with Samba 4.19.5-Ubuntu:

- **Permissions:** the folders and `GPT.INI` EasyDC made, and a file added with `smbclient`,
  have no object ACEs. A normal user can read the file but cannot add one.
- **Site links:** a link made with `samba-tool gpo setlink` is shown, and the GPO cannot be
  deleted. After `samba-tool gpo dellink`, the GPO and its folder can be. The missing link in
  0.7.3 was not checked on LAB.

Tested on LAB26, a new domain with Samba 4.23.6 on Ubuntu 26.04:

- **Permissions:** the main folder's permissions are exactly those `samba-tool gpo create`
  sets. `sysvolcheck` accepts EasyDC's GPO, but reports `GPT.INI` in the GPO `samba-tool` made.
- **Deleting:** EasyDC deleted its own GPO and the one `samba-tool` made, with their folders.

Still to test, but not holding up the release:

- **With Windows (WIN10LAB, a Windows 10 client in LAB since 2026-12-18):** edit a GPO in GPMC and check that its new files
  have no object ACEs (`OA` or `OD` in `samba-tool ntacl get --as-sddl`). Then check that a
  Windows client applies the GPO.
- **Changing a GPO's permissions in GPMC.** `Machine`, `User` and `GPT.INI` are protected from
  inheritance, as after `sysvolreset`, but not in a GPO `samba-tool` makes. This is not new in
  0.7.4. A change GPMC makes to the main folder may not reach them: a new editor might not be
  able to update `GPT.INI`, or removed access might stay. If so, let them inherit, although
  `sysvolcheck` will then report the GPO. This needs Windows too.
- **`sysvolcheck` on LAB:** it may report the new GPO, because Samba 4.17, 4.20, 4.21 and 4.22
  expect object ACEs (4.13, 4.15 and 4.23 do not; 4.14, 4.16, 4.18 and 4.19 were not checked).
  Do not run `sysvolreset`: on a version that expects them, it would put them back. On
  2026-12-18 it was run on TESTDC to fix the 0.6 permissions, and Samba 4.19 put the object
  entry back, marked revision 4, which Windows reads: so 4.19 expects them too.
- **Not reproduced with EasyDC:** SAMADCON reports that object ACEs stop GPO creation on a
  Synology Directory Server, and give new files malformed permissions on Samba 4.22.

## 0.7.2: SSH public keys

With the sudo rules (below), one place controls who can log in to Linux servers and what they
can do there. Samba's schema has no attribute for SSH keys, and `samba-tool` has no
command for them.

- **A report** of users with keys, flagging disabled accounts that still have them.
- **Test a key on an account whose password has expired.** Everything else was tested on LAB
  with a real Linux client (see `docs/linux-login.md`).
