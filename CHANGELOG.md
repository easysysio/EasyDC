# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Added
- **Wrong passwords on each DC**, in a user's Password tab: every DC's count, its last wrong password and any lockout, with the DC that got the most recent one marked. DCs do not copy the count to each other, so the Users page, which reads one DC, could show none while another was getting them. A DC that does not answer is shown as unknown. The guide says how to find the computer they come from.

### Fixed
- **Unlock** clears the user's wrong passwords on every DC, and names any DC it could not reach. DCs copy an unlock to each other, but not the count, so an account locked through another DC was locked again there by the next single wrong password.
- **Reset password** clears the wrong passwords on every DC too, not only on the one EasyDC uses. An account that is locked stays locked.

## [0.10.1] - 2026-12-26

### Security
- Self-service always refuses the account EasyDC itself signs in with, as its page says. When that account was entered as `name@domain` and had no user principal name, as Samba's own Administrator has none, EasyDC did not recognise it: it could be chosen as self-service's account if it was not an admin, and could sign in to self-service if it was not an admin or admins were allowed. If EasyDC cannot find its own account, self-service now lets nobody in. Resetting, disabling or deleting that account in EasyDC is refused in that form too.
- Saving a sudo rule keeps its `authenticate` option. It was dropped without a word, so a rule meant to ask for a password stopped asking where sudo's defaults say not to. A rule with both `sudoRunAsUser` and the old `sudoRunAs` keeps only the first when saved, as sudo reads it.
- Self-service reads the address a trusted proxy adds with a port, such as `198.51.100.1:51234`. It skipped it and believed the one before it, which the visitor can make up, so the limit on wrong passwords per address could be avoided.
- The Self-service page lists the rights its account no longer needs, after an OU, *Users* or SSH keys is unticked, and **Take these rights away** removes them. They stayed without a word.

### Fixed
- sudo's own `defaults` entry is shown as the options for every server. It was listed as a rule turned off, and as safe to delete.
- The Sudo tab of a user or group counts the rules that name people by number or netgroup, which EasyDC cannot match, instead of saying that no rule reaches them. A computer's panel counts hosts such as `web*` too.
- Sudo rules made with another tool can be edited: values they already have, such as `!user`, `#uid`, `+netgroup` or `web*`, stay as they are.
- A host whose name has only the letters a to f and digits, such as `db1.fab.ad`, is looked up as a computer in a sudo rule, and no longer taken for an address.
- **Repair permissions** on a GPO can be run again if it stopped half way, and says when a DC did not let EasyDC open the folder instead of counting that DC as done. The SYSVOL check says when it cannot read a folder's permissions.
- Renaming an OU in EasyDC no longer shuts its users out of self-service, and moving self-service's account no longer stops it. When an OU was renamed with another tool, the Self-service page says so.
- Someone paused in self-service after wrong passwords can sign in at once when the help desk resets their password or unlocks them in EasyDC. A reset now also clears the DC's own count of wrong passwords, unless the account is locked.

## [0.10.0] - 2026-12-22

### Added
- **Self-service**: a site of its own, on port 4000, where domain users change their own password, including one that has expired or must be changed, which a domain with only Linux had no way to do. It shows the rules of the password policy that applies to them first. They can also change their phone, mobile and office, and, where the admin allows it, add and remove their SSH keys, asked for their password again. No key can be added in the hour after a password change made elsewhere, while the old password still works, so whoever knew it cannot leave a key behind. An admin turns it on for each domain on the new *Self-service* page, with a limited account of its own and the OUs whose users may use it, or the built-in Users container; one button gives that account only what it needs. The accounts EasyDC and self-service sign in with cannot use it, and neither can admin accounts, unless you allow them, for their password and details but never SSH keys. EasyDC's sign-in page links to it once it is on. It has its own sign-in, sessions and cookie, so it opens no EasyDC page, and EasyDC's pages are not on its port. It stops before anyone's wrong guesses could lock an account out, by the DC's own count and its own, and says the same thing for a wrong password, an unknown name, a locked account and an account that may not use it. Every change is in the audit log. It answers only over HTTPS. Behind a reverse proxy, set `EASYDC_TRUSTED_PROXIES` to the proxy's address, so that wrong passwords are counted for each person and not for the proxy. Set `EASYDC_SELF_SERVICE_PORT` to use another port, or `off`.

### Changed
- SonarCloud's coverage counts the tests against a real Samba DC as well as the unit tests, since much of EasyDC only runs against a DC. The DC in CI also has EasyDC's schema for SSH keys, so self-service's keys are tested on Samba 4.19, 4.22 and 4.23.

## [0.9.5] - 2026-12-22

### Changed
- A release no longer runs all of CI a second time. CI already ran on the push of the tagged commit to main, so the release checks that it passed, waiting for it if it is still running, and then builds. A release takes about half as long.

### Fixed
- On a user's details panel, the *Job Title* label points at its field again. Since 0.9.3 it shared an id with the panel's heading, so a click on it did not reach the field and a screen reader did not name the field.
- The details panels' headings and the Sites page's edit dialogs have text before the page fills in the name, and the table of areas in an account's permissions has headers a screen reader reads. The page scripts reject a failed request with an `Error`. The copy of the database before an upgrade and the deletion of old audit files no longer hold up the server while they touch the disk. These were SonarCloud's findings.

## [0.9.4] - 2026-12-20

### Added
- The Replication page and the *Replication partners* health check explain two more errors. Error 2: the partner could not be found by name, because the DC's DNS servers are not the domain's DCs, as on a Proxmox container whose DNS setting points elsewhere. Error 64: the connection was dropped, as when Samba restarts on the partner, which clears on the next attempt. The guide says how to check and fix each.

## [0.9.3] - 2026-12-20

### Fixed
- Every form field has a label tied to it, so a screen reader names it and a click on the label puts the cursor in the field. Search boxes, "select all" and row checkboxes, and the file pickers for an HTTPS certificate got a label that is read aloud but not shown, and two fields on the Password policy page that had none at all are now named. The sign-in, first-run and two-factor pages no longer move the cursor on their own (`autofocus`), and the page scripts use `Number.parseInt` and `Number.isNaN`. These were SonarCloud's findings.

### Security
- The release and CI workflows run each GitHub Action from a fixed commit, not a version tag that its owner could move, so a hijacked action cannot get into a release. Dependabot proposes the updates once a month, in one pull request.

## [0.9.2] - 2026-12-18

### Added
- The Replication page and the *Replication partners* health check explain error 1326: the sign-in was refused, because one of the two DCs has a machine password that no longer matches its own copy. That is what happens when SSSD, `realm join` or `adcli` is run on a DC. The guide says how to confirm it, and how a DC was put right.
- Group Policy finds GPO folders whose permissions Windows cannot read, and repairs them. EasyDC 0.6.0 to 0.7.3 put the "Apply group policy" entry, an object entry, in an access list marked revision 2, which Windows refuses: `icacls`, `Get-Acl` and GPMC's **Detect Now** failed with error 58, although clients still applied the GPO. The SYSVOL check now names the DCs where a GPO's folder has such a list, the comparison of contents and permissions lists every file and folder affected, and the *SYSVOL on every DC* health check warns. **Repair permissions** on the GPO rewrites them on every DC that holds the folder, with the same entries, and checks that each DC kept them. Found with a Windows 10 client on LAB.

### Documentation
- The guide says which Windows admin tools work with Samba: GPMC, Active Directory Users and Computers, DNS Manager and the `GroupPolicy` PowerShell commands do, and the `ActiveDirectory` PowerShell module does not, because Samba has no Active Directory Web Services.
- The guide's `sudo-rs` warning for Ubuntu 25.10 and later is now tested: an upgrade from 24.04 switches an existing server to `sudo-rs`, which refuses every rule from the directory, and switching back to the classic sudo with `update-alternatives` brings them back and lasts through a reboot.
- "Signing in to Linux" now warns, at the top, that its steps are for member servers only. On a Samba DC they give the DC's account a password Samba does not know, and replication stops.

## [0.9.1] - 2026-12-12

### Fixed
- On the Sudo rules page, **Save anyway** asked again and again when a rule had two warnings or more, and never saved it. A browser sends the line breaks between the warnings back as CRLF, so they never matched the ones on the page. A rule with one warning saved as it should.

## [0.9.0] - 2026-12-12

### Added
- A **Sudo rules** page keeps sudo rules in the directory, in sudo's own `sudoRole` form, which SSSD reads on Linux servers. Without sudo's schema, the page is a guide with the two schema files made for your forest. An admin can add, change, turn off and delete rules: who (users and groups, nested groups included), on which servers, which commands, as whom, without a password or not, and when. A computer from the domain is written by its short and its DNS name, because sudo compares the short one. Before saving, EasyDC asks you to make sure of a rule with no password, every command for a big group or on every server, a command left out with `!`, or a name the domain does not have. Rules go in `OU=SUDOers`, made with the read access SSSD needs, since sudo's schema gives its rules none, and a rule elsewhere that servers cannot read is marked. A deleted rule lasts on servers until SSSD reads every rule again, up to 6 hours, so a rule can be turned off first, which servers see within 15 minutes. Every change is in the audit log. "Signing in to Linux" has the steps for a server, tested on Ubuntu 24.04.
- The user, group and computer panels show the sudo rules that reach them, and how: a user's **Sudo** tab counts nested groups and the primary group, a group's panel includes the groups it is in, and a computer's panel takes rules for ALL. A disabled user with rules is told how long servers may still let them use them.
- Two health checks for sudo rules. *Who sudo rules name* warns about a rule that gives every command to `ALL`, Domain Users, Domain Computers or a group with 50 members or more, and one that names a disabled account or a user or group that is not in the directory. *Sudo rules that do nothing* warns about a rule that has ended or that servers may not read.

### Fixed
- The *krbtgt password age* check said to change the password twice, which is the Windows way. Samba keeps no previous krbtgt key, so once is enough, and a second change only stops tickets again. The check now gives Samba's steps: on the PDC emulator, check replication, run Samba's `chgkrbtgtpass` script, and replicate to the other DCs. The Health check guide explains them, and what stops working for a moment.

## [0.8.0] - 2026-12-09

### Added
- The Group Policy page compares SYSVOL on every DC with the PDC emulator's. Samba does not replicate SYSVOL, so a GPO changed on one DC is not on the others until your own sync copies it, and clients that ask those DCs get other settings, or none. A new SYSVOL column says whether each GPO is in sync, missing, older, newer or different, or unknown when a DC cannot be read. Opening a GPO shows each DC's copy and what differs. The page also names folders with no GPO, a DC whose SYSVOL was never copied, a `scripts` folder that differs, a version in the directory that differs from `GPT.INI`, and a stored folder path that does not match the GPO. GPOs with sudo rules are marked, and listed first when they differ. A new health check, *SYSVOL on every DC*, reports the same. This only reads: your sync fixes what it finds.
- After you create or delete a GPO, the Group Policy page names the DCs that do not have the change yet.
- A GPO's details can compare its contents and permissions on every DC, on request: each file by SHA-256, which finds a file changed without changing its size, and the owner and access list of every file and folder, with who has which rights on one DC and not another. Files over 16 MB are compared by size only.

### Security
- Updated `serde_json` to 1.0.157 for RUSTSEC-2026-0649 and RUSTSEC-2026-0650.

## [0.7.7] - 2026-12-05

### Fixed
- A record added to a name Samba had marked deleted was never served. When a client removes a name's last record through a dynamic update, or scavenging does, Samba keeps the name marked deleted. EasyDC added the new record beside that mark, so the record was not listed and DNS did not answer for it. Adding or editing a record now brings the name back, as Samba's own updates do. A name left that way by an earlier version is listed with **Not served**, and adding or editing one of its records brings it back.
- When only an admin may change an account, EasyDC now names the powerful group the account is directly in. A member of Domain Admins could show as "is in Administrators", which is true through Domain Admins but less clear.

### Changed
- When EasyDC refuses a DC's certificate because it has expired, every page of that server says so, with the date and how to get a new one. Before, it said the certificate was not trusted or did not match the name. A certificate that is not valid yet is named too, since a wrong clock is the likely cause. The Health page's LDAPS check shows when the certificate is valid from and to, and fails for one that is not valid yet.
- Each server's Overview tells admins, from 30 days before, that EasyDC's own HTTPS certificate is about to expire, when it is one you uploaded, or when it has. It also says when EasyDC could not renew a certificate it made itself.
- The LDAPS check reads the certificate of every DC, not only the one in the server's LDAP URL, since EasyDC may use any of them when its own does not answer. It reads them on the port of an `ldaps://` URL, rather than always on 636. A DC that cannot be reached is listed, but does not change the result.

## [0.7.6] - 2026-12-03

### Added
- When the DC in a server's LDAP URL cannot be reached, EasyDC uses another of the domain's writable DCs, with the same bind account, TLS setting and port, and every page of that server says so. EasyDC remembers the DCs as the directory lists them, forgets them when the LDAP URL changes, and tries the server's own DC again every minute. Domain accounts can still sign in to EasyDC. While another DC is in use, the audit log says which one, and a new health check, *The server's domain controller*, fails. A wrong bind password, an untrusted certificate or a wrong port is still an error, and no other DC is tried, so a wrong password cannot lock the bind account out on every DC.
- Before a new version changes EasyDC's database, it copies it into `db-backups/` next to it, readable only by EasyDC's user, and keeps the five newest copies. If the copy fails, EasyDC stops without changing the database and says why. The installation guide explains how to go back to an earlier version with a copy. The database now records the version of its tables, so a copy is made only when they change.
- Adding an A or AAAA record offers its PTR record too, in the most specific reverse zone for the address. An address that already has a PTR record keeps it, and if the PTR record fails, the new record stays and the page says why.
- DNS records the DCs need are marked **DC** with the reason: their own addresses, SRV records that point at them, their `<GUID>._msdcs` aliases, `gc._msdcs`, the DNS partition names, the domain's name with a DC's address, and the zone's NS records. Changing or deleting one asks again first. DKIM, DMARC and ACME records stay ordinary records.
- The Domain Controllers page shows the Samba version each DC reports, and a new health check, *Samba versions*, warns when the DCs run different release series, such as 4.19 and 4.23. That is normal while you upgrade them one at a time, so the warning can be hidden until it changes. Different builds of one series are shown but never warned about, and a DC that gives no version, such as a Windows DC, shows as unknown. EasyDC reads the versions without signing in, and does not go online to check them.

### Changed
- CI runs EasyDC's changes against real Samba DCs, 4.19, 4.22 and 4.23, and a release runs all of CI before it builds anything.

### Upgrade notes
- The first start of this version copies EasyDC's database into `db-backups/` next to it, because remembering the domain's DCs changes the database. To go back to 0.7.5, use that copy: the installation guide explains how.

## [0.7.5] - 2026-12-03

### Security
- Changing a server's LDAP URL, or turning on **Skip TLS verification**, now needs the bind password typed again. Before, an EasyDC admin could point a server at another host and keep the stored password, and EasyDC would send it there when it signed in. Someone who took over an admin's session could have used this to get the domain account's password. A refused edit is in the audit log as a failed `server.update`, and changing only the name or the Bind DN still keeps the stored password.

### Added
- Five more security checks on the Health page: accounts that do not need Kerberos pre-authentication, user accounts with SPNs, a krbtgt password unchanged for over a year, an enabled Guest account, and Everyone or Anonymous Logon in Pre-Windows 2000 Compatible Access. The first two fail when one of the accounts is an admin, and warn otherwise.
- The Reset Password dialog and the docs say that Samba still accepts the old password for NTLM sign-ins for an hour by default (`old password allowed period`), and what to do when someone else knows it.

## [0.7.4] - 2026-12-01

### Fixed
- EasyDC now finds GPO links on sites. They are on the GPO's Links page, and a GPO linked to a site cannot be deleted. Before, EasyDC only looked in the domain, so a GPO a site still used could be deleted. If EasyDC cannot check for links, it does not delete the GPO.
- A new GPO's folder gets the permissions Samba 4.23 sets. Before, it also got directory-only entries, which mean nothing on files. SAMADCON, another Samba tool, reports that these stop GPO creation on a Synology Directory Server, and give files added later malformed permissions on Samba 4.22. Deny entries are now kept.

### Upgrade notes
- Existing GPOs keep their folder permissions. On Samba versions that expect the directory-only entries, such as 4.17, 4.20, 4.21 and 4.22, `samba-tool ntacl sysvolcheck` may report GPOs created with this version. Running `sysvolreset` there would put them back.
- To remove a GPO's link to a site, use GPMC, or `samba-tool gpo dellink` on a DC. EasyDC cannot change these links yet.

## [0.7.3] - 2026-12-01

### Security
- EasyDC refuses changes sent by another site, including another port on the same host or another name in the same domain. Before, a web app there could have made changes as whoever was signed in to EasyDC in the same browser. If someone's sign-in was used, the attempt is in the audit log as `access.refused`.

### Changed
- The health check no longer warns when passwords never expire, in the domain policy or on an account, because NIST advises against making people change passwords on a schedule. The policy's maximum age is still shown, and the **Passwords that never expire** report still lists the accounts. Weak policies and accounts that need no password are still reported.

### Upgrade notes
- A password finding hidden **until it changes** may show again once, if passwords that never expire were part of it. Hide it again if you still accept it. One hidden with **Always** stays hidden, so if you hid *Account password flags* that way because of passwords that never expire, show it again: otherwise it also hides accounts that need no password.
- If people reach EasyDC through a reverse proxy over plain HTTP, or with an old browser, the proxy must pass on the address and port in their browser. In Nginx, use `proxy_set_header Host $http_host;`. Otherwise signing in and saving are refused. Current browsers over HTTPS need no change.

## [0.7.2] - 2026-12-01

### Added
- SSH public keys on a user, for SSSD. The user's details have an **SSH keys** tab to add and remove keys; each is checked first (no private keys, no weak RSA or DSA keys, no options in front) and shown with its fingerprint. Admins only, and recorded in the audit log. The first time, the tab guides you through adding the standard `sshPublicKey` attribute to the schema, with two files made for your domain, to apply one after the other.
- **Instructions for signing in to Linux with a domain account** are on the website: [Signing in to Linux](https://easydc.easysys.io/linux-login/). They take a server from the domain join and the SSSD and `sshd` settings to a working key login, and say what to do when it does not work. They were tested on Ubuntu 24.04 against a Samba domain: a key added in EasyDC signs in, and a removed key, a disabled account and a locked account are refused.

### Upgrade notes
- Nothing changes until you use SSH keys. The schema change they need is made by you, on the schema master, and **it cannot be undone**: it reaches every DC in the forest. Take a snapshot of every DC first. The SSH keys tab and the guide above explain how.

## [0.7.1] - 2026-11-25

### Added
- Hide a health check finding you have accepted. Hide it until it changes (say, another account shows up in it), or always. It leaves the counts and the Overview, and the **Hidden** filter brings it back. Admins only, and recorded in the audit log.
- The Overview tells admins when EasyDC admin accounts sign in without two-factor and it is not required, and links to the Two-factor settings.

### Changed
- The guide to raising the functional level says the schema upgrade needs `patch`, what to do when Samba answers "we are not master", and marks the raise **Not yet** while a DC is still below the chosen level.

## [0.7.0] - 2026-11-24

### Security
- Only an admin can change the domain's admin accounts and groups, or anyone in them. Before, Edit on Users or Groups was enough to reset a domain admin's password or join Domain Admins. Their buttons are greyed out for others.
- After five wrong passwords for one name, sign-in pauses for a minute, then longer. A burst of sign-ins no longer slows EasyDC for everyone.
- Pages can no longer be shown inside another site's frame.

### Changed
- New look: a sidebar with the current server always in view, a domain Overview, search with Ctrl-K or ⌘K, light and dark mode, and details in a side panel for users, groups, computers, OUs, GPOs and DNS records.
- Pages load faster: EasyDC reuses its connection to the DC between pages, and keeps the functional level for ten minutes.

### Upgrade notes
- People with Edit on Users or Groups, but not admin, can no longer change domain admin accounts or the admin groups. Make them EasyDC admins if they need to.

## [0.6.0] - 2026-11-23

### Added
- HTTPS on port 3000, with a self-signed certificate from the first start or your own from Settings. Plain HTTP on the same port redirects to it.
- Two-factor sign-in for local accounts with an authenticator app, with recovery codes. Admins can reset it for others and require it for local admins.
- Reports, with CSV export: inactive accounts, expiring and never-expiring passwords, locked, disabled or expired accounts, privileged group members including nested ones, and empty groups.
- SPNs page: view, add and remove service principal names on users and computers, with duplicates flagged.
- A guide to raising the domain and forest functional level on the Domain Controllers page, with the exact commands each level still needs.
- The functional level (2008 R2, 2012, 2016) shows on the Dashboard, the server page and each DC.
- Audit log retention in Settings, with rotation of old days to compressed files. By default the log is still kept forever.

### Changed
- Settings is split into tabs. Your own password and two-factor sign-in moved to the menu under your name in the top bar.
- Creating a GPO now also creates its SYSVOL folder, and deleting one removes the folder. Default and linked GPOs cannot be deleted.

### Upgrade notes
- A reverse proxy must send `X-Forwarded-Proto`, or set `EASYDC_TLS=off`; otherwise it gets the redirect to HTTPS.
- Creating a GPO now needs TCP port 445 from EasyDC to the PDC emulator. Samba does not replicate SYSVOL, so other DCs need your own sync.

## [0.5.1] - 2026-11-22

### Added
- Docker image for x86_64 and arm64, `easysysio/easydc` on Docker Hub, published with each release, and a `compose.yaml` pinned to the release attached to it (#2).

## [0.5.0] - 2026-11-22

### Added
- Permissions for EasyDC accounts: View or Edit for each area (users, groups, computers, DNS, GPOs, OUs, password policies, sites), and admins who can change everything. What an account may not change is greyed out. Existing accounts become admins.
- Domain accounts: domain users can sign in to EasyDC with their domain password. At least one local admin always remains.
- Computers page by OU: browse computers by OU, and move, enable or disable many at once.
- A user's groups in the Edit dialog: see them, add and remove.
- Password settings per user: when the password was last set and expires, must change at next sign-in, cannot change password, and password never expires.
- CSV export and import of users, with a check before anything is created.
- Sites and subnets page: sites, subnets and site links, and moving a DC to another site.
- Domain Controllers page: see and move FSMO roles, and remove a DC that is gone for good.
- Delegation: give a group a common task in an OU, such as resetting passwords or managing users.

### Fixed
- A domain controller's computer account can no longer be disabled, moved or deleted from EasyDC.
- Reset password refuses the account EasyDC signs in to the DC with, which would lock EasyDC out.

### Security
- sqlx 0.9 with SQLite 3.54, which fixes RUSTSEC-2026-0459. `url` updated for RUSTSEC-2026-0592.

## [0.4.5] - 2026-11-21

### Added
- Saving a server signs in to it once and shows whether that worked.
- Users: *Must change password* and *Password expired* badges, and a filter for them.
- The Audit Log searches and pages through the whole log, with a *Failures only* switch.

### Fixed
- A DC that is down or slow no longer leaves pages loading forever, and connection, sign-in and permission errors are in plain words.
- Big bulk actions go 100 users at a time with a progress bar, so a reverse proxy no longer cuts them off. Adding 2,000 users to a group takes 15 seconds instead of 3 minutes.
- Awkward names work: two John Smiths, OU names such as `semi;colon`, spaces around names, and characters Samba refuses.
- A user whose lockout has run out is no longer shown as Locked.
- Replication: a newly joined DC is no longer shown as healthy or failing while it settles, and partner errors are in words.
- Smaller fixes on the Computers, GPO and DNS pages and the server cards.

## [0.4.4] - 2026-11-20

### Added
- Every list (users, groups, members, computers, DNS zones and records, GPOs, OUs, audit log) shows a page at a time, with 25, 50, 100 or 250 rows per page. The search still covers the whole list, and after an action you are back on the same page.
- Users: after ticking a whole page, **Select all** picks every user that matches the search and filter.

### Changed
- The Users page is much lighter for large domains: 2,000 users went from 25 MB to 4.4 MB, and pages are sent compressed (about 110 KB).
- Computers, groups, group members, GPOs, GPO links and OUs use one delete dialog per page instead of one per row, and Groups one Edit dialog.

## [0.4.3] - 2026-11-20

### Added
- Users: select several users to enable, disable, move to an OU, or add to a group at once.
- Users: Move, in each user's new ⋯ menu, to move them to another OU or container.
- Groups: browse by OU or container, as on the Users page, and create a group in the OU you are looking at.

### Changed
- EasyDC refuses to disable, delete or move the account it signs in to the DC with, since that would lock it out.

### Fixed
- The Users page no longer runs wider than the window since the OU tree was added. Less-used actions moved to a ⋯ menu, the email shows under the display name, and the Users and Groups pages use the full window width.
- Creating, renaming, deleting or moving on the OUs page reported nothing when it failed. The reason is shown now.
- Move Object on the OUs page failed for names with a comma, and for a computer given without its `$`, as the form suggests.

## [0.4.2] - 2026-11-20

### Added
- Users: browse by OU or container, with or without the OUs below, and create a user in the OU you are looking at.
- Users: filter by status (enabled, disabled, locked, expired), and search by name, description or email.
- Users: Description, in the Add and Edit dialogs and as a column in the list.
- A search box on every list: groups and their members, computers, DNS zones and records, GPOs and OUs. Inside a DNS zone you can also show a single record type.

### Fixed
- The OU list put an OU whose name contains a comma at the wrong depth.

## [0.4.1] - 2026-11-18

### Security
- Dropped `chrono` and `chrono-tz`, which are unmaintained (RUSTSEC-2026-0543, -0555, -0559). They came with template features EasyDC does not use.

## [0.4.0] - 2026-11-16

### Added
- Replication page: for each DC, where each partition comes from, the last successful sync, and errors in words. The health check now uses it on every DC.
- Password policies for groups and users (PSOs): create, edit, apply, and check which one governs a user. Needs domain level 2008 or higher.
- Groups: change scope and type, and nest groups, following Windows' rules. The members page shows each member's kind and the groups this group belongs to.
- Users: expiry date, job title, department, office, phone, mobile and manager.

### Fixed
- Names with a comma or another special character, such as `Doe, John`, failed or were stored wrongly for users, groups, OUs and DNS records.
- Failed user and group actions only appeared in the audit log. They show on the page now.
- A password refused by the policy was reported as "requires LDAPS".
- Creating a user with a refused password left a disabled account behind.
- Saving a group with no description failed.
- Built-in groups such as Administrators showed type "Other".

## [0.3.6] - 2026-11-14

### Added
- DNS records can be edited in place: value and TTL, saved in one step.
- SRV records can be created.

### Fixed
- MX priorities were stored byte-swapped, so DNS served priority 10 as 2560. Existing MX records made with EasyDC show their real (wrong) priority now; edit them to fix it.
- SRV records showed wrong numbers, for example `0 25600 34049` instead of `0 100 389`.
- A TXT value longer than 255 bytes was stored corrupted. It is split into several strings now.
- Deleting the last record of a name left an empty entry for that name in the directory. The name is removed with its last record now.
- Hostnames in CNAME, NS, PTR, MX and SRV records are checked. An invalid one, such as `a..example.com`, used to be stored as a corrupt record.

### Security
- Updated `rustix` to clear RUSTSEC-2026-0486.
- A new SQLite advisory (RUSTSEC-2026-0459) needs a crafted file planted next to the database, in a folder only the `easydc` user can write, so it does not affect EasyDC. It is ignored until sqlx ships the fixed SQLite.

## [0.3.5] - 2026-11-07

### Security
- Sessions now end after 8 hours without activity, and 24 hours after sign-in. They used to last until you logged out.
- Behind an HTTPS reverse proxy that sends `X-Forwarded-Proto`, the session cookie is marked `Secure`.

## [0.3.4] - 2026-10-29

### Changed
- Bootstrap and its icons are built into the binary instead of loaded from a CDN, so EasyDC works on networks with no internet access.

## [0.3.3] - 2026-10-28

### Fixed
- `easydc` ignored everything after `--port`, so a mistyped option there was never reported. Every argument is checked now.

## [0.3.2] - 2026-10-16

### Security
- Upgraded dependencies to clear every `cargo audit` advisory (8 vulnerabilities, 4 warnings), most of them from sqlx 0.7's unused TLS and MySQL code. sqlx is now 0.8 with SQLite support only.

### Changed
- The documentation site counts visits with Google Analytics, only for visitors who accept the cookie banner. EasyDC itself is unchanged and sends nothing anywhere.

## [0.3.1] - 2026-09-30

### Fixed
- **Enabling or disabling an account no longer resets its other settings.** The Users and Computers pages overwrote the account's whole flag value, silently clearing options such as *password never expires* — and disabling a domain controller from the Computers page would have broken it.

### Added
- **Fixes in the health check.** Stale computers, disabled accounts left in admin groups, accounts that need no password, and the machine account quota can now be fixed from the report. Each fix shows a preview first and is recorded in the audit log.
- **Automatic move from a manual install.** Installing the package takes over an existing hand-made EasyDC service, keeping its database and port. Nothing is deleted.
- **`easydc --version`** prints the installed version.

## [0.3.0] - 2026-09-24

### Added
- **Packages for Debian and Red Hat** — `.deb` and `.rpm` for x86_64 and arm64, installable from `repo.easysys.io`. The binary is statically linked, so it runs on any distribution. The service runs as its own `easydc` user, with its database in `/var/lib/easydc`. Moving from a manual install? Follow [the install guide](https://github.com/easysysio/EasyDC/blob/main/docs/install.md#moving-from-a-manual-install), or install 0.3.1, which does it for you.
- **Password policy page** for the domain's length, complexity, expiry, lockout and machine account quota settings, and a health check that flags a policy weaker than Samba's defaults.

### Fixed
- **Security:** a crafted name in a URL could make a delete act on the wrong object — including the domain's own DNS zone. Two admins removing each other at once could leave none and reopen setup; admin usernames could inject script into the Settings page; and changing a password did not end sessions from before 0.2.0.
- The privileged-group health check now follows nested groups.

## [0.2.3] - 2026-09-23

### Added
- **DNS zone creation and deletion** on the DNS page
  - **Add a zone** writes a primary, AD-integrated zone with secure dynamic update: the `dnsZone` object with its seven `dNSProperty` values, plus an apex node carrying SOA and NS. The SOA names this DC as primary server and `hostmaster.<domain>` as responsible party, and an NS record is written for **every** domain controller — they all replicate and serve the zone, so a single-NS zone would be inconsistent with every zone Samba creates
  - A zone created this way is served by the connected DC **immediately, with no restart**, and by the other DCs within seconds as replication reaches them — both measured against a live two-DC Samba domain
  - **Reverse zone** mode takes a network (`192.168.10` or `192.168.10.0/24`) and derives `10.168.192.in-addr.arpa`, previewed in the form as you type
  - Deleting a zone removes every node in it, leaf-first, behind a confirmation that requires typing the zone name. The tree-delete control is deliberately not used, so nothing outside the zone can be removed
  - The domain's own zone cannot be deleted — the button is withheld and the request refused, since it holds the SRV records members use to find a DC
  - Both actions are audited (`dns.zone_create`, `dns.zone_delete`)
  - The byte layouts are synthesised rather than copied from a neighbouring zone, so a zone with aging switched on cannot pass that setting to every zone created afterwards. Unit tests assert the SOA and property bytes against records a real Samba DC produced

### Changed
- **`--port` flag and `EASYDC_PORT`** to choose the listening port, so more than one instance can run at a time; the flag takes precedence over the environment variable, and `--help` lists the options

### Fixed
- Startup errors no longer panic. A port already in use, or one the process may not bind, now prints what happened and what to do and exits with status 1; a bad argument exits with 2. Previously a taken port surfaced as a Rust panic with a backtrace hint
- The DNS zone list rendered as a blank page when a template variable was set on one code path but not the other; both now go through the same renderer, and the template degrades to hiding delete buttons rather than failing

### Known limitation
- Deleting a zone does not take effect in Samba's running DNS server, which keeps answering authoritatively (NXDOMAIN) for the removed zone until `samba` is restarted on each DC. The confirmation and the docs say so. Zone *creation* is picked up live

## [0.2.2] - 2026-09-22

### Added
- **Settings** (`/settings`, linked from every page) for EasyDC's own sign-in accounts
  - **Change your password** — requires the current one, and signs out the account's other sessions so a changed password actually ends access elsewhere
  - **Administrator accounts** — add and remove the logins that administer EasyDC, so each person signs in as themselves and the audit log names who made a change. Removing one drops their sessions immediately
  - Refuses the two changes that would lock everyone out: deleting the account you are signed in as, and deleting the last administrator
  - Both successes and rejected attempts are written to the audit log (`settings.password_change`, `settings.admin_create`, `settings.admin_delete`)

## [0.2.1] - 2026-08-18

### Added
- **Domain health check** — a read-only diagnostics page (`/servers/:id/health`) that runs 13 checks against a DC and reports pass/warn/fail with an explanation and a remediation hint for each. Everything runs over the existing LDAP connection: no host access, no root, no process spawning, and nothing is written
  - *Time* — clock skew against the DC's `currentTime`, warning at 60s and failing at the 300s Kerberos limit
  - *Domain* — DC and site inventory, all five FSMO holders verified to still exist, domain/forest functional levels
  - *Replication* — inbound partner presence on the domain, configuration and schema partitions (skipped on single-DC domains)
  - *DNS* — the SRV set clients use to locate a DC (`_ldap`, `_kerberos`, `_kpasswd`, `_gc`, and their `_msdcs` forms), each DC's host record, and the per-DC `<GUID>._msdcs` CNAME, resolved across all three DNS partitions so either zone layout works
  - *Security* — LDAPS reachability and certificate expiry, `ms-DS-MachineAccountQuota`, anonymous LDAP access via `dSHeuristics`, unconstrained delegation outside the DCs, and disabled accounts still sitting in privileged groups
  - *Hygiene* — computer accounts inactive for over 90 days, and accounts flagged password-not-required or password-never-expires

## [0.2.0] - 2026-06-15

### Added
- **Password reset** — dedicated "Reset Password" action on each user with a "must change password at next logon" option (checked by default). Sets `unicodePwd` + `pwdLastSet` (requires LDAPS)
- **Account unlock & lockout status** — users now show a "Locked" badge (with bad-password-attempt count) when locked out; a one-click Unlock button clears `lockoutTime`
- **Audit log** — every state-changing action (users, password resets, unlocks, groups, OUs, computers, DNS, GPO, servers) is recorded with actor, action, target, server, result, and timestamp. Viewable at `/audit` with a client-side filter; failures are logged with their error detail
- Favicon (inline SVG, server-stack glyph in brand blue) shown on all pages

### Changed
- Login now records the authenticated username on the session so actions can be attributed in the audit log (`sessions.username` added via automatic migration)
- Templates are now registered together at startup so inheritance resolves regardless of file order

## [0.1.7] - 2026-06-14

### Fixed
- DNS records written by EasyDC are now valid live zone records. The `dnsp_DnssrvRpcRecord` header was malformed: a bogus 4-byte `0x60000000` flags field left `version = 0` and `rank = 0`, so Samba stored the value but reported the node as `Records=0` (record not served, not visible). The header now sets `version = 5` and `rank = 0xF0` (`DNS_RANK_ZONE`) per MS-DNSP
- `dwTtlSeconds` is now encoded and parsed as big-endian (MS-DNSP stores this field big-endian while the rest of the record is little-endian)
- Added unit tests asserting the record header byte layout and a full build→parse round-trip

## [0.1.6] - 2026-06-14

### Fixed
- PTR/NS/CNAME/MX/SRV records now use the correct DNS_COUNT_NAME (`dnsp_name`) wire format that Samba actually stores in the `dnsRecord` attribute: `[total_len][label_count][len]label…[0x00]`. The previous 0.1.5 encoding (`[len]dotted-string`) was rejected/garbled by Samba, so PTR records could not be added or displayed
- SRV record integer fields (priority/weight/port) now parsed as little-endian (NDR default), matching MX
- Added unit tests for DNS name encode/parse round-trip and exact byte layout

## [0.1.5] - 2026-06-14

### Fixed
- PTR (and NS, CNAME, MX, SRV) records now display correctly — Samba stores name targets using DNS_RPC_NAME format (1-byte length prefix + dotted string), not DNS wire-format label encoding; parsing and building updated accordingly
- `dnsRecord` attribute lookup is now case-insensitive — ldap3 may return it as `dnsrecord` depending on the server response
- MX record priority now parsed as little-endian (matching MS-DNSP spec)
- SRV record target field updated to use DNS_RPC_NAME parsing

## [0.1.4] - 2026-06-14

### Fixed
- DNS add/delete errors are now shown on the zone page instead of being silently ignored
- PTR record form now shows the correct hint: node name should be the last octet only (e.g. `53`), not the full FQDN

## [0.1.3] - 2026-05-16

### Added
- OU management — tree view of all Organizational Units with depth-based indentation
- Create OU with optional description, choosing any existing OU or domain root as parent
- Rename OU in place via LDAP modifydn
- Delete OU (enforced empty by LDAP — fails gracefully if objects remain)
- Move any AD object (user, group, computer) to a different OU by sAMAccountName
- OU Management card added to the server detail page

## [0.1.2] - 2026-05-16

### Fixed
- DNS zone page no longer shows a blank page (Tera does not support `loop.parent`, template rewritten to avoid nested loop indices)
- DNS record delete now works correctly — replaced broken modal-per-record approach with inline confirm dialog

## [0.1.1] - 2026-05-16

### Fixed
- Templates are now embedded in the binary at compile time — no `templates/` directory required on the server
- DNS zone discovery now correctly searches `CN=MicrosoftDNS,DC=DomainDnsZones` (Samba's actual DNS partition)
- Internal DNS zones (`RootDNSServers`, `_msdcs`, `..TrustAnchors`) are filtered from the zone list
- Server now logs `0.0.0.0:3000` instead of `localhost:3000`

### Added
- Version number displayed in the bottom-right corner of every page
- GitHub Actions workflow to build and publish releases for Linux x86_64 and ARM64
- Release notes pulled automatically from CHANGELOG.md
- OpenSSL vendored for cross-compilation (no system OpenSSL required)

### Changed
- README updated with binary download instructions and systemd service setup
- Rust is no longer listed as a requirement (pre-built binaries provided)

## [0.1.0] - 2026-05-16

### Added
- Initial release
- Web-based management GUI for Samba Active Directory Domain Controllers
- Multi-server dashboard — add, edit, and delete DC server connections
- User management — create, edit, enable/disable, and delete AD users
- Group management — create security/distribution groups, manage memberships
- Computer management — view, enable/disable, and remove computer accounts
- DNS management — browse AD-integrated zones, add and delete records (A, AAAA, CNAME, MX, TXT, NS, PTR)
- GPO management — create GPOs, manage status flags, link/unlink to OUs
- First-run setup wizard with admin account creation
- Session-based authentication
