# Health check

**Health** in the sidebar runs a battery of diagnostics against the domain and
reports each one as **passed**, **warning**, **failed** or **skipped**, with an explanation
and a hint for what to do about it.

It is **read-only**: every check runs over the same LDAP connection EasyDC already uses,
and nothing is written to the directory. When the server's own DC is down and EasyDC uses
another, the checks run on that one, and *The server's domain controller* fails. Opening the page runs it; **Check again** at the top
runs it again. The server's Overview runs it too, and lists warnings and failures under
*Needs attention*.

## What it checks

| Area | Check | Warns / fails when |
|---|---|---|
| **Domain** | The server's domain controller | The DC in the server's LDAP URL does not answer, so EasyDC used another of the domain's DCs (fail). The other checks then ran on that DC |
| **Time** | Clock skew | The DC's clock differs from EasyDC's host by **60 s** (warn) or **300 s**, the Kerberos limit (fail) |
| **Domain** | Domain controllers | Only one DC (no redundancy), or a DC with no `dNSHostName` |
| **Domain** | Samba versions | The DCs run different Samba release series, such as 4.19 and 4.23 (warn). This is normal while you upgrade them one at a time, so you can hide it until it changes. Different builds of one series are listed but never warned about, and a DC that gives no version counts as unknown, never as a match |
| **Domain** | FSMO role holders | Any of the five roles has no owner, or points at a DC object that no longer exists |
| **Domain** | Functional levels | Domain or forest below 2008 R2 |
| **Replication** | Replication partners | On every DC: a link with failed attempts or no success for a day fails, one quiet for over an hour or with automatic replication disabled warns, a DC with no inbound partners fails, and a DC EasyDC cannot reach warns. Skipped with a single DC |
| **Replication** | SYSVOL on every DC | Each DC's copy of every GPO, against the PDC emulator's, as the Group Policy page's SYSVOL column shows it. A GPO missing, older, newer or different on a DC fails, and so does a DC whose SYSVOL was never copied. A DC that cannot be read over SMB (port 445), a folder with no GPO, a `scripts` folder that differs, or a GPO whose version in the directory or stored path is wrong warns. GPOs with sudo rules are marked. Samba does not replicate SYSVOL, so with more than one DC this needs your own sync |
| **DNS** | Service location records | A required record is missing: the `_ldap`, `_kerberos`, `_kpasswd` and `_gc` SRV records, their `_msdcs` forms, each DC's host record, or its `<GUID>._msdcs` CNAME |
| **Security** | LDAPS | Every DC's certificate, on the port of an `ldaps://` URL (636 otherwise). LDAPS unreachable on the DC EasyDC uses, or a certificate expires within **30 days** (warn), has expired, or is not valid yet (fail). Another DC that cannot be reached is listed, but does not change the result: the DC checks report it |
| **Security** | Password and lockout policy | No minimum length (fail), or weaker than Samba's defaults — complexity off, no lockout, no history (warn) |
| **Security** | Machine account quota | `ms-DS-MachineAccountQuota` above 0, so any user can join machines |
| **Security** | Anonymous LDAP access | `dSHeuristics` allows anonymous operations |
| **Security** | Unconstrained delegation | An account other than a DC is trusted for unconstrained delegation |
| **Security** | Privileged groups | A disabled account is still in Domain Admins, Enterprise Admins, Schema Admins or Administrators — directly or through nested groups |
| **Security** | Kerberos pre-authentication | An enabled account does not need Kerberos pre-authentication, so anyone can get data to guess its password from offline (warn); one of them is an admin (fail) |
| **Security** | User accounts with SPNs | An enabled user account has a service principal name, so any domain user can get a ticket to guess its password from offline (warn); one of them is an admin (fail). Computer accounts are not reported: their passwords are long and random |
| **Security** | krbtgt password age | The domain's krbtgt password has not changed for over a year. A ticket forged with a stolen copy of it works until it changes. [How to change it](#changing-the-krbtgt-password) |
| **Security** | Guest account | The Guest account is enabled |
| **Security** | Pre-Windows 2000 Compatible Access | Everyone or Anonymous Logon is in the group, so users and groups can be read without signing in. Authenticated Users, the default, is fine. Members are matched by SID, so this finds Anonymous Logon even when `samba-tool group listmembers` does not show it |
| **Security** | Who sudo rules name | A [sudo rule](managing.md#sudo-rules) gives every command to `ALL`, Domain Users, Domain Computers or a group with 50 members or more, or names a disabled account, or a user or group that is not in the directory. Whoever is later given a missing name gets its rule. Rules that have ended are not looked at |
| **Hygiene** | Sudo rules that do nothing | A rule is past its end date, or the servers may not read it. A rule turned off on purpose is not a finding |
| **Hygiene** | Stale computers | Enabled computer accounts with no logon for **90 days** |
| **Hygiene** | Password flags | Accounts flagged *password not required* (fail) |

An account counts as an admin when it is in a powerful group such as Domain Admins or
Administrators, directly, through other groups or through its primary group, or is the
built-in Administrator. EasyDC reads the membership each time, not `adminCount`, which Samba
does not keep up to date.

Passwords that never expire are not a finding, because
[NIST advises](https://pages.nist.gov/800-63-4/sp800-63b.html) against making people change
passwords on a schedule. The **Reports** page still lists those accounts.

DNS records are looked up by full name across all of the domain's DNS partitions, so the
check works whether `_msdcs` is part of the domain zone or a zone of its own.

## Reading the results

- **Skipped** means a check could not run, and says why — usually an attribute the bind
  account cannot read. It is not a pass.
- One check failing to run never stops the others.
- The report shows how long the run took. On a large domain it takes longer, because the
  hygiene checks read every user and computer account and the DNS check reads every record.

## Hiding a finding

Some warnings are known and accepted: a lab domain that needs no lockout, or a computer that
is rarely switched on. An admin can hide such a finding with **Hide…** next
to it, and choose how long:

- **Until it changes.** The finding comes back as soon as the check finds something
  different: another account in the list, a different setting, or a warning that becomes a
  failure.
- **Always.** The check stays hidden on this server whatever it finds, until someone shows it
  again.

A hidden finding is left out of the counts on the Health page and out of the problems on the
Overview. Nothing in the directory changes, and anyone can still see it under the **Hidden**
filter, with who hid it, when, and the reason if one was given. **Show again** brings it
back.

- Only warnings and failures can be hidden. A check that passes again shows as passed.
- Hiding is per server, and only admins can hide or show a finding. Both are recorded in the
  **audit log** as `health.hide` and `health.show`.

## What it does not cover

Some problems can only be seen from a shell on the domain controller, and are out of reach
over LDAP:

- database consistency (`samba-tool dbcheck`)
- SYSVOL contents, replication and ACLs
- `net ads testjoin` and service status

Directory replication is covered, on every DC — the **Replication** page has the detail.
SYSVOL replication (the Group Policy files) is not: Samba does not replicate SYSVOL itself,
so it depends on whatever you set up for it (rsync, for example).

## Fixing what it finds

Where a finding can be fixed safely, the fix is shown under it:

| Finding | Fix | Undo |
|---|---|---|
| **Stale computers** | Disable the selected computer accounts | Re-enable on the Computers page |
| **Privileged groups** | Remove a disabled account from the group that grants the rights | Add it back on the Groups page |
| **Password flags** | Require a password on accounts flagged *password not required* | Set the flag again with samba-tool |
| **Machine account quota** | Set it to 0 | Change it on the Password Policy page |

The **password policy** finding links to the Password Policy page, which is where it is
fixed.

Every fix works the same way:

- You choose which items to change, then see **exactly what will be written** before
  anything is.
- When you apply, the list is **worked out again from the directory** rather than taken
  from the page — so an item someone else has already fixed, or one that no longer
  qualifies, is left alone.
- Each change is recorded in the **audit log** under `health.fix.*`, and the result page
  shows which succeeded and why any failed.

A few rules keep the fixes safe:

- **Domain controller accounts are never offered for disabling**, even when stale.
- **Membership through nested groups** is removed from the group the account actually
  belongs to. That also ends whatever else that group grants, which the preview says.
- Membership through an account's **primary group** cannot be removed this way. It is
  reported, but no fix is offered.

Some findings have no button at all, because a wrong fix is hard to undo: FSMO roles,
replication, missing DNS records, delegation, anonymous access and the krbtgt password. The
hint under each says what to do.

### Changing the krbtgt password

The krbtgt account signs every Kerberos ticket in the domain. Anyone who has ever copied its
key, from a backup or a DC, can forge a ticket for any account until the password changes.
Some guides suggest changing it every month or two; EasyDC warns after a year.

On Windows the password is changed twice, because Windows keeps the previous key. **Samba
keeps no previous krbtgt key, so change it once.** A second change only stops the tickets
again.

Samba has no `samba-tool` command for this. Its source has a short script,
`source4/scripting/devel/chgkrbtgtpass`, which sets a random password and lets Samba make the
new keys. As root on the DC with the PDC emulator role (the **FSMO roles** check names it):

1. Check that every DC replicates from it, with no failures:

   ```bash
   samba-tool drs showrepl
   ```

   On Samba, `NTTIME(0)` under OUTBOUND NEIGHBORS and "No NC replicated for Connection" are
   normal. What matters is that every DC's INBOUND NEIGHBORS show successful attempts.

2. Get the script and run it:

   ```bash
   curl -o /root/chgkrbtgtpass https://raw.githubusercontent.com/samba-team/samba/master/source4/scripting/devel/chgkrbtgtpass
   python3 /root/chgkrbtgtpass
   ```

3. Send the change to each other DC now, rather than waiting. For example, from DC1 to DC2
   in `example.com`:

   ```bash
   samba-tool drs replicate DC2 DC1 DC=example,DC=com
   ```

4. On every DC, check that *Password last set* is now:

   ```bash
   pdbedit -Lv krbtgt
   ```

The next Health run passes. Tickets issued before the change stop working at once, so do it
at a quiet time. Windows machines and winbind get new tickets on their own. A Linux session
that is already open, such as one signed in through SSSD, may get Kerberos errors until the
user signs in again or runs `kinit`. Appliances can take longer, so test one first if you
have them.
