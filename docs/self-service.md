# Self-service for domain users

Self-service is a small site of its own where people change their own domain password,
including one that has expired or must be changed at next sign-in, and keep their phone,
mobile, office and SSH keys up to date. On a domain with only Linux, nothing else lets a
user change an expired password: Windows asks at sign-in, but SSH and SSSD do not.

It runs inside EasyDC, on **port 4000**, with EasyDC's certificate, and is off until an
admin turns it on for a domain. It has its own sign-in, sessions and cookie: no EasyDC
page is reachable on its port, and signing in to self-service gives no way into EasyDC.

## Turning it on

Each domain is turned on separately, on the domain's **Self-service** page in EasyDC's
sidebar. It needs three things.

**An account of its own.** Self-service never uses EasyDC's bind account. Make an ordinary
domain user for it, in no group but *Domain Users*, with a long random password that does
not expire. Keep it out of the OUs you choose below, for tidiness; it cannot use
self-service either way:

```bash
sudo samba-tool user create svc-selfservice
```

```bash
sudo samba-tool user setexpiry svc-selfservice --noexpiry
```

Type its name and password in **Account** and **Its password**.

**The OUs whose users may use it.** Tick them. Their sub-OUs are included. Everyone else
gets the same answer as a wrong password. The built-in *Users* container, where users go
unless you choose an OU, can be ticked too.

!!! warning "Admins in the places you tick"
    Admin accounts are refused unless you allow them, but the rights self-service's account
    is given cover every user in those places, admins too: Samba does not take them off admin accounts, as
    Windows does. With SSH keys allowed, whoever got hold of that account's password could
    add a key to an admin and sign in to Linux servers as them. *Users* always holds
    Administrator. If you allow SSH keys, it is safer to move people to an OU with no admins
    in it and tick that.

**`ldaps://`.** People's passwords go from self-service to the DC, so the server must have
an `ldaps://` address in EasyDC. Self-service keeps the address, and the *Skip TLS* setting,
it was turned on with. If you edit either on the Servers page, it stops serving anyone until
you save its settings again.

Then click **Save**. If the account cannot yet change the users' phone, mobile and office
(and SSH keys, if you allow them), or read the
[password policies for groups and users](managing.md#policies-for-groups-and-users), the
page says so and offers **Give it these rights**, which grants only those: the first on
user objects in the chosen OUs, the second on the *Password Settings Container*, where only
admins may read a policy's settings otherwise. Without it, self-service would not know a
lockout limit set for a group. The [Delegation](managing.md#delegation) page shows the
rights on the OUs afterwards as *Self-service: phone, mobile and office* and
*Self-service: SSH keys*. It lists OUs only.

When you untick an OU, *Users* or SSH keys, the account keeps the rights it was given there. The
page then lists what it no longer needs and offers **Take these rights away**. If you choose
another account, take the old one's rights away first, or delete it.

Changing a password with the current one needs no right of its
own. Then tick **Turn self-service on for this domain** and save again. Once it is on, a
change that needs rights the account lacks, such as another OU, is saved and stays on: the
page says what is missing, and people in that OU can sign in and change their password, but
not yet their details, until you give the rights.

A domain that locks an account after a single wrong password cannot use self-service, which
could not try any password without locking the account. SSH keys need the `sshPublicKey`
attribute from EasyDC's own schema file: one that came from another file has another
identifier, and EasyDC cannot give the right to change it.

If you rename an OU in EasyDC, or move the account, self-service follows. If it was renamed or
moved with another tool, the page says that the OU is gone: tick it under its new name and save.

The page shows the address to give people, such as `https://easydc.example.com:4000/`.

EasyDC's own sign-in page then links to it too, unless EasyDC is behind a reverse proxy,
where it cannot know self-service's address.

!!! note "Who cannot use it"
    Admin accounts (the built-in Administrator, and members of *Domain Admins*,
    *Administrators*, *Account Operators* and the domain's other admin and operator groups,
    directly or through another group), disabled and expired accounts, krbtgt, and the
    accounts EasyDC and self-service sign in with. If the account EasyDC signs in with cannot be
    found in the domain, self-service lets nobody in, and EasyDC's log says so. Their passwords are never tried: they get
    the same message as a wrong password.

**Admin accounts, if you must.** Tick **Admin accounts … may use it too** to let them sign
in and change their password and details; SSH keys stay out of it for them. It is not
recommended: everyone who can reach self-service can then try passwords for your admin
accounts, and whoever has an admin's password can change it there and lock them out. A
second, ordinary account for an admin's daily work is safer. Unticking it signs out
everyone who is signed in to self-service for that domain.

## The port

| | |
|---|---|
| **Packages and the binary** | 4000. Set `EASYDC_SELF_SERVICE_PORT` in `/etc/default/easydc` or `/etc/sysconfig/easydc` for another, or `off` for none |
| **Docker** | 4000 in the container. Publish it: `-p 4000:4000`, or `- "4000:4000"` in `compose.yaml` |

If the port is taken, or is EasyDC's own port, EasyDC logs a warning and runs without
self-service.

Open the port to the networks your users are on. Port 3000 can then stay open to admins
only. Self-service answers only over HTTPS: on plain HTTP it refuses rather than redirects.
If you publish another host port in Docker, give people that port instead of the one the
Self-service page shows.

**Behind a reverse proxy**, it is set up like EasyDC itself (see
[HTTPS](install.md#https)): the proxy sends `X-Forwarded-Proto` and passes on the address
and port people typed. Give people the proxy's address. Have the proxy send
`X-Forwarded-For` too, and set `EASYDC_TRUSTED_PROXIES` to its address, or a network such as
`172.16.0.0/12` for a proxy in another container: self-service then counts wrong passwords
by each person's address, with or without a port after it. Without it, everyone seems to come from the proxy, and 30 wrong
passwords from anyone in 15 minutes pause everyone. A proxy on the same machine is always
trusted. Rootless containers, whose network makes every connection come from one address,
have the same problem, with no proxy to fix it: publish the port from a rootful container or
a package instead.

## What people see

They sign in with `username@domain`, `DOMAIN\username` or, when self-service is on for one
domain only, just their username. The page shows an example with your domain. They see:

- **Password.** When it expires, the rules a new one must meet (taken from the password
  policy that applies to them, a [group's policy](managing.md#policies-for-groups-and-users)
  included), and a form to change it with the current one. The DC's refusals are put in
  plain words. A change ends their other self-service sessions.
- **Their details.** Name, email, job title, department and manager, which only the help
  desk changes, and phone, mobile and office, which they change themselves.
- **SSH keys**, if you allowed them. They see their keys and add or remove them, with their
  password asked again to add one. A key keeps working after the password changes, so after
  a change they are asked to look over their keys.

Someone whose password has expired, or must be changed, is taken straight to a form to
change it when they sign in, and is then signed in with the new one.

A session ends after 15 minutes without use, after an hour in all, when the password is
changed elsewhere, or when the account is disabled, expires or is moved out of the chosen
OUs.

## How it keeps accounts safe

**No lockouts.** Before it tries a password, self-service reads the account's count of
wrong passwords on the DC, and stops one short of the lockout limit in the policy that
applies to that user, so guessing through self-service never locks anyone out. If that
policy cannot be read, it does not try the password at all, and EasyDC's log says why. Tries
for one account go one at a time, each reading the DC's count afresh, so many sent at once
cannot lock it either. It keeps its own count too, per account and per address, and on a
domain without a lockout limit it pauses an account after 5 wrong passwords in 15 minutes.
Whoever is paused is told how long to wait, and can go on at once when the help desk resets
their password or unlocks them in EasyDC. Times the DC wrote are given 5 minutes more, in
case its clock is behind EasyDC's.

**Nothing to learn.** A wrong password, a name that does not exist, a locked account and an
account that may not use self-service all get the same message, after the same time, and
are paused after as many tries. When the DC cannot be reached, the page only says so; the
DC's own words go to EasyDC's log. If self-service's account cannot read a user's account
details, such as whether the account is locked, it tries no password for that user.

**No key in the hour after a change.** For an hour after a password is changed, Samba still
takes the old one. Whoever knew the old password could use that hour to add a key that
outlives the change, so in that hour no key can be added, except by the person who made the
change in self-service, who typed the new one. The page says when keys can be added again.
If you changed `old password allowed period` in `smb.conf`, the hour is still an hour. It
also has the 5 minutes more.

**The audit log** has every change, with *(self-service)* after the name:
`selfservice.password`, `selfservice.details` with the fields changed,
`selfservice.ssh_key_add` and `selfservice.ssh_key_remove` with the key's fingerprint.
Passwords and keys are never written down. So are the admin's changes to the settings,
`selfservice.settings`, `selfservice.grant` and `selfservice.revoke`.

## Turning it off

Untick **Turn self-service on for this domain** and save. Everyone signed in to it for that
domain is signed out at once. Turning it off always works, even if the domain cannot be
reached or its account is no longer safe to use; other changes made in the same save are
then not kept. The rights given to its account stay. To remove them, untick every OU too, save,
and click **Take these rights away**.
