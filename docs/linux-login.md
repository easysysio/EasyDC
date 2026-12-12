# Signing in to Linux with your domain account

A Linux server joined to the domain lets people sign in with their domain account, by password
or by an SSH key kept on the user in EasyDC, and can take its sudo rules from the directory. This page takes a new server from nothing to a
working key login. The steps were tested on Ubuntu 24.04 against a Samba domain; on other
distributions the package names and the SSH service name differ.

For the keys themselves, and the one-time schema change they need, see
[SSH keys](managing.md#ssh-keys).

!!! danger "Not on a domain controller"
    These steps are for member servers only. On a Samba DC, `realm join`, `adcli` and SSSD give
    the DC's computer account a new password that Samba does not know, and replication stops
    with error 1326 once the DC's tickets run out, minutes or hours later. SSSD can then change
    the password again every 30 days. A DC needs none of this: winbind already gives it the
    domain's users and groups, and `sudo` on a DC keeps using `/etc/sudoers`. If it has
    happened, see [Error 1326](managing.md#error-1326-a-dcs-sign-in-is-refused).

## What you need first

- **The SSH keys tab ready.** Open a user in EasyDC and check that the tab is not grey. If it
  is, apply the schema files first.
- **DNS.** The server must use a domain controller as its DNS server, or `realm` cannot find
  the domain.
- **The same time.** A clock more than five minutes off breaks Kerberos. Run `chrony` or
  `systemd-timesyncd`, pointed at your DCs.

## 1. Join the server to the domain

```bash
sudo apt install realmd sssd sssd-tools sssd-ad adcli libnss-sss libpam-sss \
    samba-common-bin oddjob oddjob-mkhomedir packagekit
sudo realm discover example.com
sudo realm join -U Administrator example.com
```

Check that the server knows a domain user:

```bash
id alice
```

`realm join` writes `/etc/sssd/sssd.conf` with `use_fully_qualified_names = False`, so users
sign in as `alice` and not `alice@example.com`. If you turn that on, use the full name everywhere
below.

Home directories are made at first login by `pam_mkhomedir`, which `realm join` normally turns
on. If a user lands in `/` with "Could not chdir to home directory", run
`sudo pam-auth-update --enable mkhomedir`.

## 2. Tell SSSD to read the key

In `/etc/sssd/sssd.conf`, add two lines under `[domain/example.com]`:

```ini
ldap_user_ssh_public_key = sshPublicKey
ad_gpo_access_control = permissive
```

- The first is needed because SSSD does not read the key attribute unless told to.
- The second was needed on our Samba lab. `realm join` sets `access_provider = ad`, and SSSD
  then enforces the GPO login rules. They failed there, and every login was refused with
  `pam_sss(sshd:account): Access denied ... 4 (System error)` in the log. Keep
  `access_provider = ad`, so a disabled or expired account is still refused.

Make sure `ssh` is in the `services` line of the `[sssd]` section (`services = nss, pam, ssh`;
newer versions start it when `sshd` asks), then restart SSSD:

```bash
sudo systemctl restart sssd
```

The file must belong to root and be mode 600, or SSSD refuses to start.

## 3. Tell sshd to ask SSSD

Add these two lines to `/etc/ssh/sshd_config`:

```
AuthorizedKeysCommand /usr/bin/sss_ssh_authorizedkeys
AuthorizedKeysCommandUser nobody
```

Check the file, then reload the service:

```bash
sudo sshd -t
sudo systemctl reload ssh      # Debian and Ubuntu
sudo systemctl reload sshd     # RHEL, Rocky, Alma and Fedora
```

`sshd -t` prints nothing when the file is fine. Keep your current session open while you test
the key from a second one, so a mistake cannot lock you out.

## 4. Add the key and sign in

A user makes a key on their own computer and gives the admin the **public** half:

```bash
ssh-keygen -t ed25519
cat ~/.ssh/id_ed25519.pub
```

An admin pastes that one line into the user's **SSH keys** tab in EasyDC. Only an admin can
add a key, and the private file, the one without `.pub`, never leaves the user's computer.

Check on the server that SSSD sees it:

```bash
sss_ssh_authorizedkeys alice
```

It prints the key. Then sign in from the user's computer:

```bash
ssh alice@server
```

The fingerprint EasyDC shows next to the key is the same one `ssh-keygen -lf id_ed25519.pub`
prints, so you can tell which key is which.

## Taking access away

All three were tested, each after running `sudo sss_cache -u <user>` on the server:

| In EasyDC | Result |
|---|---|
| Remove the key | The key login is refused |
| Disable the account | The login is refused, even with a valid key |
| Lock the account | The login is refused |

A key login has no password check, so a disabled or locked account is the only thing that stops
it, and this is why `access_provider = ad` matters (see step 2).

Without `sss_cache`, SSSD keeps what it read for `entry_cache_timeout` seconds, 5400 (90
minutes) by default, so a change in EasyDC can take that long to reach a server. To cut someone
off at once, run `sudo sss_cache -u <user>` on the servers that matter, or lower the timeout for
them.

To limit who may sign in to a server, whatever keys exist, use sshd, for example
`AllowGroups linuxadmins` in `sshd_config`. Group names come from the domain.

A key sign-in does not get a Kerberos ticket. For network shares, the user runs `kinit`.

## Sudo rules from the directory

With sudo's schema in the domain, the **Sudo rules** page in EasyDC keeps the rules, and SSSD
gives them to `sudo` on each server. Rules work for users who sign in by password or by key.
These steps were tested on Ubuntu 24.04 with Samba 4.19.

!!! warning "Ubuntu 25.10 and later, 26.04 included"
    These releases use `sudo-rs` by default, which
    [does not read rules from SSSD](https://bugs.launchpad.net/bugs/2130433), so no rule from the
    directory applies: `sudo -l` lists none, and sudo refuses with *I'm sorry … I'm afraid I can't
    do that*. An upgrade from 24.04 switches an existing server to `sudo-rs` too, without asking.
    The classic sudo is still installed. Switch the server to it, right after the upgrade and
    before you close the root session:

    ```bash
    update-alternatives --set sudo /usr/bin/sudo.ws
    ```

    Run it as root, or as a user with a local sudo rule: under `sudo-rs`, a rule from the
    directory cannot give you the right to run it. `update-alternatives --query sudo` then shows
    `Status: manual`, and updates leave the choice alone.

    Tested on Ubuntu 26.04.1, upgraded from 24.04: under `sudo-rs` 0.2.13 a rule from the
    directory was refused, and under sudo 1.9.17p2 it applied again and still did after a reboot.

1. Install SSSD's sudo module. Without it, sudo prints "unable to load libsss_sudo.so", even when
   `nsswitch.conf` already names `sss`:

    ```bash
    sudo apt install libsss-sudo
    ```

2. Check that sudo asks SSSD. The line should be `sudoers: files sss`; add it if it is missing:

    ```bash
    grep sudoers /etc/nsswitch.conf
    ```

3. Add `sudo` to the `services` line in the `[sssd]` section of `/etc/sssd/sssd.conf`, so that it
   reads `services = nss, pam, ssh, sudo`, then restart SSSD:

    ```bash
    sudo systemctl restart sssd
    ```

4. As a user a rule names, list what they may run. A rule from the directory is listed like one
   from `/etc/sudoers`:

    ```bash
    sudo -l
    ```

Rules in `/etc/sudoers` still work, next to those from the directory. Keep that file, and one
local account that may use sudo: it is the way in if SSSD stops working, and it holds settings
such as `secure_path`.

**How long a change takes.** SSSD reads the rules that changed every 15 minutes, and every rule
every 6 hours. To make a server see every change now, restart SSSD. It reads all the rules again
about 10 seconds later:

```bash
sudo systemctl restart sssd
```

`sudo sss_cache -R` does less: SSSD reads again only the rules it already has for a user. That is
enough to drop a rule you turned off or deleted, but it does not fetch a new rule, or one you just
added the user to. `sss_cache -E`, despite its name, leaves sudo rules out.

| In EasyDC | On the server |
|---|---|
| Add or change a rule | Within about 15 minutes (12 in our test) |
| Turn a rule off | Within about 15 minutes (3 in our test) |
| Delete a rule | Up to 6 hours. Turn it off first |
| Disable a user, or take them out of a group | Up to 90 minutes, even for a rule without a password. `sudo sss_cache -u <user>` makes it immediate |
| Every DC down | Rules keep working from SSSD's cache |

If clients use full names (`use_fully_qualified_names = True`), sudo looks for
`alice@example.com`, which EasyDC does not write. Keep the default, `False`, on servers that take
sudo rules from the directory.

## When it does not work

| What you see | What it means |
|---|---|
| `id alice` finds nothing | The join, DNS or time is wrong. Fix this first; no key can work |
| `sss_ssh_authorizedkeys alice` prints nothing | Restart SSSD and run `sudo sss_cache -u alice`. Check the `ldap_user_ssh_public_key` line. If both are right, the account SSSD uses may not be allowed to read `sshPublicKey`: *Authenticated Users* must be able to read it |
| `ssh alice@server` asks for a password instead of using the key | sshd is not asking SSSD. `sudo sshd -T \| grep -i authorizedkeys` prints nothing: add the two lines in step 3. It also shows a file in `/etc/ssh/sshd_config.d/` that overrides them |
| `Failed to reload sshd.service: Unit sshd.service not found` | On Debian and Ubuntu the service is `ssh` |
| `Server accepts key`, then `Connection closed` | The server refused the session. Read `journalctl -u ssh`. `pam_sss ... 4 (System error)` is the GPO line in step 2 |
| `Permission denied (publickey)` | The key on the user is not the one the user offers. Compare the fingerprints |
| `TSIG error with server` in the SSSD journal | SSSD could not update the server's DNS record. It does not stop logins. `dyndns_update = false` quiets it |
| `unable to load /usr/lib/…/libsss_sudo.so` | `libsss-sudo` is not installed. Install it, then restart SSSD |
| `sudo -l` lists no rule from the directory, or sudo says *I'm afraid I can't do that* | On Ubuntu 25.10 or later, check that `sudo --version` is not `sudo-rs`, as above. Then run `sudo systemctl restart sssd`, wait 20 seconds and try again (`sss_cache -R` does not fetch a new rule). If it still finds none, check the rule on the **Sudo rules** page: one marked **Not readable** cannot be read by the server's computer account |
| A rule for one server does not apply on it | sudo compares the server's short name. Pick the computer on the page, which writes both names, or add the short name |
| A deleted rule still works | SSSD has not read every rule again yet. Run `sudo sss_cache -R` |

The SSSD logs are in `/var/log/sssd/`. To get more detail, set `debug_level = 6` under
`[domain/example.com]` and `[pam]`, restart SSSD, and try again.
