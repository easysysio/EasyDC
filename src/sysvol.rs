//! A GPO's folder in SYSVOL, written over SMB.
//!
//! A GPO is two things: an object in the directory and a folder,
//! `\\<dc>\sysvol\<realm>\Policies\{GUID}`, holding `GPT.INI` and the `Machine`
//! and `User` folders. Clients read both, so a GPO with no folder fails when
//! it is applied. The folder's permissions must match the object's, or GPMC
//! reports the GPO as inconsistent.
//!
//! Samba does not replicate SYSVOL. The folder goes on the PDC emulator, which
//! is where GPMC edits GPOs by default, and reaching the other DCs is left to
//! whatever already syncs SYSVOL there.

use smb2::{
    msg::{
        create::{CreateDisposition, CreateRequest, CreateResponse, ImpersonationLevel, ShareAccess},
        query_info::{InfoType, QueryInfoRequest, QueryInfoResponse},
        set_info::SetInfoRequest,
    },
    pack::{ReadCursor, Unpack},
    types::{flags::FileAccessMask, status::NtStatus, Command, FileId, OplockLevel},
    ClientConfig, SmbClient, Tree,
};

use crate::{
    drift,
    fsmo::{self, Role},
    ldap::{self, ldap_err, LdapResult},
    models::Server,
    sd::Descriptor,
};

const GPT_INI: &[u8] = b"[General]\r\nVersion=0\r\n";
const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
const READ_CONTROL: u32 = 0x0002_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;
/// Owner, group and DACL.
const OWNER_GROUP_DACL: u32 = 0x07;
/// The DACL alone.
const DACL_ONLY: u32 = 0x04;
/// The DACL stands alone, and takes nothing from the Policies folder.
const PROTECTED_DACL: u32 = 0x8000_0000;
const DEFAULT_GPOS: [&str; 2] = ["31B2F340-016D-11D2-945F-00C04FB984F9", "6AC1786C-016F-11D2-945F-00C04FB984F9"];

/// `XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX`. A GUID names the folder that a
/// delete removes, so nothing else may pass.
pub fn is_guid(guid: &str) -> bool {
    let b = guid.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

fn is_default_gpo(guid: &str) -> bool {
    DEFAULT_GPOS.iter().any(|d| d.eq_ignore_ascii_case(guid))
}

fn gpo_folder(realm: &str, guid: &str) -> String {
    format!("{realm}/Policies/{{{guid}}}")
}

/// `u:LAB\Administrator`, as the DC names the account EasyDC binds with.
fn parse_whoami(authzid: &str) -> Option<(String, String)> {
    let (domain, user) = authzid.strip_prefix("u:")?.split_once('\\')?;
    (!domain.is_empty() && !user.is_empty()).then(|| (domain.to_string(), user.to_string()))
}

async fn who_am_i(conn: &mut ldap3::Ldap) -> LdapResult<(String, String)> {
    use ldap3::exop::{WhoAmI, WhoAmIResp};
    let (exop, _) = conn
        .with_timeout(ldap::OP_TIMEOUT)
        .extended(WhoAmI)
        .await
        .map_err(ldap_err)?
        .success()
        .map_err(ldap_err)?;
    let who: WhoAmIResp = exop.parse();
    parse_whoami(&who.authzid).ok_or_else(|| "The DC did not say which account EasyDC signs in with.".to_string())
}

/// What a DC answers for a folder that does not exist.
fn not_there(status: NtStatus) -> bool {
    [NtStatus::OBJECT_NAME_NOT_FOUND, NtStatus::OBJECT_PATH_NOT_FOUND, NtStatus::NOT_FOUND, NtStatus::NOT_A_DIRECTORY].contains(&status)
}

struct Share {
    client: SmbClient,
    tree: Tree,
}

impl Share {
    async fn connect(server: &Server, host: &str, domain: &str, user: &str) -> LdapResult<Share> {
        let config = ClientConfig {
            addr: format!("{host}:445"),
            timeout: std::time::Duration::from_secs(10),
            username: user.to_string(),
            password: server.bind_password.clone(),
            domain: domain.to_string(),
            auto_reconnect: false,
            compression: false,
            dfs_enabled: false,
            ..Default::default()
        };
        let mut client = SmbClient::connect(config)
            .await
            .map_err(|e| format!("EasyDC could not sign in to {host} over SMB (TCP port 445): {e}"))?;
        let tree = client
            .connect_share("sysvol")
            .await
            .map_err(|e| format!("EasyDC could not open the sysvol share on {host}: {e}"))?;
        Ok(Share { client, tree })
    }

    /// `create_options` 0 opens a file or a folder.
    async fn open_with(&mut self, path: &str, access: u32, create_options: u32) -> LdapResult<FileId> {
        self.try_open(path, access, create_options).await?.map_err(|status| format!("Could not open {path}: {status:?}"))
    }

    /// [`Self::open_with`], with the DC's own answer when it refuses.
    async fn try_open(&mut self, path: &str, access: u32, create_options: u32) -> LdapResult<Result<FileId, NtStatus>> {
        let req = CreateRequest {
            requested_oplock_level: OplockLevel::None,
            impersonation_level: ImpersonationLevel::Impersonation,
            desired_access: FileAccessMask::new(access),
            file_attributes: 0,
            share_access: ShareAccess(ShareAccess::FILE_SHARE_READ | ShareAccess::FILE_SHARE_WRITE | ShareAccess::FILE_SHARE_DELETE),
            create_disposition: CreateDisposition::FileOpen,
            create_options,
            // As the library's own calls send it: `/` is the separator.
            name: smb2::encode_path(path),
            create_contexts: vec![],
        };
        let tree_id = self.tree.tree_id;
        let frame = self.client.connection_mut().execute(Command::Create, &req, Some(tree_id)).await.map_err(|e| e.to_string())?;
        if frame.header.status != NtStatus::SUCCESS {
            return Ok(Err(frame.header.status));
        }
        let mut cursor = ReadCursor::new(&frame.body);
        Ok(Ok(CreateResponse::unpack(&mut cursor).map_err(|e| e.to_string())?.file_id))
    }

    /// Whether the folder is there. A DC that will not say, because access is
    /// denied or the connection dropped, is an error and not a missing folder.
    async fn is_folder(&mut self, path: &str) -> LdapResult<bool> {
        match self.try_open(path, READ_CONTROL, FILE_DIRECTORY_FILE).await? {
            Ok(id) => {
                let _ = self.tree.close_handle(self.client.connection_mut(), id).await;
                Ok(true)
            }
            Err(status) if not_there(status) => Ok(false),
            Err(status) => Err(format!("Could not open {path}: {status:?}")),
        }
    }

    async fn read_descriptor(&mut self, path: &str) -> LdapResult<Descriptor> {
        let file_id = self.open_with(path, READ_CONTROL, 0).await?;
        let req = QueryInfoRequest {
            info_type: InfoType::Security,
            file_info_class: 0,
            output_buffer_length: 65_536,
            additional_information: OWNER_GROUP_DACL,
            flags: 0,
            file_id,
            input_buffer: vec![],
        };
        let tree_id = self.tree.tree_id;
        let frame = self.client.connection_mut().execute(Command::QueryInfo, &req, Some(tree_id)).await.map_err(|e| e.to_string());
        let _ = self.tree.close_handle(self.client.connection_mut(), file_id).await;
        let frame = frame?;
        if frame.header.status != NtStatus::SUCCESS {
            return Err(format!("Could not read the permissions of {path}: {:?}", frame.header.status));
        }
        let mut cursor = ReadCursor::new(&frame.body);
        Descriptor::parse(&QueryInfoResponse::unpack(&mut cursor).map_err(|e| e.to_string())?.output_buffer)
    }

    async fn set_descriptor(&mut self, path: &str, descriptor: &Descriptor) -> LdapResult<()> {
        self.set_security(path, descriptor, OWNER_GROUP_DACL | PROTECTED_DACL, READ_CONTROL | WRITE_DAC | WRITE_OWNER).await
    }

    /// Write the parts of `descriptor` that `information` names.
    async fn set_security(&mut self, path: &str, descriptor: &Descriptor, information: u32, access: u32) -> LdapResult<()> {
        let file_id = self.open_with(path, access, 0).await?;
        let req = SetInfoRequest {
            info_type: InfoType::Security,
            file_info_class: 0,
            additional_information: information,
            file_id,
            buffer: descriptor.to_bytes(),
        };
        let tree_id = self.tree.tree_id;
        let frame = self.client.connection_mut().execute(Command::SetInfo, &req, Some(tree_id)).await.map_err(|e| e.to_string());
        let _ = self.tree.close_handle(self.client.connection_mut(), file_id).await;
        let status = frame?.header.status;
        if status != NtStatus::SUCCESS {
            return Err(format!("Could not set the permissions of {path}: {status:?}"));
        }
        Ok(())
    }

    /// Delete a folder and all it holds. A link is removed, never followed.
    async fn remove_tree(&mut self, path: &str) -> LdapResult<()> {
        let mut pending = vec![(path.to_string(), false)];
        while let Some((dir, emptied)) = pending.pop() {
            if emptied {
                self.client.delete_directory(&self.tree, &dir).await.map_err(|e| format!("{dir}: {e}"))?;
                continue;
            }
            pending.push((dir.clone(), true));
            let entries = self.client.list_directory(&mut self.tree, &dir).await.map_err(|e| format!("{dir}: {e}"))?;
            for e in entries {
                if e.name == "." || e.name == ".." {
                    continue;
                }
                if e.name.contains(['\\', '/']) {
                    return Err(format!("{dir} holds a name EasyDC will not touch: {}", e.name));
                }
                let child = format!("{dir}/{}", e.name);
                if e.is_link() {
                    self.client.delete_link(&self.tree, &child).await.map_err(|err| format!("{child}: {err}"))?;
                } else if e.is_directory {
                    pending.push((child, false));
                } else {
                    self.client.delete_file(&self.tree, &child).await.map_err(|err| format!("{child}: {err}"))?;
                }
            }
        }
        Ok(())
    }

    async fn close(mut self) {
        let _ = self.tree.disconnect(self.client.connection_mut()).await;
    }
}

// ── what each DC holds ──────────────────────────────────────────────────────

/// How long one DC may take to be read.
const READ_WAIT: std::time::Duration = std::time::Duration::from_secs(60);
/// More entries than any real GPO has; past it, a folder is not walked further.
const MAX_ENTRIES: usize = 5_000;

impl Share {
    /// Everything inside `root`, without following links. A link is listed
    /// as an entry, never entered.
    async fn walk(&mut self, root: &str) -> LdapResult<drift::Copy> {
        let mut copy = drift::Copy::default();
        let mut pending = vec![String::new()];
        while let Some(rel) = pending.pop() {
            let dir = if rel.is_empty() { root.to_string() } else { format!("{root}/{rel}") };
            let entries = self.client.list_directory(&mut self.tree, &dir).await.map_err(|e| format!("{dir}: {e}"))?;
            for e in entries {
                if e.name == "." || e.name == ".." {
                    continue;
                }
                if e.name.contains(['\\', '/']) {
                    return Err(format!("{dir} holds a name EasyDC will not read: {}", e.name));
                }
                let path = if rel.is_empty() { e.name.clone() } else { format!("{rel}/{}", e.name) };
                let folder = e.is_directory && !e.is_link();
                if rel.is_empty() && !folder && e.name.eq_ignore_ascii_case("GPT.INI") {
                    let file = format!("{root}/{}", e.name);
                    let bytes = self.client.read_file(&mut self.tree, &file).await.map_err(|err| format!("{file}: {err}"))?;
                    copy.version = drift::gpt_ini_version(&String::from_utf8_lossy(&bytes));
                }
                copy.add(drift::Entry { path: path.clone(), size: if folder { 0 } else { e.size }, folder });
                if copy.entries.len() > MAX_ENTRIES {
                    return Err(format!("{root} holds more than {MAX_ENTRIES} files and folders, so EasyDC did not compare it."));
                }
                if folder {
                    pending.push(path);
                }
            }
        }
        Ok(copy)
    }

    /// The GPO folders in `realm/Policies`, by GUID, and the scripts folder.
    async fn holding(&mut self, realm: &str) -> LdapResult<drift::Holding> {
        let policies = format!("{realm}/Policies");
        if !self.is_folder(&policies).await? {
            return Ok(drift::Holding::Read { gpos: Default::default(), scripts: None, no_policies: true });
        }
        let listed = self.client.list_directory(&mut self.tree, &policies).await.map_err(|e| format!("{policies}: {e}"))?;
        let mut gpos = std::collections::HashMap::new();
        for e in listed {
            let Some(guid) = e.name.strip_prefix('{').and_then(|n| n.strip_suffix('}')) else { continue };
            if !is_guid(guid) || !e.is_directory || e.is_link() {
                continue;
            }
            let folder = format!("{policies}/{}", e.name);
            let mut copy = self.walk(&folder).await?;
            // One more request per GPO: the folder's own permissions. What
            // is inside is read by the full comparison.
            match self.read_descriptor(&folder).await {
                Ok(d) => copy.windows_unreadable = d.windows_rejects(),
                Err(_) => copy.permissions_unread = true,
            }
            gpos.insert(guid.to_uppercase(), copy);
        }
        let scripts_dir = format!("{realm}/scripts");
        let scripts = if self.is_folder(&scripts_dir).await? { Some(self.walk(&scripts_dir).await?) } else { None };
        Ok(drift::Holding::Read { gpos, scripts, no_policies: false })
    }
}

async fn read_one_dc(server: Server, host: String, domain: String, user: String, realm: String) -> drift::Holding {
    let read = async {
        if host.is_empty() {
            return Err("It has no DNS name in the directory, so EasyDC cannot reach it.".to_string());
        }
        let mut share = Share::connect(&server, &host, &domain, &user).await?;
        let holding = share.holding(&realm).await;
        share.close().await;
        holding
    };
    match tokio::time::timeout(READ_WAIT, read).await {
        Ok(Ok(h)) => h,
        Ok(Err(e)) => drift::Holding::Unreadable(e),
        Err(_) => drift::Holding::Unreadable(format!("It did not finish answering within {} seconds.", READ_WAIT.as_secs())),
    }
}

/// Read every DC's SYSVOL, all at once, and judge it against the
/// directory's GPOs. Only reads.
pub async fn drift_report(server: &Server, conn: &mut ldap3::Ldap, base_dn: &str) -> LdapResult<drift::Report> {
    let (o, infos, _) = fsmo::overview(conn, base_dn).await?;
    let pdc = o.roles.iter().find(|h| h.role == Role::Pdc && !h.missing && !h.gone).map(|h| h.dc.clone()).unwrap_or_default();
    let gpos = ldap::list_gpos(conn, base_dn)
        .await?
        .into_iter()
        .map(|g| drift::DirectoryGpo {
            guid: g.guid_url.to_uppercase(),
            name: g.display_name,
            version: u32::try_from(g.version).unwrap_or(0),
            path: g.file_sys_path,
        })
        .collect::<Vec<_>>();
    let (domain, user) = who_am_i(conn).await?;
    let realm = ldap::base_dn_to_domain(base_dn).to_lowercase();
    let mut reads = tokio::task::JoinSet::new();
    for (i, dc) in infos.iter().enumerate() {
        let job = read_one_dc(server.clone(), dc.dns_host_name.clone(), domain.clone(), user.clone(), realm.clone());
        reads.spawn(async move { (i, job.await) });
    }
    let mut held: Vec<Option<drift::Holding>> = vec![None; infos.len()];
    while let Some(done) = reads.join_next().await {
        if let Ok((i, h)) = done {
            held[i] = Some(h);
        }
    }
    let mut dcs: Vec<drift::DcHolding> = infos
        .iter()
        .zip(held)
        .map(|(d, h)| drift::DcHolding {
            name: d.name.clone(),
            holding: h.unwrap_or_else(|| drift::Holding::Unreadable("Reading it stopped unexpectedly.".to_string())),
        })
        .collect();
    dcs.sort_by_key(|d| (!d.name.eq_ignore_ascii_case(&pdc), d.name.to_lowercase()));
    Ok(drift::report(&realm, &pdc, &gpos, &dcs))
}

// ── one GPO in full, on request ─────────────────────────────────────────────

/// How long one DC may take to be read in full.
const FULL_WAIT: std::time::Duration = std::time::Duration::from_secs(120);
/// Files larger than this are compared by size only. GPO files are small:
/// `Registry.pol` and the `.inf` files are kilobytes.
pub const HASH_LIMIT: u64 = 16 * 1024 * 1024;

impl Share {
    /// Every file's SHA-256 and every file's and folder's permissions in
    /// `root`, the folder itself included. Links are listed, never followed.
    async fn full(&mut self, root: &str) -> LdapResult<drift::Full> {
        if !self.is_folder(root).await? {
            return Ok(drift::Full::Missing);
        }
        let mut items = std::collections::BTreeMap::new();
        let access = self.read_descriptor(root).await.map(|d| drift::Access::of(&d));
        items.insert(String::new(), drift::Item { path: String::new(), size: 0, content: drift::Content::Folder, access });
        let mut pending = vec![String::new()];
        while let Some(rel) = pending.pop() {
            let dir = if rel.is_empty() { root.to_string() } else { format!("{root}/{rel}") };
            let entries = self.client.list_directory(&mut self.tree, &dir).await.map_err(|e| format!("{dir}: {e}"))?;
            for e in entries {
                if e.name == "." || e.name == ".." {
                    continue;
                }
                if e.name.contains(['\\', '/']) {
                    return Err(format!("{dir} holds a name EasyDC will not read: {}", e.name));
                }
                let path = if rel.is_empty() { e.name.clone() } else { format!("{rel}/{}", e.name) };
                let full_path = format!("{root}/{path}");
                let (content, size) = if e.is_link() {
                    (drift::Content::Link, e.size)
                } else if e.is_directory {
                    pending.push(path.clone());
                    (drift::Content::Folder, 0)
                } else if e.size > HASH_LIMIT {
                    (drift::Content::TooLarge, e.size)
                } else {
                    let bytes = self.client.read_file(&mut self.tree, &full_path).await.map_err(|err| format!("{full_path}: {err}"))?;
                    let hex: String = openssl::sha::sha256(&bytes).iter().map(|b| format!("{b:02x}")).collect();
                    (drift::Content::Sha256(hex), bytes.len() as u64)
                };
                let access = if content == drift::Content::Link {
                    Err("a link, not followed".to_string())
                } else {
                    self.read_descriptor(&full_path).await.map(|d| drift::Access::of(&d))
                };
                items.insert(path.to_lowercase(), drift::Item { path, size, content, access });
                if items.len() > MAX_ENTRIES {
                    return Err(format!("{root} holds more than {MAX_ENTRIES} files and folders, so EasyDC did not compare it."));
                }
            }
        }
        Ok(drift::Full::Read(items))
    }
}

async fn read_one_dc_full(server: Server, host: String, domain: String, user: String, folder: String) -> drift::Full {
    let read = async {
        if host.is_empty() {
            return Err("It has no DNS name in the directory, so EasyDC cannot reach it.".to_string());
        }
        let mut share = Share::connect(&server, &host, &domain, &user).await?;
        let full = share.full(&folder).await;
        share.close().await;
        full
    };
    match tokio::time::timeout(FULL_WAIT, read).await {
        Ok(Ok(f)) => f,
        Ok(Err(e)) => drift::Full::Unreadable(e),
        Err(_) => drift::Full::Unreadable(format!("It did not finish answering within {} seconds.", FULL_WAIT.as_secs())),
    }
}

/// Read one GPO's folder in full on every DC, all at once, and compare the
/// contents and permissions with the PDC emulator's copy. Only reads.
pub async fn full_report(server: &Server, conn: &mut ldap3::Ldap, base_dn: &str, guid: &str) -> LdapResult<drift::FullReport> {
    if !is_guid(guid) {
        return Err("That is not a GPO's GUID.".to_string());
    }
    let gpo = ldap::list_gpos(conn, base_dn)
        .await?
        .into_iter()
        .find(|g| g.guid_url.eq_ignore_ascii_case(guid))
        .ok_or("There is no GPO with that GUID in the directory.")?;
    let guid = guid.to_uppercase();
    let (o, infos, _) = fsmo::overview(conn, base_dn).await?;
    let pdc = o.roles.iter().find(|h| h.role == Role::Pdc && !h.missing && !h.gone).map(|h| h.dc.clone()).unwrap_or_default();
    let (domain, user) = who_am_i(conn).await?;
    let realm = ldap::base_dn_to_domain(base_dn).to_lowercase();
    let folder = gpo_folder(&realm, &guid);
    let mut reads = tokio::task::JoinSet::new();
    for (i, dc) in infos.iter().enumerate() {
        let job = read_one_dc_full(server.clone(), dc.dns_host_name.clone(), domain.clone(), user.clone(), folder.clone());
        reads.spawn(async move { (i, job.await) });
    }
    let mut read: Vec<Option<drift::Full>> = vec![None; infos.len()];
    while let Some(done) = reads.join_next().await {
        if let Ok((i, f)) = done {
            read[i] = Some(f);
        }
    }
    let mut dcs: Vec<drift::FullDc> = infos
        .iter()
        .zip(read)
        .map(|(d, f)| drift::FullDc {
            name: d.name.clone(),
            full: f.unwrap_or_else(|| drift::Full::Unreadable("Reading it stopped unexpectedly.".to_string())),
        })
        .collect();
    dcs.sort_by_key(|d| (!d.name.eq_ignore_ascii_case(&pdc), d.name.to_lowercase()));
    let sids: std::collections::HashSet<String> = dcs
        .iter()
        .filter_map(|d| match &d.full {
            drift::Full::Read(items) => Some(items),
            _ => None,
        })
        .flat_map(|items| items.values())
        .filter_map(|i| i.access.as_ref().ok())
        .flat_map(|a| a.sids().cloned())
        .collect();
    let names = crate::delegation::trustees(conn, base_dn, &sids).await.into_iter().map(|(sid, who)| (sid, who.name)).collect();
    Ok(drift::full_report(&guid, &gpo.display_name, &dcs, &names, HASH_LIMIT))
}

// ── permissions Windows cannot read ─────────────────────────────────────────

impl Share {
    /// In `root` and everything inside it, rewrite each access list that
    /// Windows refuses (see [`Descriptor::windows_rejects`]) in the form it
    /// reads, and check that the DC kept it. Only the DACL is written, with
    /// the same entries. Links are never followed. `root` itself goes last:
    /// it is what the SYSVOL check looks at, so a repair that stops half way
    /// is still found and can be run again. Returns how many files and
    /// folders were rewritten.
    async fn repair_for_windows(&mut self, root: &str) -> LdapResult<usize> {
        let mut paths = vec![root.to_string()];
        let mut pending = vec![root.to_string()];
        while let Some(dir) = pending.pop() {
            let entries = self.client.list_directory(&mut self.tree, &dir).await.map_err(|e| format!("{dir}: {e}"))?;
            for e in entries {
                if e.name == "." || e.name == ".." || e.is_link() {
                    continue;
                }
                if e.name.contains(['\\', '/']) {
                    return Err(format!("{dir} holds a name EasyDC will not read: {}", e.name));
                }
                let path = format!("{dir}/{}", e.name);
                if e.is_directory {
                    pending.push(path.clone());
                }
                paths.push(path);
                if paths.len() > MAX_ENTRIES {
                    return Err(format!("{root} holds more than {MAX_ENTRIES} files and folders, so EasyDC did not change it."));
                }
            }
        }
        let mut rewritten = 0;
        // A folder is listed before what is in it, so backwards is inside first.
        for path in paths.into_iter().rev() {
            let found = self.read_descriptor(&path).await?;
            if !found.windows_rejects() {
                continue;
            }
            let wanted = found.readable_by_windows();
            self.set_security(&path, &wanted, DACL_ONLY, READ_CONTROL | WRITE_DAC).await?;
            let kept = self.read_descriptor(&path).await?;
            if kept.windows_rejects() || !kept.same_access(&wanted) || kept.dacl_protected() != wanted.dacl_protected() {
                return Err(format!("{path} did not keep the rewritten permissions."));
            }
            rewritten += 1;
        }
        Ok(rewritten)
    }
}

/// Rewrite one GPO's permissions that Windows cannot read, on every DC that
/// holds its folder, one DC at a time. Who has which rights does not change.
/// Returns what was done on each DC.
pub async fn repair_for_windows(server: &Server, conn: &mut ldap3::Ldap, base_dn: &str, guid: &str) -> LdapResult<String> {
    if !is_guid(guid) {
        return Err("That is not a GPO's GUID.".to_string());
    }
    let gpos = ldap::list_gpos(conn, base_dn).await?;
    if !gpos.iter().any(|g| g.guid_url.eq_ignore_ascii_case(guid)) {
        return Err("There is no GPO with that GUID in the directory.".to_string());
    }
    let (_, infos, _) = fsmo::overview(conn, base_dn).await?;
    let (domain, user) = who_am_i(conn).await?;
    let realm = ldap::base_dn_to_domain(base_dn).to_lowercase();
    let folder = gpo_folder(&realm, &guid.to_uppercase());
    let (mut done, mut failed) = (Vec::new(), Vec::new());
    for dc in &infos {
        let repair = async {
            if dc.dns_host_name.is_empty() {
                return Err("it has no DNS name in the directory, so EasyDC cannot reach it.".to_string());
            }
            let mut share = Share::connect(server, &dc.dns_host_name, &domain, &user).await?;
            let result = match share.is_folder(&folder).await {
                Ok(true) => share.repair_for_windows(&folder).await.map(Some),
                Ok(false) => Ok(None),
                Err(e) => Err(e),
            };
            share.close().await;
            result
        };
        match tokio::time::timeout(FULL_WAIT, repair).await {
            Ok(Ok(Some(0))) => done.push(format!("{}: nothing to rewrite", dc.name)),
            Ok(Ok(Some(1))) => done.push(format!("{}: 1 file or folder rewritten", dc.name)),
            Ok(Ok(Some(n))) => done.push(format!("{}: {n} files and folders rewritten", dc.name)),
            Ok(Ok(None)) => done.push(format!("{}: no folder", dc.name)),
            Ok(Err(e)) => failed.push(format!("{}: {e}", dc.name)),
            Err(_) => failed.push(format!("{}: it did not finish within {} seconds", dc.name, FULL_WAIT.as_secs())),
        }
    }
    if !failed.is_empty() {
        let mut message = format!("The permissions were not repaired everywhere. {}.", failed.join("; "));
        if !done.is_empty() {
            message.push_str(&format!(" Done: {}.", done.join("; ")));
        }
        return Err(message);
    }
    Ok(done.join("; "))
}

/// Give a GPO's folder and its GPT.INI on the PDC emulator the permissions
/// EasyDC 0.6.0 to 0.7.3 wrote, which Windows cannot read. Only for tests.
#[cfg(test)]
pub async fn write_as_0_6(server: &Server, conn: &mut ldap3::Ldap, base_dn: &str, guid: &str) -> LdapResult<()> {
    let guid = guid.to_uppercase();
    let mut t = open_pdc(server, conn, base_dn).await?;
    let gpo_dn = format!("CN={{{guid}}},CN=Policies,CN=System,{base_dn}");
    let old = ldap::gpo_descriptor(&mut t.ldap, &gpo_dn).await?.as_written_by_0_6();
    let folder = gpo_folder(&t.realm, &guid);
    let mut result = Ok(());
    for path in [folder.clone(), format!("{folder}/GPT.INI")] {
        result = result.and(t.share.set_descriptor(&path, &old).await);
    }
    let kept = t.share.read_descriptor(&folder).await;
    t.share.close().await;
    result?;
    if !kept?.windows_rejects() {
        return Err(format!("{} did not keep the old permissions on {folder}.", t.dc));
    }
    Ok(())
}

/// The PDC emulator, over LDAP and SMB.
struct OnPdc {
    ldap: ldap3::Ldap,
    share: Share,
    dc: String,
    realm: String,
}

async fn open_pdc(server: &Server, conn: &mut ldap3::Ldap, base_dn: &str) -> LdapResult<OnPdc> {
    let (o, infos, _) = fsmo::overview(conn, base_dn).await?;
    let holder = o.roles.iter().find(|h| h.role == Role::Pdc).ok_or("EasyDC could not find the PDC emulator.")?;
    if holder.missing || holder.dc.is_empty() || holder.gone {
        return Err("The GPO's folder goes on the PDC emulator, and no running DC holds that role. Take the role on a DC first.".to_string());
    }
    let dc = infos
        .iter()
        .find(|d| d.name.eq_ignore_ascii_case(&holder.dc))
        .ok_or_else(|| format!("{} is not in the list of DCs.", holder.dc))?;
    let mut ldap = fsmo::connect_to(server, dc).await?;
    let (domain, user) = who_am_i(&mut ldap).await?;
    let mut share = Share::connect(server, &dc.dns_host_name, &domain, &user).await?;
    let realm = ldap::base_dn_to_domain(base_dn).to_lowercase();
    if !share.is_folder(&format!("{realm}/Policies")).await.map_err(|e| format!("{}: {e}", dc.name))? {
        return Err(format!("{} has no {realm}/Policies folder in its sysvol share.", dc.name));
    }
    Ok(OnPdc { ldap, share, dc: dc.name.clone(), realm })
}

async fn fill_folder(t: &mut OnPdc, gpo_dn: &str, folder: &str) -> LdapResult<()> {
    let wanted = ldap::gpo_descriptor(&mut t.ldap, gpo_dn).await?.for_gpo_folder();
    t.share.set_descriptor(folder, &wanted).await?;
    for sub in ["Machine", "User"] {
        let path = format!("{folder}/{sub}");
        t.share.client.create_directory(&t.share.tree, &path).await.map_err(|e| format!("{path}: {e}"))?;
    }
    let ini = format!("{folder}/GPT.INI");
    t.share.client.write_file(&t.share.tree, &ini, GPT_INI).await.map_err(|e| format!("{ini}: {e}"))?;
    // A complete set on everything inside, as `samba-tool ntacl sysvolreset` leaves it.
    for path in [format!("{folder}/Machine"), format!("{folder}/User"), ini] {
        t.share.set_descriptor(&path, &wanted).await?;
    }
    for path in [folder.to_string(), format!("{folder}/Machine"), format!("{folder}/User"), format!("{folder}/GPT.INI")] {
        if !t.share.read_descriptor(&path).await?.same_access(&wanted) {
            return Err(format!("{} did not keep the permissions set on {path}.", t.dc));
        }
    }
    Ok(())
}

/// Create a complete GPO, or nothing: what a failed attempt made is removed.
/// Returns the new GPO's GUID, without braces.
pub async fn create_gpo(server: &Server, conn: &mut ldap3::Ldap, base_dn: &str, display_name: &str) -> LdapResult<String> {
    let mut t = open_pdc(server, conn, base_dn).await.map_err(|e| format!("{display_name} was not created. {e}"))?;
    let guid = ldap::add_gpo_object(&mut t.ldap, base_dn, display_name).await?;
    let gpo_dn = format!("CN={{{guid}}},CN=Policies,CN=System,{base_dn}");
    let folder = gpo_folder(&t.realm, &guid);

    let made = t.share.client.create_directory(&t.share.tree, &folder).await.map_err(|e| format!("{folder}: {e}"));
    let result = match made {
        Err(e) => Err(e),
        Ok(()) => {
            let filled = fill_folder(&mut t, &gpo_dn, &folder).await;
            if filled.is_err()
                && let Err(left) = t.share.remove_tree(&folder).await
            {
                let e = filled.err().unwrap_or_default();
                let _ = ldap::delete_gpo_tree(&mut t.ldap, &gpo_dn).await;
                let _ = t.ldap.unbind().await;
                t.share.close().await;
                return Err(format!("{display_name} was not created: {e} Its unfinished folder is still in SYSVOL: {left}"));
            }
            filled
        }
    };
    if let Err(e) = result {
        let undone = ldap::delete_gpo_tree(&mut t.ldap, &gpo_dn).await;
        let _ = t.ldap.unbind().await;
        t.share.close().await;
        return Err(match undone {
            Ok(()) => format!("{display_name} was not created: {e}"),
            Err(left) => format!("{display_name} was not created: {e} Its directory object {guid} is still there: {left}"),
        });
    }
    let _ = t.ldap.unbind().await;
    t.share.close().await;
    Ok(guid)
}

/// The GUID in capitals, if a GPO with it may be deleted at all.
fn deletable(guid: &str) -> LdapResult<String> {
    let guid = guid.to_uppercase();
    if !is_guid(&guid) {
        return Err("That is not a GPO's ID.".to_string());
    }
    if is_default_gpo(&guid) {
        return Err("The Default Domain Policy and Default Domain Controllers Policy cannot be deleted: the domain relies on them.".to_string());
    }
    Ok(guid)
}

/// Why a GPO with these links may not be deleted.
fn still_linked(links: &[ldap::GpoLink]) -> Option<String> {
    if links.is_empty() {
        return None;
    }
    let places: Vec<String> =
        links.iter().map(|l| if l.site { format!("the site {}", l.ou_name) } else { l.ou_name.clone() }).collect();
    let mut why = format!("The GPO was not deleted: it is still linked to {}. Unlink it first.", places.join(", "));
    if links.iter().any(|l| l.site) {
        why.push_str(" EasyDC cannot remove a link on a site yet: use GPMC, or samba-tool gpo dellink on a DC.");
    }
    Some(why)
}

/// Delete a GPO and its folder. The object goes first: a folder left behind
/// does no harm, while an object whose folder is gone fails on every client.
pub async fn delete_gpo(server: &Server, conn: &mut ldap3::Ldap, base_dn: &str, guid: &str) -> LdapResult<()> {
    let guid = deletable(guid)?;
    let gpo_dn = format!("CN={{{guid}}},CN=Policies,CN=System,{base_dn}");
    let links = ldap::list_gpo_links(conn, base_dn, &gpo_dn).await.map_err(|e| format!("The GPO was not deleted. {e}"))?;
    if let Some(why) = still_linked(&links) {
        return Err(why);
    }
    match open_pdc(server, conn, base_dn).await {
        Ok(mut t) => {
            let result = async {
                ldap::delete_gpo_tree(&mut t.ldap, &gpo_dn).await?;
                let folder = gpo_folder(&t.realm, &guid);
                let there = t.share.is_folder(&folder).await;
                if there.map_err(|e| format!("The GPO was deleted, but EasyDC could not check for its folder in SYSVOL on {}: {e}", t.dc))? {
                    t.share
                        .remove_tree(&folder)
                        .await
                        .map_err(|e| format!("The GPO was deleted, but part of its folder is still in SYSVOL on {}: {e}", t.dc))?;
                }
                Ok(())
            }
            .await;
            let _ = t.ldap.unbind().await;
            t.share.close().await;
            result
        }
        // A GPO from an older EasyDC is a bare object with no folder to remove.
        Err(e) => {
            if ldap::gpo_has_children(conn, &gpo_dn).await? {
                return Err(format!("The GPO was not deleted, because its folder in SYSVOL cannot be removed. {e}"));
            }
            ldap::delete_gpo_tree(conn, &gpo_dn).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_real_guid_names_a_folder() {
        assert!(is_guid("31B2F340-016D-11D2-945F-00C04FB984F9"));
        assert!(is_guid("31b2f340-016d-11d2-945f-00c04fb984f9"));
        for bad in [
            "",
            "..",
            "..\\..\\etc",
            "31B2F340-016D-11D2-945F-00C04FB984F",
            "31B2F340-016D-11D2-945F-00C04FB984F99",
            "31B2F340x016D-11D2-945F-00C04FB984F9",
            "{1B2F340-016D-11D2-945F-00C04FB984F9",
            "31B2F340-016D-11D2-945F-00C04FB98/F9",
            "31B2F340-016D-11D2-945F-00C04FB98\\F9",
            "G1B2F340-016D-11D2-945F-00C04FB984F9",
        ] {
            assert!(!is_guid(bad), "{bad}");
        }
    }

    #[test]
    fn the_default_gpos_are_known_in_any_case() {
        assert!(is_default_gpo("31b2f340-016d-11d2-945f-00c04fb984f9"));
        assert!(is_default_gpo("6AC1786C-016F-11D2-945F-00C04fB984F9"));
        assert!(!is_default_gpo("11111111-016D-11D2-945F-00C04FB984F9"));
    }

    #[test]
    fn the_default_gpos_and_odd_ids_are_never_deleted() {
        assert!(deletable("31b2f340-016d-11d2-945f-00c04fb984f9").unwrap_err().contains("Default Domain Policy"));
        assert!(deletable("6AC1786C-016F-11D2-945F-00C04FB984F9").is_err());
        assert!(deletable("../../easydc").is_err());
        assert_eq!(deletable("43bba07e-2e3b-4d2a-a627-6968dc431dd8").unwrap(), "43BBA07E-2E3B-4D2A-A627-6968DC431DD8");
    }

    #[test]
    fn a_gpo_linked_to_an_ou_or_a_site_is_not_deleted() {
        let link = |name: &str, site: bool, link_flags: u8| ldap::GpoLink {
            ou_dn: String::new(),
            ou_name: name.into(),
            site,
            link_flags,
            link_status: String::new(),
        };
        assert_eq!(still_linked(&[]), None);
        let ou = still_linked(&[link("Sales", false, 0)]).unwrap();
        assert!(ou.contains("still linked to Sales.") && !ou.contains("dellink"), "{ou}");
        let both = still_linked(&[link("Sales", false, 0), link("Paris", true, 0)]).unwrap();
        assert!(both.contains("Sales, the site Paris.") && both.contains("samba-tool gpo dellink"), "{both}");
        assert!(still_linked(&[link("Paris", true, 1)]).is_some(), "a disabled link counts too");
    }

    #[test]
    fn the_folder_is_under_policies() {
        assert_eq!(gpo_folder("lab.test", "ABC"), "lab.test/Policies/{ABC}");
    }

    #[test]
    fn the_bind_account_is_read_from_the_dc() {
        assert_eq!(parse_whoami("u:LAB\\Administrator"), Some(("LAB".into(), "Administrator".into())));
        for bad in ["", "u:", "u:LAB", "dn:CN=Administrator", "u:\\x", "u:LAB\\"] {
            assert_eq!(parse_whoami(bad), None, "{bad}");
        }
    }
}
