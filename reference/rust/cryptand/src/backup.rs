//! `13-operations.md` §2 — online full backup, incremental backup and restore.
//!
//! Most of it is unusually cheap because **segments are immutable and
//! identified by a never-reused id**, which turns online backup, incremental
//! backup and point-in-time recovery into bookkeeping rather than machinery.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use crate::container::{page_type, Durability, PageHeader, Profile, Superblock, SUPERBLOCK_BYTES};
use crate::convert::{ConfirmDecrypt, ConvertApi};
use crate::engine::{random_uuid_v4, Engine};
use crate::error::{invalid, Result};
use crate::posio::PosIo;
use crate::security::{make_keyslot, random_bytes};
use crate::spaceapi::Step;

/// §2.1 — two modes for an encrypted database, and an implementation MUST make
/// the caller choose rather than pick one.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum BackupMode {
    /// Plain copy of an unencrypted database.
    Plain,
    /// Copy extents byte for byte. The backup needs the source's
    /// `database_uuid` and keyslots, so its uuid **cannot** change: the copy is
    /// the *same* cryptographic object, so it must keep the same key binding.
    CiphertextCopy,
    /// Decrypt and re-encrypt under a fresh master key and a new
    /// `database_uuid`.
    ReEncrypted { password: Vec<u8> },
    /// An unencrypted backup of an encrypted database — a silent downgrade,
    /// which an implementation MUST refuse unless asked for by name.
    PlaintextDowngrade,
}

#[derive(Clone, Debug, Default)]
pub struct BackupResult {
    pub segments_copied: u64,
    pub vlog_segments_copied: u64,
    pub bytes_copied: u64,
    pub downgraded: bool,
    pub kept_source_uuid: bool,
}

pub trait Backup {
    /// A full copy of the last commit. `dest` is replaced only when the copy is complete.
    fn backup(&mut self, dest: &Path, mode: BackupMode) -> Result<BackupResult>;
    /// Brings an earlier backup at `dest` up to the last commit, writing only
    /// what differs (§2.2). Interrupted, `dest` opens as nothing at all.
    fn backup_incremental(&mut self, dest: &Path) -> Result<BackupResult>;
}

impl Backup for Engine {
    fn backup(&mut self, dest: &Path, mode: BackupMode) -> Result<BackupResult> {
        let encrypted = self.sb.cipher != 0;
        match (&mode, encrypted) {
            (BackupMode::Plain, true) => {
                return invalid(
                    "an unencrypted backup of an encrypted database is a silent downgrade; \
                     ask for BackupMode::PlaintextDowngrade by name",
                )
            }
            (BackupMode::Plain, false) | (_, true) => {}
            _ => return invalid("this database is not encrypted; use BackupMode::Plain"),
        }
        self.refuse_own_path(dest)?;
        let converts = matches!(mode, BackupMode::PlaintextDowngrade | BackupMode::ReEncrypted { .. });
        if converts && !self.checkpoint_commits().is_empty() {
            return invalid("a backup that changes the encryption refuses while checkpoints exist; drop them first");
        }
        let tmp = suffixed(dest, ".backup");
        let _ = std::fs::remove_file(&tmp);
        let r = self.backup_to(&tmp, &mode, converts);
        let r = r.and_then(|r| std::fs::rename(&tmp, dest).map(|_| r).map_err(Into::into));
        if converts {
            let _ = std::fs::remove_file(crate::multiproc::sidecar_path(&tmp));
        }
        if r.is_err() {
            let _ = std::fs::remove_file(&tmp);
        } else if let Some(Ok(d)) = dest.parent().map(File::open) {
            let _ = d.sync_all(); // the rename itself, durable
        }
        r
    }

    fn backup_incremental(&mut self, dest: &Path) -> Result<BackupResult> {
        if !dest.exists() {
            let mode = if self.sb.cipher != 0 { BackupMode::CiphertextCopy } else { BackupMode::Plain };
            return self.backup(dest, mode);
        }
        self.refuse_own_path(dest)?;
        let f = OpenOptions::new().read(true).write(true).open(dest)?;
        // An encrypted copy is the source's own cryptographic object; any
        // other keeps the uuid it was given, never the source's (§2.1).
        let mut uuid = self.sb.database_uuid;
        if self.sb.cipher == 0 {
            let mut head = vec![0u8; SUPERBLOCK_BYTES];
            let had = f.read_exact_at(&mut head, 0).ok().and_then(|_| Superblock::parse(&head).ok());
            uuid = match had {
                Some(s) if s.cipher == 0 && s.database_uuid != uuid => s.database_uuid,
                _ => random_uuid_v4(),
            };
        }
        let mut r = self.copy_last_commit(&f, |sb| sb.database_uuid = uuid)?;
        r.kept_source_uuid = self.sb.cipher != 0;
        Ok(r)
    }
}

impl Engine {
    fn refuse_own_path(&self, dest: &Path) -> Result<()> {
        let own = self.pager.path.as_ref().and_then(|p| p.canonicalize().ok());
        if own.is_some() && own == dest.canonicalize().ok() {
            return invalid("a backup cannot overwrite its own source");
        }
        Ok(())
    }

    fn backup_to(&mut self, tmp: &Path, mode: &BackupMode, converts: bool) -> Result<BackupResult> {
        let f = OpenOptions::new().read(true).write(true).create_new(true).open(tmp)?;
        crate::pager::chmod_owner_only(tmp)?;
        if !converts {
            let keep = *mode == BackupMode::CiphertextCopy;
            let mut r = self.copy_last_commit(&f, |sb| {
                if !keep {
                    sb.database_uuid = random_uuid_v4();
                }
            })?;
            r.kept_source_uuid = keep;
            return Ok(r);
        }
        // A ciphertext copy under a throwaway key, then the ordinary
        // decrypt() or key rotation on that copy.
        let Some(ring) = &self.keys else { return invalid("the file is not unlocked") };
        let key = random_bytes::<32>();
        let slot = make_keyslot(ring.master_key(), &ring.database_uuid, 0, &key, 0, 0, 0, 0, "backup")?.encode();
        let mut r = self.copy_last_commit(&f, |sb| {
            sb.keyslots.fill(0);
            sb.keyslots[..slot.len()].copy_from_slice(&slot);
            // 14 §4.1: the copy seals pages under the source's key until it is
            // converted, so its counters must never meet the source's.
            sb.next_nonce |= 1 << 62;
        })?;
        drop(f);
        let mut e = Engine::open(tmp, Some(&key))?;
        if let BackupMode::ReEncrypted { password } = mode {
            let (t, m, p) = (e.profile.argon2_t_cost, e.profile.argon2_m_cost_kib, e.profile.argon2_parallelism);
            let mut e = crate::rotate::rotate_to(e, Some(random_uuid_v4()), password, 1, t, m, p)?;
            e.close(true)?;
            return Ok(r);
        }
        e.decrypt(ConfirmDecrypt::RemoveEncryption)?;
        while e.convert_step()? == Step::More {}
        if e.sb.cipher != 0 {
            return invalid("the copy still holds encrypted data and was discarded");
        }
        e.sb.database_uuid = random_uuid_v4();
        e.commit(Durability::Sync)?;
        e.commit(Durability::Sync)?; // so neither slot keeps the source's uuid
        e.close(true)?;
        r.downgraded = true;
        Ok(r)
    }

    /// §2.1: the pages of the last commit, then a superblock naming them in
    /// both slots. Read from the slot, not from `self.sb`: work since that
    /// commit has moved the counters, and nothing it frees is reused yet.
    /// Pages `f` already holds are not written again. The slots are cleared
    /// first, so an interrupted copy is no database.
    fn copy_last_commit(&mut self, f: &File, edit: impl FnOnce(&mut Superblock)) -> Result<BackupResult> {
        let ps = self.pager.page_size;
        let mut sb = Superblock::parse(&self.pager.read_slot(self.pager.last_slot as u8)?)?;
        edit(&mut sb);
        sb.writer_id = format!("cryptand-rust-backup/{}", env!("CARGO_PKG_VERSION"));
        sb.durability_achieved = Durability::Sync as u8;
        let held = f.metadata()?.len();
        f.write_all_at(&vec![0u8; 2 * ps], 0)?;
        f.sync_all()?;
        let mut r = BackupResult { bytes_copied: 2 * ps as u64, ..Default::default() };
        let mut written = vec![false; sb.page_count as usize];
        let mut old = vec![0u8; ps];
        let step = ((1 << 20) / ps) as u64;
        let mut p = 2;
        while p < sb.page_count {
            let n = step.min(sb.page_count - p);
            let buf = self.pager.read_at(p * ps as u64, n as usize * ps)?;
            for (page, new) in (p..).zip(buf.chunks(ps)) {
                let at = page * ps as u64;
                if at + ps as u64 <= held {
                    f.read_exact_at(&mut old, at)?;
                    if old == new {
                        continue;
                    }
                }
                f.write_all_at(new, at)?;
                written[page as usize] = true;
                r.bytes_copied += ps as u64;
                // Counted from the pages: the engine's own list may be ahead of the commit.
                r.segments_copied += PageHeader::parse(new).is_ok_and(|h| h.page_type == page_type::SEGMENT_HEADER) as u64;
            }
            p += n;
        }
        f.set_len(sb.page_count * ps as u64)?;
        f.sync_all()?;
        let mut image = sb.encode();
        if sb.cipher != 0 {
            let Some(ring) = &self.keys else { return invalid("the file is not unlocked") };
            ring.seal_superblock(&mut image);
        }
        f.write_all_at(&image, 0)?;
        f.write_all_at(&image, ps as u64)?;
        f.sync_all()?;
        r.vlog_segments_copied = self.vlog_stats.values()
            .filter(|s| (s.start_page..s.start_page + s.pages as u64).any(|p| written.get(p as usize) == Some(&true)))
            .count() as u64;
        Ok(r)
    }
}

pub(crate) fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

/// §2.3 — restore is a file copy plus an open, and an implementation MUST run
/// the verification pass over a restored file before reporting success.
pub fn restore(src: &Path, dest: &Path, key: Option<&[u8]>) -> Result<crate::verify::VerifyReport> {
    std::fs::copy(src, dest)?;
    crate::pager::chmod_owner_only(dest)?;
    let mut e = Engine::open(dest, key)?;
    use crate::verify::EngineVerify;
    let r = e.verify()?;
    if !r.of(crate::verify::Class::Corruption).is_empty() {
        return invalid(format!(
            "restored file failed verification with {} corruption findings; \
             a partial restore is a failure, not a file to open in hope",
            r.of(crate::verify::Class::Corruption).len()
        ));
    }
    Ok(r)
}

pub fn default_profile() -> Profile {
    Profile::Desktop
}
