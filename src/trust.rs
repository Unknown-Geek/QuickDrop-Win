#![allow(dead_code)] // Wired into NearbyConnection in Step 3+.

//! Trusted device store and pending QR pairing confirmation.
//!
//! Mirrors `TrustStore.swift`: trusted certificates are keyed by the
//! lowercase hex key ID and optionally carry feature grants
//! (`notification_sync`, `clipboard_sync`). Pending pairing confirmations live
//! in memory with a five minute TTL and are single-use.

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use prost::Message;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::crypto::{hex_encode, sha256};
use crate::error::{NearbyError, Result};
use crate::model::{PairingUseCase, RemoteDeviceInfo};
use crate::proto::nearby_sharing::PublicCertificate;
use crate::storage;

pub const PENDING_PAIRING_TTL: Duration = Duration::from_secs(5 * 60);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustedCertificate {
    pub device: RemoteDeviceInfo,
    /// Milliseconds since the Unix epoch (matches Swift's `Date` encoding
    /// semantics closely enough for display/sorting).
    pub creation_date_ms: i64,
    pub certificate_data: Vec<u8>,
    pub granted_use_cases: HashSet<PairingUseCase>,
}

impl TrustedCertificate {
    pub fn certificate(&self) -> Result<PublicCertificate> {
        PublicCertificate::decode(self.certificate_data.as_slice())
            .map_err(|_| NearbyError::protocol("stored certificate is corrupted"))
    }

    pub fn with_granted_use_case(&self, use_case: PairingUseCase) -> Self {
        let mut next = self.clone();
        next.granted_use_cases.insert(use_case);
        next
    }
}

struct PendingPairingTrust {
    use_case: PairingUseCase,
    pin_hash: Vec<u8>,
    created_at: Instant,
}

pub struct TrustStore {
    certificates: RwLock<HashMap<String, TrustedCertificate>>,
    pending: Mutex<HashMap<String, PendingPairingTrust>>,
    path: Option<PathBuf>,
    persist_lock: Mutex<()>,
    changes: broadcast::Sender<()>,
}

fn lock_mutex<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn lock_read<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn lock_write<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn read_certificates(path: &Path) -> Result<HashMap<String, TrustedCertificate>> {
    let raw = match std::fs::read(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(HashMap::new()),
        Err(e) => {
            return Err(NearbyError::InputOutput(format!(
                "failed to read trust store {}: {e}",
                path.display()
            )));
        }
    };
    let plain = storage::unprotect(&raw)?;
    serde_json::from_slice::<HashMap<String, TrustedCertificate>>(&plain).map_err(|e| {
        NearbyError::protocol(format!(
            "failed to parse trust store {}: {e}",
            path.display()
        ))
    })
}

fn persist_certificates(path: &Path, certs: &HashMap<String, TrustedCertificate>) -> Result<()> {
    let json = serde_json::to_vec(certs)
        .map_err(|e| NearbyError::protocol(format!("failed to serialize trust store: {e}")))?;
    let protected = storage::protect(&json)?;
    storage::write_atomic(path, &protected)
}

/// Cross-process advisory lock held while a persistent trust store is being
/// read-modified-written. Released automatically when the handle is dropped.
struct TrustFileLock(File);

impl TrustFileLock {
    fn acquire(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            storage::ensure_dir(parent)?;
        }
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("trusted_devices.bin");
        let lock_path = path.with_file_name(format!("{file_name}.lock"));
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| {
                NearbyError::InputOutput(format!(
                    "failed to open trust store lock {}: {e}",
                    lock_path.display()
                ))
            })?;
        file.lock().map_err(|e| {
            NearbyError::InputOutput(format!(
                "failed to lock trust store {}: {e}",
                lock_path.display()
            ))
        })?;
        Ok(Self(file))
    }
}

impl Drop for TrustFileLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

impl TrustStore {
    pub fn load(path: &Path) -> Result<Self> {
        let certificates = read_certificates(path)?;
        let (changes, _) = broadcast::channel(16);
        Ok(Self {
            certificates: RwLock::new(certificates),
            pending: Mutex::new(HashMap::new()),
            path: Some(path.to_path_buf()),
            persist_lock: Mutex::new(()),
            changes,
        })
    }

    pub fn in_memory() -> Self {
        let (changes, _) = broadcast::channel(16);
        Self {
            certificates: RwLock::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            path: None,
            persist_lock: Mutex::new(()),
            changes,
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<()> {
        self.changes.subscribe()
    }

    fn notify_changed(&self) {
        let _ = self.changes.send(());
    }

    /// Re-reads the persisted trust store, picking up pairing changes written
    /// by another process (for example a one-shot CLI command). Returns `true`
    /// when the in-memory view changed.
    pub fn reload_from_disk(&self) -> Result<bool> {
        let Some(path) = &self.path else {
            return Ok(false);
        };
        let _persist_guard = lock_mutex(&self.persist_lock);
        let certs = read_certificates(path)?;
        let changed = {
            let mut current = lock_write(&self.certificates);
            if *current == certs {
                false
            } else {
                *current = certs;
                true
            }
        };
        if changed {
            self.notify_changed();
        }
        Ok(changed)
    }

    /// Applies `mutate` to the latest on-disk trust map under an inter-process
    /// lock, persists it atomically, and then updates the in-memory map.
    fn update_certificates<F>(&self, mutate: F)
    where
        F: FnOnce(&mut HashMap<String, TrustedCertificate>) -> bool,
    {
        let _persist_guard = lock_mutex(&self.persist_lock);
        let Some(path) = &self.path else {
            let mut certs = lock_write(&self.certificates);
            let changed = mutate(&mut certs);
            drop(certs);
            if changed {
                self.notify_changed();
            }
            return;
        };
        let _file_lock = match TrustFileLock::acquire(path) {
            Ok(lock) => lock,
            Err(e) => {
                tracing::warn!("failed to lock trust store for update: {e}");
                return;
            }
        };
        let mut certs = match read_certificates(path) {
            Ok(certs) => certs,
            Err(e) => {
                tracing::warn!("failed to read trust store before update: {e}");
                return;
            }
        };
        if !mutate(&mut certs) {
            return;
        }
        if let Err(e) = persist_certificates(path, &certs) {
            tracing::warn!("failed to persist trust store: {e}");
        }
        *lock_write(&self.certificates) = certs;
        self.notify_changed();
    }

    pub fn find_trusted_key(&self, secret_id_hash: &[u8]) -> Option<Vec<u8>> {
        let key = hex_encode(secret_id_hash);
        lock_read(&self.certificates)
            .get(&key)
            .map(|cert| cert.certificate_data.clone())
    }

    pub fn find_trusted_key_hex(&self, secret_id_hex: &str) -> Option<Vec<u8>> {
        let normalized = normalize_hex(secret_id_hex)?;
        lock_read(&self.certificates)
            .get(&normalized)
            .map(|cert| cert.certificate_data.clone())
    }

    pub fn trusted_certificate(&self, secret_id_hex: &str) -> Option<TrustedCertificate> {
        let normalized = normalize_hex(secret_id_hex)?;
        lock_read(&self.certificates).get(&normalized).cloned()
    }

    pub fn trusted_certificates(&self) -> Vec<(String, TrustedCertificate)> {
        let mut list: Vec<_> = lock_read(&self.certificates)
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        list.sort_by(|a, b| a.1.device.display_name().cmp(b.1.device.display_name()));
        list
    }

    pub fn add_trusted(
        &self,
        certificate: &PublicCertificate,
        device: &RemoteDeviceInfo,
        granted_use_cases: &[PairingUseCase],
    ) {
        let Ok(certificate_data) = encode_certificate(certificate) else {
            return;
        };
        let Some(secret_id) = certificate.secret_id.as_deref() else {
            return;
        };
        let fingerprint = hex_encode(secret_id);
        self.update_certificates(|certs| {
            let existing = certs.get(&fingerprint);
            let creation_date_ms = existing.map(|c| c.creation_date_ms).unwrap_or_else(now_ms);
            let mut grants = existing
                .map(|c| c.granted_use_cases.clone())
                .unwrap_or_default();
            grants.extend(granted_use_cases.iter().copied());
            certs.insert(
                fingerprint.clone(),
                TrustedCertificate {
                    device: device.clone(),
                    creation_date_ms,
                    certificate_data,
                    granted_use_cases: grants,
                },
            );
            true
        });
    }

    /// Stores a pending trust entry after the user accepted a QR pairing setup.
    pub fn register_pending_pairing_trust(
        &self,
        secret_id_hex: &str,
        pin_code: &str,
        use_case: PairingUseCase,
    ) {
        let Some(normalized) = normalize_hex(secret_id_hex) else {
            return;
        };
        let trimmed_pin = pin_code.trim();
        if trimmed_pin.is_empty() {
            return;
        }
        let pin_hash = sha256(trimmed_pin.as_bytes()).to_vec();
        lock_mutex(&self.pending).insert(
            normalized,
            PendingPairingTrust {
                use_case,
                pin_hash,
                created_at: Instant::now(),
            },
        );
    }

    /// Consumes a pending pairing entry (single use, even on mismatch) and
    /// validates its TTL, use case and pin hash.
    pub fn confirm_pending_pairing_trust(
        &self,
        secret_id_hex: &str,
        use_case: PairingUseCase,
        pin_hash: &[u8],
    ) -> bool {
        let Some(normalized) = normalize_hex(secret_id_hex) else {
            return false;
        };
        if pin_hash.is_empty() {
            return false;
        }
        let Some(pending) = lock_mutex(&self.pending).remove(&normalized) else {
            return false;
        };
        if pending.created_at.elapsed() > PENDING_PAIRING_TTL {
            return false;
        }
        if pending.use_case != use_case {
            return false;
        }
        constant_time_eq(&pending.pin_hash, pin_hash)
    }

    pub fn clear_pending_pairing_trust(&self, secret_id_hex: &str) {
        if let Some(normalized) = normalize_hex(secret_id_hex) {
            lock_mutex(&self.pending).remove(&normalized);
        }
    }

    pub fn grant_use_case(&self, use_case: PairingUseCase, secret_id_hex: &str) {
        let Some(normalized) = normalize_hex(secret_id_hex) else {
            return;
        };
        self.update_certificates(|certs| {
            let Some(existing) = certs.get(&normalized).cloned() else {
                return false;
            };
            certs.insert(normalized.clone(), existing.with_granted_use_case(use_case));
            true
        });
    }

    pub fn has_use_case_grant(
        &self,
        use_case: PairingUseCase,
        secret_id_hex: Option<&str>,
    ) -> bool {
        let Some(normalized) = secret_id_hex.and_then(normalize_hex) else {
            return false;
        };
        lock_read(&self.certificates)
            .get(&normalized)
            .is_some_and(|c| c.granted_use_cases.contains(&use_case))
    }

    pub fn remove_trusted(&self, secret_id_hex: &str) {
        let Some(normalized) = normalize_hex(secret_id_hex) else {
            return;
        };
        self.update_certificates(|certs| certs.remove(&normalized).is_some());
    }
}

pub fn encode_certificate(certificate: &PublicCertificate) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(certificate.encoded_len());
    certificate
        .encode(&mut buf)
        .map_err(|e| NearbyError::protocol(format!("failed to encode certificate: {e}")))?;
    Ok(buf)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn normalize_hex(value: &str) -> Option<String> {
    let normalized = value.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        None
    } else {
        Some(normalized)
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::DeviceType;

    fn device() -> RemoteDeviceInfo {
        RemoteDeviceInfo::new(
            Some("Phone".into()),
            Some(DeviceType::Phone),
            None,
            true,
            None,
            false,
            false,
        )
    }

    fn cert(id: u8) -> PublicCertificate {
        PublicCertificate {
            secret_id: Some(vec![id; 6]),
            public_key: Some(vec![1, 2, 3]),
            ..Default::default()
        }
    }

    #[test]
    fn add_find_and_remove_trusted_certificate() {
        let store = TrustStore::in_memory();
        let cert = cert(0xaa);
        store.add_trusted(&cert, &device(), &[]);
        let key = store.find_trusted_key(&[0xaa; 6]).unwrap();
        assert_eq!(key, encode_certificate(&cert).unwrap());
        assert!(store.trusted_certificate(&"AA".repeat(6)).is_some());
        store.remove_trusted(&"aa".repeat(6));
        assert!(store.find_trusted_key(&[0xaa; 6]).is_none());
    }

    #[test]
    fn grants_are_merged_and_preserved_on_re_add() {
        let store = TrustStore::in_memory();
        let cert = cert(0xbb);
        store.add_trusted(&cert, &device(), &[]);
        let id = "bb".repeat(6);
        assert!(!store.has_use_case_grant(PairingUseCase::ClipboardSync, Some(&id)));
        store.grant_use_case(PairingUseCase::ClipboardSync, &id);
        assert!(store.has_use_case_grant(PairingUseCase::ClipboardSync, Some(&id)));
        assert!(!store.has_use_case_grant(PairingUseCase::NotificationSync, Some(&id)));
        store.add_trusted(&cert, &device(), &[PairingUseCase::NotificationSync]);
        assert!(store.has_use_case_grant(PairingUseCase::ClipboardSync, Some(&id)));
        assert!(store.has_use_case_grant(PairingUseCase::NotificationSync, Some(&id)));
        assert!(!store.has_use_case_grant(PairingUseCase::ClipboardSync, None));
        assert!(!store.has_use_case_grant(PairingUseCase::ClipboardSync, Some("unknown")));
    }

    #[test]
    fn pending_pairing_is_single_use_and_validates_inputs() {
        let store = TrustStore::in_memory();
        let id = "cc".repeat(6);
        let token = "pairing-token";
        store.register_pending_pairing_trust(&id, token, PairingUseCase::ClipboardSync);
        let pin_hash = sha256(token.as_bytes());
        // Wrong use case consumes the entry.
        assert!(!store.confirm_pending_pairing_trust(
            &id,
            PairingUseCase::NotificationSync,
            &pin_hash
        ));
        assert!(!store.confirm_pending_pairing_trust(
            &id,
            PairingUseCase::ClipboardSync,
            &pin_hash
        ));

        // Wrong pin also consumes.
        store.register_pending_pairing_trust(&id, token, PairingUseCase::ClipboardSync);
        assert!(!store.confirm_pending_pairing_trust(
            &id,
            PairingUseCase::ClipboardSync,
            &sha256(b"wrong")
        ));
        assert!(!store.confirm_pending_pairing_trust(
            &id,
            PairingUseCase::ClipboardSync,
            &pin_hash
        ));

        // Correct confirmation succeeds once.
        store.register_pending_pairing_trust(
            &id,
            &format!("  {token}  "),
            PairingUseCase::ClipboardSync,
        );
        assert!(store.confirm_pending_pairing_trust(&id, PairingUseCase::ClipboardSync, &pin_hash));
        assert!(!store.confirm_pending_pairing_trust(
            &id,
            PairingUseCase::ClipboardSync,
            &pin_hash
        ));
    }

    #[test]
    fn clear_pending_pairing_trust_discards_entry() {
        let store = TrustStore::in_memory();
        let id = "dd".repeat(6);
        store.register_pending_pairing_trust(&id, "tok", PairingUseCase::NotificationSync);
        store.clear_pending_pairing_trust(&id);
        assert!(!store.confirm_pending_pairing_trust(
            &id,
            PairingUseCase::NotificationSync,
            &sha256(b"tok")
        ));
    }

    #[test]
    fn persistence_round_trip() {
        let dir = std::env::temp_dir().join(format!("quickdrop-trust-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("trusted.bin");
        {
            let store = TrustStore::load(&path).unwrap();
            store.add_trusted(&cert(0xee), &device(), &[PairingUseCase::ClipboardSync]);
        }
        let loaded = TrustStore::load(&path).unwrap();
        assert!(loaded.has_use_case_grant(PairingUseCase::ClipboardSync, Some(&"ee".repeat(6))));
        let raw = std::fs::read(&path).unwrap();
        assert_eq!(&raw[..4], b"QDP1");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remove_trusted_persists_deletion_and_notifies_subscribers() {
        let dir = std::env::temp_dir().join(format!(
            "quickdrop-trust-remove-test-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("trusted_devices.bin");
        let id_a = "11".repeat(6);
        let id_b = "22".repeat(6);

        let store = TrustStore::load(&path).unwrap();
        let mut rx = store.subscribe();
        store.add_trusted(&cert(0x11), &device(), &[PairingUseCase::ClipboardSync]);
        store.add_trusted(&cert(0x22), &device(), &[PairingUseCase::NotificationSync]);
        assert!(rx.try_recv().is_ok());
        assert!(rx.try_recv().is_ok());

        store.remove_trusted(&id_a.to_ascii_uppercase());
        assert!(rx.try_recv().is_ok());
        assert!(store.trusted_certificate(&id_a).is_none());
        assert!(store.trusted_certificate(&id_b).is_some());

        // Reloading from disk confirms removal persisted without losing other devices.
        let reloaded = TrustStore::load(&path).unwrap();
        assert!(reloaded.trusted_certificate(&id_a).is_none());
        assert!(reloaded.has_use_case_grant(PairingUseCase::NotificationSync, Some(&id_b)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_trust_store_returns_error_and_preserves_file() {
        let dir =
            std::env::temp_dir().join(format!("quickdrop-trust-corrupt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("trusted.bin");
        std::fs::write(&path, b"not-valid-json").unwrap();
        assert!(TrustStore::load(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"not-valid-json");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_stores_merge_updates_and_reload_sees_them() {
        let dir =
            std::env::temp_dir().join(format!("quickdrop-trust-merge-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("trusted.bin");
        let store_a = TrustStore::load(&path).unwrap();
        let store_b = TrustStore::load(&path).unwrap();
        store_a.add_trusted(&cert(0x11), &device(), &[]);
        store_b.add_trusted(&cert(0x22), &device(), &[]);

        let on_disk = TrustStore::load(&path).unwrap();
        assert!(on_disk.find_trusted_key(&[0x11; 6]).is_some());
        assert!(on_disk.find_trusted_key(&[0x22; 6]).is_some());

        assert!(store_a.reload_from_disk().unwrap());
        assert!(store_a.find_trusted_key(&[0x22; 6]).is_some());
        assert!(!store_a.reload_from_disk().unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn re_add_preserves_creation_date() {
        let store = TrustStore::in_memory();
        let id = "ff".repeat(6);
        store.add_trusted(&cert(0xff), &device(), &[PairingUseCase::ClipboardSync]);
        let created = store.trusted_certificate(&id).unwrap().creation_date_ms;
        std::thread::sleep(Duration::from_millis(5));
        store.add_trusted(&cert(0xff), &device(), &[PairingUseCase::NotificationSync]);
        let after = store.trusted_certificate(&id).unwrap();
        assert_eq!(after.creation_date_ms, created);
        assert!(after
            .granted_use_cases
            .contains(&PairingUseCase::ClipboardSync));
        assert!(after
            .granted_use_cases
            .contains(&PairingUseCase::NotificationSync));
    }
}
