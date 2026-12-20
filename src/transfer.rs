//! File/text/URL/Wi-Fi transfer helpers shared between inbound and outbound
//! sessions.
//!
//! Mirrors the file handling rules in `InboundNearbyConnection.swift` and
//! `OutboundNearbyConnection.swift`, hardened for Windows filenames and path
//! traversal protection.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use crate::error::{NearbyError, Result};
use crate::model::FileMetadata;
use crate::proto::nearby_connections::payload_transfer_frame::payload_chunk::Flags as ChunkFlags;
use crate::proto::nearby_connections::PayloadTransferFrame;
use crate::proto::nearby_sharing::file_metadata::Type as ProtoFileType;

/// Chunk size used when streaming outbound files (matches
/// `OutboundNearbyConnection.swift:622`).
pub const FILE_CHUNK_SIZE: usize = 512 * 1024;

/// Maximum number of files accepted in a single inbound introduction.
const MAX_INCOMING_FILES: usize = 256;

/// Maximum filename length in UTF-16 code units, leaving room for the
/// `" (n)"` collision suffix and the `.part` suffix on Windows.
const MAX_FILENAME_UTF16: usize = 180;

static RESERVED_DESTINATIONS: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();

fn reserved_destinations() -> &'static Mutex<HashSet<PathBuf>> {
    RESERVED_DESTINATIONS.get_or_init(|| Mutex::new(HashSet::new()))
}

fn release_destination(path: &Path) {
    let mut reserved = reserved_destinations()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    reserved.remove(path);
}

/// Returns `%USERPROFILE%\Downloads\QuickDrop`, falling back to the app data
/// directory if the OS Downloads directory cannot be resolved.
pub fn downloads_dir() -> PathBuf {
    dirs::download_dir()
        .map(|d| d.join("QuickDrop"))
        .unwrap_or_else(|| crate::storage::app_data_dir().join("Downloads"))
}

/// Sanitizes an untrusted remote filename so it is safe to save under the
/// Downloads folder on Windows (strips directory components, replaces invalid
/// characters, trims trailing spaces/dots, and guards reserved device names).
pub fn sanitize_filename(raw: &str) -> String {
    // Strip any POSIX or Windows directory prefix (prevents path traversal).
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let mut cleaned = String::with_capacity(base.len());
    for ch in base.chars() {
        let invalid = ch.is_control()
            || matches!(
                ch,
                '/' | '\\' | '?' | '%' | '*' | ':' | '|' | '"' | '<' | '>' | '='
            );
        if invalid {
            cleaned.push('_');
        } else {
            cleaned.push(ch);
        }
    }
    let trimmed = cleaned.trim().trim_end_matches(['.', ' ']);
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return "file".to_string();
    }
    let trimmed = truncate_filename(trimmed);

    // Prefix Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`,
    // `COM1`-`COM9`, `LPT1`-`LPT9`) even when followed by an extension.
    let stem = trimmed
        .split('.')
        .next()
        .unwrap_or(&trimmed)
        .to_ascii_uppercase();
    let is_reserved = matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if is_reserved {
        format!("_{trimmed}")
    } else {
        trimmed
    }
}

/// Truncates an overlong filename to [`MAX_FILENAME_UTF16`] UTF-16 code
/// units while preserving a reasonably short extension.
fn truncate_filename(name: &str) -> String {
    if name.encode_utf16().count() <= MAX_FILENAME_UTF16 {
        return name.to_string();
    }
    let path = Path::new(name);
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .filter(|e| !e.is_empty() && e.encode_utf16().count() <= 32)
        .map(|e| format!(".{e}"))
        .unwrap_or_default();
    let stem = name.strip_suffix(&ext).unwrap_or(name);
    let budget = MAX_FILENAME_UTF16.saturating_sub(ext.encode_utf16().count());
    let mut out = String::new();
    let mut units = 0usize;
    for ch in stem.chars() {
        let len = ch.len_utf16();
        if units + len > budget {
            break;
        }
        out.push(ch);
        units += len;
    }
    let stem = out.trim_end_matches(['.', ' ']);
    if stem.is_empty() {
        "file".to_string()
    } else {
        format!("{stem}{ext}")
    }
}

/// Returns the temporary `.part` path paired with a final destination path.
pub fn part_path_for(dest: &Path) -> PathBuf {
    let file_name = dest.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    dest.with_file_name(format!("{file_name}.part"))
}

/// Computes a collision-free destination path inside `save_dir`, matching
/// Swift's `"name (1).ext"` numbering convention and avoiding collisions with
/// any in-flight `.part` file.
pub fn unique_destination_path(
    save_dir: &Path,
    raw_name: &str,
    used: &mut HashSet<PathBuf>,
) -> PathBuf {
    unique_destination_path_inner(save_dir, raw_name, used, None)
}

fn unique_destination_path_inner(
    save_dir: &Path,
    raw_name: &str,
    used: &mut HashSet<PathBuf>,
    reserved: Option<&HashSet<PathBuf>>,
) -> PathBuf {
    let is_available = |candidate: &Path| {
        !candidate.exists()
            && !part_path_for(candidate).exists()
            && reserved.is_none_or(|set| !set.contains(candidate))
    };
    let safe = sanitize_filename(raw_name);
    let initial = save_dir.join(&safe);
    if is_available(&initial) && used.insert(initial.clone()) {
        return initial;
    }

    let path = Path::new(&safe);
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("file");
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");

    let mut counter = 1u32;
    loop {
        let candidate_name = if ext.is_empty() {
            format!("{stem} ({counter})")
        } else {
            format!("{stem} ({counter}).{ext}")
        };
        let candidate = save_dir.join(candidate_name);
        if is_available(&candidate) && used.insert(candidate.clone()) {
            return candidate;
        }
        counter += 1;
    }
}

/// Infers a MIME type and Quick Share `FileMetadata::Type` from a file path.
pub fn classify_file(path: &Path) -> (&'static str, ProtoFileType) {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    let mime = match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "bmp" => "image/bmp",
        "heic" => "image/heic",
        "mp4" | "m4v" => "video/mp4",
        "mov" => "video/quicktime",
        "mkv" => "video/x-matroska",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "flac" => "audio/flac",
        "ogg" => "audio/ogg",
        "m4a" => "audio/mp4",
        "pdf" => "application/pdf",
        "txt" | "log" | "md" => "text/plain",
        "json" => "application/json",
        "zip" => "application/zip",
        "apk" => "application/vnd.android.package-archive",
        _ => "application/octet-stream",
    };
    let kind = if mime.starts_with("image/") {
        ProtoFileType::Image
    } else if mime.starts_with("video/") {
        ProtoFileType::Video
    } else if mime.starts_with("audio/") {
        ProtoFileType::Audio
    } else if ext == "apk" {
        ProtoFileType::AndroidApp
    } else {
        ProtoFileType::Unknown
    };
    (mime, kind)
}

/// Validates that a received URL uses `http` or `https` before launching the
/// default browser on Windows.
pub fn is_safe_url(url: &str) -> bool {
    let trimmed = url.trim();
    let lower = trimmed.to_ascii_lowercase();
    (lower.starts_with("http://") || lower.starts_with("https://"))
        && !trimmed.chars().any(char::is_control)
}

/// Opens a folder or safe HTTP(S) URL using the OS default handler.
#[cfg(windows)]
pub fn open_with_shell(target: &str) -> Result<()> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let verb: Vec<u16> = OsStr::new("open").encode_wide().chain(Some(0)).collect();
    let target_wide: Vec<u16> = OsStr::new(target).encode_wide().chain(Some(0)).collect();
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            target_wide.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if (result as isize) <= 32 {
        return Err(NearbyError::InputOutput(format!(
            "ShellExecuteW failed for {target:?} (code {})",
            result as isize
        )));
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn open_with_shell(_target: &str) -> Result<()> {
    Ok(())
}

/// Tracks inbound file payloads being streamed to disk, recovering completed
/// files on abrupt disconnect and removing partial files on abort.
pub struct IncomingFileWriter {
    pending: HashMap<i64, PendingFile>,
    pub saved_files: Vec<PathBuf>,
    pub total_bytes: u64,
    pub bytes_transferred: u64,
}

struct PendingFile {
    meta: FileMetadata,
    dest: PathBuf,
    part_dest: PathBuf,
    file: Option<File>,
    bytes_written: i64,
}

impl Drop for PendingFile {
    fn drop(&mut self) {
        self.file.take();
        let _ = fs::remove_file(&self.part_dest);
        release_destination(&self.dest);
    }
}

#[cfg(windows)]
fn available_disk_space(dir: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let wide: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
    let mut available = 0u64;
    let mut total = 0u64;
    let mut free = 0u64;
    let ok = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut available, &mut total, &mut free) };
    (ok != 0).then_some(available)
}

#[cfg(not(windows))]
fn available_disk_space(_dir: &Path) -> Option<u64> {
    None
}

impl IncomingFileWriter {
    pub fn prepare(save_dir: &Path, files: Vec<(i64, FileMetadata)>) -> Result<Self> {
        if files.len() > MAX_INCOMING_FILES {
            return Err(NearbyError::protocol(format!(
                "too many files in introduction ({} > {MAX_INCOMING_FILES})",
                files.len()
            )));
        }
        fs::create_dir_all(save_dir).map_err(|e| {
            NearbyError::InputOutput(format!("failed to create {}: {e}", save_dir.display()))
        })?;
        let mut used = HashSet::new();
        let mut pending = HashMap::new();
        let mut total_bytes = 0u64;

        for (payload_id, meta) in files {
            if meta.size < 0 {
                return Err(NearbyError::protocol("negative file size in introduction"));
            }
            if pending.contains_key(&payload_id) {
                return Err(NearbyError::protocol(format!(
                    "duplicate file payload ID {payload_id}"
                )));
            }
            let dest = {
                let mut reserved = reserved_destinations()
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let dest =
                    unique_destination_path_inner(save_dir, &meta.name, &mut used, Some(&reserved));
                reserved.insert(dest.clone());
                dest
            };
            let part_dest = part_path_for(&dest);
            total_bytes = total_bytes
                .checked_add(meta.size as u64)
                .ok_or_else(|| NearbyError::protocol("total file size overflow"))?;
            pending.insert(
                payload_id,
                PendingFile {
                    meta,
                    dest,
                    part_dest,
                    file: None,
                    bytes_written: 0,
                },
            );
        }

        if let Some(available) = available_disk_space(save_dir) {
            if total_bytes > available {
                return Err(NearbyError::protocol(format!(
                    "not enough disk space for incoming transfer ({total_bytes} bytes requested, {available} available)"
                )));
            }
        }

        Ok(Self {
            pending,
            saved_files: Vec::new(),
            total_bytes,
            bytes_transferred: 0,
        })
    }

    /// Creates empty `.part` temp files once the user accepts the transfer.
    pub fn create_files(&mut self) -> Result<()> {
        for entry in self.pending.values_mut() {
            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&entry.part_dest)
                .map_err(|e| {
                    NearbyError::InputOutput(format!(
                        "failed to create {}: {e}",
                        entry.part_dest.display()
                    ))
                })?;
            entry.file = Some(file);
        }
        Ok(())
    }

    /// Writes a `FILE` `PayloadTransferFrame` chunk and returns `true` when all
    /// expected files are complete.
    pub fn write_file_chunk(&mut self, frame: &PayloadTransferFrame) -> Result<bool> {
        let header = frame
            .payload_header
            .as_ref()
            .ok_or(NearbyError::RequiredFieldMissing("payloadHeader"))?;
        let id = header
            .id
            .ok_or(NearbyError::RequiredFieldMissing("payloadHeader.id"))?;
        let chunk = frame
            .payload_chunk
            .as_ref()
            .ok_or(NearbyError::RequiredFieldMissing("payloadChunk"))?;
        let offset = chunk
            .offset
            .ok_or(NearbyError::RequiredFieldMissing("payloadChunk.offset"))?;
        let flags = chunk
            .flags
            .ok_or(NearbyError::RequiredFieldMissing("payloadChunk.flags"))?;

        let entry = self
            .pending
            .get_mut(&id)
            .ok_or_else(|| NearbyError::protocol(format!("File payload ID {id} is not known")))?;

        if offset != entry.bytes_written {
            return Err(NearbyError::protocol(format!(
                "Invalid offset into file {offset}, expected {}",
                entry.bytes_written
            )));
        }

        let body = chunk.body.as_deref().unwrap_or(&[]);
        let new_written = entry
            .bytes_written
            .checked_add(body.len() as i64)
            .ok_or_else(|| NearbyError::protocol("file size overflow"))?;
        if new_written > entry.meta.size {
            return Err(NearbyError::protocol(
                "Transferred file size exceeds previously specified value",
            ));
        }

        if !body.is_empty() {
            let file = entry
                .file
                .as_mut()
                .ok_or_else(|| NearbyError::protocol("file handle not initialized"))?;
            file.write_all(body)
                .map_err(|e| NearbyError::InputOutput(format!("file write failed: {e}")))?;
            entry.bytes_written = new_written;
            self.bytes_transferred = self.bytes_transferred.saturating_add(body.len() as u64);
        }

        let is_last = (flags & ChunkFlags::LastChunk as i32) != 0;
        if is_last {
            if entry.bytes_written != entry.meta.size {
                return Err(NearbyError::protocol(format!(
                    "Received EOF before file was fully transferred ({}/{} bytes)",
                    entry.bytes_written, entry.meta.size
                )));
            }
            let finished = self
                .pending
                .remove(&id)
                .ok_or_else(|| NearbyError::protocol("file entry disappeared"))?;
            let final_path = commit_part_file(finished)?;
            self.saved_files.push(final_path);
        }

        Ok(self.pending.is_empty())
    }

    /// Handles small files delivered as a single `BYTES` payload (matching
    /// `InboundNearbyConnection.swift:317-336`). Returns `Ok(Some(all_done))`
    /// if `id` matched a pending file, or `Ok(None)` otherwise.
    pub fn write_bytes_file(&mut self, id: i64, data: &[u8]) -> Result<Option<bool>> {
        let Some(entry) = self.pending.get_mut(&id) else {
            return Ok(None);
        };
        if entry.bytes_written != 0 {
            return Err(NearbyError::protocol(
                "BYTES payload received after partial FILE chunks",
            ));
        }
        if data.len() as i64 != entry.meta.size {
            return Err(NearbyError::protocol(format!(
                "BYTES payload size mismatch for file {id}: expected {} bytes, got {}",
                entry.meta.size,
                data.len()
            )));
        }
        let file = entry
            .file
            .as_mut()
            .ok_or_else(|| NearbyError::protocol("file handle not initialized"))?;
        file.write_all(data)
            .map_err(|e| NearbyError::InputOutput(format!("file write failed: {e}")))?;
        entry.bytes_written = data.len() as i64;
        self.bytes_transferred = self.bytes_transferred.saturating_add(data.len() as u64);
        let finished = self
            .pending
            .remove(&id)
            .ok_or_else(|| NearbyError::protocol("file entry disappeared"))?;
        let final_path = commit_part_file(finished)?;
        self.saved_files.push(final_path);
        Ok(Some(self.pending.is_empty()))
    }

    /// Recovers completed `.part` files whose byte counts match their
    /// advertised size (renaming atomically) and deletes any incomplete `.part`
    /// files.
    pub fn finalize_on_disconnect(&mut self) -> bool {
        let completed_ids: Vec<i64> = self
            .pending
            .iter()
            .filter(|(_, entry)| entry.file.is_some() && entry.bytes_written == entry.meta.size)
            .map(|(id, _)| *id)
            .collect();

        for id in completed_ids {
            if let Some(entry) = self.pending.remove(&id) {
                match commit_part_file(entry) {
                    Ok(final_path) => self.saved_files.push(final_path),
                    Err(e) => tracing::warn!("failed to finalize completed file: {e}"),
                }
            }
        }

        let had_incomplete = !self.pending.is_empty();
        // Dropping each PendingFile removes its `.part` file and releases the
        // destination reservation.
        self.pending.clear();
        !had_incomplete && !self.saved_files.is_empty()
    }
}

/// Flushes, closes, and atomically renames a completed `.part` file into its
/// final destination path.
fn commit_part_file(mut entry: PendingFile) -> Result<PathBuf> {
    if let Some(mut file) = entry.file.take() {
        file.flush()
            .map_err(|e| NearbyError::InputOutput(format!("file flush failed: {e}")))?;
        let _ = file.sync_all();
    }
    let dest = entry.dest.clone();
    fs::rename(&entry.part_dest, &dest).map_err(|e| {
        let _ = fs::remove_file(&entry.part_dest);
        NearbyError::InputOutput(format!(
            "failed to rename {} to {}: {e}",
            entry.part_dest.display(),
            dest.display()
        ))
    })?;
    Ok(dest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::nearby_connections::payload_transfer_frame::{
        payload_header::PayloadType, PacketType, PayloadChunk, PayloadHeader,
    };

    #[test]
    fn sanitize_filename_blocks_traversal_and_reserved_names() {
        assert_eq!(sanitize_filename("../../evil/path/photo.jpg"), "photo.jpg");
        assert_eq!(
            sanitize_filename(r"C:\Windows\System32\a:b*.txt"),
            "a_b_.txt"
        );
        assert_eq!(sanitize_filename("CON.txt"), "_CON.txt");
        assert_eq!(sanitize_filename("nul"), "_nul");
        assert_eq!(sanitize_filename("trailing. .. "), "trailing");
        assert_eq!(sanitize_filename("..."), "file");
        assert_eq!(sanitize_filename("hello=world?.pdf"), "hello_world_.pdf");
    }

    #[test]
    fn unique_destination_appends_counter_on_collision() {
        let dir =
            std::env::temp_dir().join(format!("quickdrop-unique-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let existing = dir.join("note.txt");
        fs::write(&existing, b"old").unwrap();

        let mut used = HashSet::new();
        let first = unique_destination_path(&dir, "note.txt", &mut used);
        let second = unique_destination_path(&dir, "note.txt", &mut used);
        assert_eq!(first.file_name().unwrap(), "note (1).txt");
        assert_eq!(second.file_name().unwrap(), "note (2).txt");

        let no_ext = unique_destination_path(&dir, "README", &mut used);
        let no_ext_2 = unique_destination_path(&dir, "README", &mut used);
        assert_eq!(no_ext.file_name().unwrap(), "README");
        assert_eq!(no_ext_2.file_name().unwrap(), "README (1)");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn incoming_file_writer_streams_chunks_recovers_complete_and_deletes_partial() {
        let dir =
            std::env::temp_dir().join(format!("quickdrop-writer-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let mut writer = IncomingFileWriter::prepare(
            &dir,
            vec![
                (
                    1,
                    FileMetadata {
                        name: "a.bin".into(),
                        size: 5,
                        mime_type: "application/octet-stream".into(),
                    },
                ),
                (
                    2,
                    FileMetadata {
                        name: "partial.bin".into(),
                        size: 10,
                        mime_type: "application/octet-stream".into(),
                    },
                ),
            ],
        )
        .unwrap();
        writer.create_files().unwrap();

        let chunk = |id: i64, offset: i64, flags: i32, body: &[u8]| PayloadTransferFrame {
            packet_type: Some(PacketType::Data as i32),
            payload_header: Some(PayloadHeader {
                id: Some(id),
                r#type: Some(PayloadType::File as i32),
                total_size: Some(if id == 1 { 5 } else { 10 }),
                ..Default::default()
            }),
            payload_chunk: Some(PayloadChunk {
                offset: Some(offset),
                flags: Some(flags),
                body: Some(body.to_vec()),
                index: None,
            }),
            control_message: None,
        };

        assert!(!writer.write_file_chunk(&chunk(1, 0, 0, b"he")).unwrap());
        // While in progress, only the `.part` file exists on disk.
        assert!(dir.join("a.bin.part").exists());
        assert!(!dir.join("a.bin").exists());
        assert!(!writer.write_file_chunk(&chunk(1, 2, 0, b"llo")).unwrap());
        // Simulate abrupt disconnect after all bytes of file 1 arrived, while
        // file 2 is incomplete.
        assert!(!writer.write_file_chunk(&chunk(2, 0, 0, b"123")).unwrap());
        assert!(dir.join("partial.bin.part").exists());
        assert!(!writer.finalize_on_disconnect());
        assert_eq!(writer.saved_files.len(), 1);
        assert_eq!(fs::read(&writer.saved_files[0]).unwrap(), b"hello");
        assert!(!dir.join("a.bin.part").exists());
        assert!(!dir.join("partial.bin.part").exists());
        assert!(!dir.join("partial.bin").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn incoming_file_writer_atomically_renames_part_on_eof() {
        let dir =
            std::env::temp_dir().join(format!("quickdrop-part-rename-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut writer = IncomingFileWriter::prepare(
            &dir,
            vec![(
                7,
                FileMetadata {
                    name: "doc.txt".into(),
                    size: 4,
                    mime_type: "text/plain".into(),
                },
            )],
        )
        .unwrap();
        writer.create_files().unwrap();
        assert!(dir.join("doc.txt.part").exists());
        assert!(!dir.join("doc.txt").exists());

        let frame = PayloadTransferFrame {
            packet_type: Some(PacketType::Data as i32),
            payload_header: Some(PayloadHeader {
                id: Some(7),
                r#type: Some(PayloadType::File as i32),
                total_size: Some(4),
                ..Default::default()
            }),
            payload_chunk: Some(PayloadChunk {
                offset: Some(0),
                flags: Some(ChunkFlags::LastChunk as i32),
                body: Some(b"done".to_vec()),
                index: None,
            }),
            control_message: None,
        };
        assert!(writer.write_file_chunk(&frame).unwrap());
        assert!(!dir.join("doc.txt.part").exists());
        assert_eq!(fs::read(dir.join("doc.txt")).unwrap(), b"done");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn incoming_file_writer_rejects_truncated_bytes_file_and_cleans_up() {
        let dir = std::env::temp_dir().join(format!(
            "quickdrop-bytes-mismatch-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let mut writer = IncomingFileWriter::prepare(
            &dir,
            vec![(
                1,
                FileMetadata {
                    name: "short.txt".into(),
                    size: 10,
                    mime_type: "text/plain".into(),
                },
            )],
        )
        .unwrap();
        writer.create_files().unwrap();
        assert!(dir.join("short.txt.part").exists());
        assert!(writer.write_bytes_file(1, b"tiny").is_err());
        drop(writer);
        assert!(!dir.join("short.txt.part").exists());
        assert!(!dir.join("short.txt").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn incoming_file_writer_rejects_duplicate_payload_ids() {
        let dir = std::env::temp_dir().join(format!(
            "quickdrop-duplicate-id-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let meta = || FileMetadata {
            name: "a.txt".into(),
            size: 1,
            mime_type: "text/plain".into(),
        };
        assert!(IncomingFileWriter::prepare(&dir, vec![(1, meta()), (1, meta())]).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn incoming_file_writer_cleans_part_files_on_drop() {
        let dir =
            std::env::temp_dir().join(format!("quickdrop-drop-cleanup-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut writer = IncomingFileWriter::prepare(
            &dir,
            vec![(
                1,
                FileMetadata {
                    name: "leftover.txt".into(),
                    size: 10,
                    mime_type: "text/plain".into(),
                },
            )],
        )
        .unwrap();
        writer.create_files().unwrap();
        assert!(dir.join("leftover.txt.part").exists());
        drop(writer);
        assert!(!dir.join("leftover.txt.part").exists());
        assert!(!dir.join("leftover.txt").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_prepares_reserve_distinct_destinations() {
        let dir =
            std::env::temp_dir().join(format!("quickdrop-reserve-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let meta = || FileMetadata {
            name: "note.txt".into(),
            size: 1,
            mime_type: "text/plain".into(),
        };
        let first = IncomingFileWriter::prepare(&dir, vec![(1, meta())]).unwrap();
        let second = IncomingFileWriter::prepare(&dir, vec![(1, meta())]).unwrap();
        let first_name = first.pending.values().next().unwrap().dest.clone();
        let second_name = second.pending.values().next().unwrap().dest.clone();
        assert_ne!(first_name, second_name);
        assert_eq!(second_name.file_name().unwrap(), "note (1).txt");
        drop(first);
        let third = IncomingFileWriter::prepare(&dir, vec![(1, meta())]).unwrap();
        let third_name = third.pending.values().next().unwrap().dest.clone();
        assert_ne!(third_name, second_name);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn long_filenames_are_truncated_with_extension_preserved() {
        let raw = format!("{}.txt", "a".repeat(400));
        let sanitized = sanitize_filename(&raw);
        assert!(sanitized.encode_utf16().count() <= MAX_FILENAME_UTF16);
        assert!(sanitized.ends_with(".txt"));
        assert!(!sanitized.is_empty());
    }

    #[test]
    fn url_safety_allows_only_http_and_https() {
        assert!(is_safe_url("https://example.com/path?a=1"));
        assert!(is_safe_url("http://192.168.1.1:8080"));
        assert!(!is_safe_url("file:///C:/Windows/System32/cmd.exe"));
        assert!(!is_safe_url("javascript:alert(1)"));
        assert!(!is_safe_url("https://evil.com/\nfoo"));
    }
}
