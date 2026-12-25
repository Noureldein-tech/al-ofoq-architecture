use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::models::VaultFileMeta;

pub const MAX_VAULT_FILE_BYTES: usize = 25 * 1024 * 1024;

pub fn sanitize_extension(file_name: &str) -> String {
    let ext = Path::new(file_name)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("bin")
        .to_ascii_lowercase();
    let cleaned: String = ext
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(10)
        .collect();
    if cleaned.is_empty() {
        "bin".to_string()
    } else {
        cleaned
    }
}

pub fn store_bytes(
    vault_dir: &Path,
    original_name: &str,
    mime_type: &str,
    bytes: &[u8],
) -> Result<VaultFileMeta, String> {
    if bytes.is_empty() {
        return Err("الملف فارغ ولا يمكن حفظه.".to_string());
    }
    if bytes.len() > MAX_VAULT_FILE_BYTES {
        return Err("حجم الملف يتجاوز الحد المسموح به (25 ميجابايت).".to_string());
    }

    fs::create_dir_all(vault_dir).map_err(|e| format!("تعذر تجهيز مجلد الخزنة: {e}"))?;

    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let sha256 = hex::encode(hasher.finalize());
    let ext = sanitize_extension(original_name);
    let stored_name = format!("{sha256}.{ext}");
    let target = vault_dir.join(&stored_name);

    if !target.exists() {
        fs::write(&target, bytes).map_err(|e| format!("تعذر حفظ الملف في الخزنة: {e}"))?;
    }

    let safe_mime = if mime_type.trim().is_empty() {
        mime_guess::from_path(original_name)
            .first_or_octet_stream()
            .to_string()
    } else {
        mime_type.to_string()
    };

    Ok(VaultFileMeta {
        id: uuid::Uuid::new_v4().to_string(),
        original_name: Path::new(original_name)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("file")
            .to_string(),
        stored_name,
        mime_type: safe_mime,
        size_bytes: bytes.len() as u64,
        sha256,
        created_at: chrono::Utc::now().to_rfc3339(),
    })
}

pub fn resolve_vault_path(vault_dir: &Path, stored_name: &str) -> Result<PathBuf, String> {
    if stored_name.contains('/') || stored_name.contains('\\') || stored_name.contains("..") {
        return Err("مسار ملف غير صالح.".to_string());
    }
    Ok(vault_dir.join(stored_name))
}

pub fn measure_vault_dir(vault_dir: &Path) -> (usize, u64) {
    if !vault_dir.exists() {
        return (0, 0);
    }
    let mut count = 0usize;
    let mut total = 0u64;
    if let Ok(entries) = fs::read_dir(vault_dir) {
        for entry in entries.flatten() {
            if let Ok(meta) = entry.metadata() {
                if meta.is_file() {
                    count += 1;
                    total += meta.len();
                }
            }
        }
    }
    (count, total)
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("تعذر قراءة الملف لحساب البصمة: {e}"))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(hex::encode(hasher.finalize()))
}
