use std::fs;
use std::path::Path;
use serde::de::DeserializeOwned;
use serde::Serialize;

pub fn read_json<T: DeserializeOwned + Serialize + Clone>(path: &Path, fallback: &T) -> T {
    if !path.exists() {
        let _ = write_json(path, fallback);
        return fallback.clone();
    }
    match fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str::<T>(&raw).unwrap_or_else(|_| fallback.clone()),
        Err(_) => fallback.clone(),
    }
}

pub fn read_json_value(path: &Path, fallback: serde_json::Value) -> serde_json::Value {
    if !path.exists() {
        let _ = write_json(path, &fallback);
        return fallback;
    }
    match fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str(&raw).unwrap_or(fallback),
        Err(_) => fallback,
    }
}

pub fn write_json<T: Serialize + ?Sized>(path: &Path, data: &T) -> std::io::Result<()> {
    let serialized = serde_json::to_string_pretty(data)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    write_file_atomic(path, serialized.as_bytes(), 0o644)
}

pub fn write_file_atomic(path: &Path, content: &[u8], mode: u32) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let rand_suffix: u64 = rand::random();
    let tmp_name = format!(
        ".{}.tmp-{}-{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("aurora"),
        std::process::id(),
        rand_suffix
    );
    let tmp_path = path.with_file_name(tmp_name);
    let res = (|| -> std::io::Result<()> {
        fs::write(&tmp_path, content)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode));
        }
        #[cfg(not(unix))]
        let _ = mode;
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}
