//! Clock rollback guard — same behaviour as packages/node/lib/clockguard.js.
//!
//! The newest time the app has ever seen is written to every configured store
//! (app database row, hidden file, Windows registry). A record carries an HMAC,
//! so a hand-edited file is detected instead of trusted.

use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;

type HmacSha256 = Hmac<Sha256>;

pub const DEFAULT_TOLERANCE_SECONDS: i64 = 6 * 3600;
const MAC_SALT: &str = "miftah-clock-v1";

pub trait StateStore {
    fn label(&self) -> &'static str;
    fn read(&self) -> Option<Value>;
    fn write(&self, record: &Value);
}

pub struct FileStore {
    pub path: PathBuf,
}

impl FileStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl StateStore for FileStore {
    fn label(&self) -> &'static str { "file" }

    fn read(&self) -> Option<Value> {
        let raw = fs::read_to_string(&self.path).ok()?;
        serde_json::from_str(&raw).ok()
    }

    fn write(&self, record: &Value) {
        if let Some(dir) = self.path.parent() {
            let _ = fs::create_dir_all(dir);
        }
        let _ = fs::write(&self.path, record.to_string());
        #[cfg(windows)]
        {
            let _ = Command::new("attrib").args(["+h", "+s"]).arg(&self.path).output();
        }
    }
}

pub struct MemoryStore {
    label: &'static str,
    value: Mutex<Option<Value>>,
}

impl MemoryStore {
    pub fn new(label: &'static str) -> Self {
        Self { label, value: Mutex::new(None) }
    }
}

impl StateStore for MemoryStore {
    fn label(&self) -> &'static str { self.label }

    fn read(&self) -> Option<Value> {
        self.value.lock().ok()?.clone()
    }

    fn write(&self, record: &Value) {
        if let Ok(mut guard) = self.value.lock() {
            *guard = Some(record.clone());
        }
    }
}

pub struct RegistryStore {
    key: String,
    enabled: bool,
}

impl RegistryStore {
    pub fn new(product: &str) -> Self {
        Self { key: format!("HKCU\\Software\\Miftah\\{}", product), enabled: cfg!(windows) }
    }
}

impl StateStore for RegistryStore {
    fn label(&self) -> &'static str { "registry" }

    fn read(&self) -> Option<Value> {
        if !self.enabled { return None; }
        let out = Command::new("reg").args(["query", &self.key, "/v", "state"]).output().ok()?;
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        for line in text.lines() {
            if let Some(idx) = line.find("REG_SZ") {
                let value = line[idx + "REG_SZ".len()..].trim();
                if value.starts_with('{') {
                    return serde_json::from_str(value).ok();
                }
            }
        }
        None
    }

    fn write(&self, record: &Value) {
        if !self.enabled { return; }
        let _ = Command::new("reg")
            .args(["add", &self.key, "/v", "state", "/t", "REG_SZ", "/d"])
            .arg(record.to_string())
            .arg("/f")
            .output();
    }
}

#[derive(Debug, Clone)]
pub struct ClockStatus {
    pub ok: bool,
    pub code: &'static str,
    pub last_seen: i64,
    pub drift_seconds: i64,
    pub tampered: Vec<String>,
}

pub struct ClockGuard {
    pub product: String,
    pub stores: Vec<Box<dyn StateStore>>,
    pub tolerance_seconds: i64,
    pub build_epoch: i64,
    mac_key: Vec<u8>,
}

impl ClockGuard {
    pub fn new(hwid: &str, product: &str, stores: Vec<Box<dyn StateStore>>) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(MAC_SALT.as_bytes());
        hasher.update(b"|");
        hasher.update(product.as_bytes());
        hasher.update(b"|");
        hasher.update(hwid.as_bytes());
        Self {
            product: product.to_string(),
            stores,
            tolerance_seconds: DEFAULT_TOLERANCE_SECONDS,
            build_epoch: 0,
            mac_key: hasher.finalize().to_vec(),
        }
    }

    fn sign(&self, t: i64, n: i64) -> String {
        let mut mac = HmacSha256::new_from_slice(&self.mac_key).expect("hmac accepts any key length");
        mac.update(format!("{}|{}", t, n).as_bytes());
        let bytes = mac.finalize().into_bytes();
        bytes.iter().map(|b| format!("{:02x}", b)).collect::<String>()[..32].to_string()
    }

    pub fn check(&self, now: i64) -> ClockStatus {
        let mut valid: Vec<(i64, i64)> = Vec::new();
        let mut tampered: Vec<String> = Vec::new();

        for store in &self.stores {
            let Some(record) = store.read() else { continue };
            let t = record.get("t").and_then(Value::as_i64).unwrap_or(0);
            let n = record.get("n").and_then(Value::as_i64).unwrap_or(-1);
            let m = record.get("m").and_then(Value::as_str).unwrap_or("");
            if t <= 0 || n < 0 {
                tampered.push(store.label().to_string());
                continue;
            }
            if m != self.sign(t, n) {
                tampered.push(store.label().to_string());
                continue;
            }
            valid.push((t, n));
        }

        let last_seen = valid.iter().map(|(t, _)| *t).max().unwrap_or(0);
        let counter = valid.iter().map(|(_, n)| *n).max().unwrap_or(0);
        let floor = last_seen.max(self.build_epoch);

        if !tampered.is_empty() && valid.is_empty() && floor > 0 {
            return ClockStatus {
                ok: false, code: "ERR_STATE_TAMPER", last_seen, drift_seconds: 0, tampered,
            };
        }

        if floor > 0 && now + self.tolerance_seconds < floor {
            return ClockStatus {
                ok: false, code: "ERR_CLOCK", last_seen,
                drift_seconds: floor - now, tampered,
            };
        }

        let next_t = now.max(last_seen);
        let next_n = counter + 1;
        let record = json!({ "t": next_t, "n": next_n, "m": self.sign(next_t, next_n) });
        for store in &self.stores {
            store.write(&record);
        }

        ClockStatus { ok: true, code: "OK", last_seen: next_t, drift_seconds: 0, tampered }
    }
}
