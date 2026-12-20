//! Machine fingerprint — same algorithm as packages/node/lib/hwid.js.
//! Raw identifiers are hashed; only a short display code leaves the machine.

use sha2::{Digest, Sha256};
use std::fs;
use std::process::Command;

const CROCKFORD: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

fn run(cmd: &str, args: &[&str]) -> String {
    Command::new(cmd)
        .args(args)
        .output()
        .ok()
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .unwrap_or_default()
}

fn windows_machine_guid() -> String {
    let out = run("reg", &["query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid"]);
    for line in out.lines() {
        if let Some(idx) = line.find("REG_SZ") {
            let value = line[idx + "REG_SZ".len()..].trim();
            if !value.is_empty() {
                return value.to_string();
            }
        }
    }
    String::new()
}

fn windows_volume_serial() -> String {
    let out = run("cmd", &["/c", "vol", "C:"]);
    for word in out.split_whitespace() {
        if word.len() == 9 && word.chars().filter(|c| *c == '-').count() == 1
            && word.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
        {
            return word.to_string();
        }
    }
    String::new()
}

pub fn raw_machine_id() -> String {
    let mut parts: Vec<String> = Vec::new();
    if cfg!(windows) {
        parts.push(windows_machine_guid());
        parts.push(windows_volume_serial());
    } else if cfg!(target_os = "macos") {
        let out = run("ioreg", &["-rd1", "-c", "IOPlatformExpertDevice"]);
        for line in out.lines() {
            if let Some(idx) = line.find("IOPlatformUUID") {
                if let Some(start) = line[idx..].find('"') {
                    let rest = &line[idx + start + 1..];
                    if let Some(end) = rest.find('"') {
                        parts.push(rest[..end].to_string());
                    }
                }
            }
        }
    } else {
        for file in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
            if let Ok(value) = fs::read_to_string(file) {
                let trimmed = value.trim().to_string();
                if !trimmed.is_empty() {
                    parts.push(trimmed);
                    break;
                }
            }
        }
    }
    let hostname = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_default();
    parts.push(hostname);

    parts.retain(|part| !part.is_empty());
    parts.join("|")
}

fn base32(bytes: &[u8], length: usize) -> String {
    let mut bits: u32 = 0;
    let mut count: u32 = 0;
    let mut out = String::new();
    for byte in bytes {
        bits = (bits << 8) | (*byte as u32);
        count += 8;
        while count >= 5 && out.len() < length {
            let index = ((bits >> (count - 5)) & 31) as usize;
            out.push(CROCKFORD[index] as char);
            count -= 5;
        }
        if out.len() >= length {
            break;
        }
    }
    out
}

pub fn hwid_from_raw(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"miftah-hwid-v1|");
    hasher.update(raw.as_bytes());
    let digest = hasher.finalize();
    let code = base32(&digest, 16);
    format!("{}-{}-{}-{}", &code[0..4], &code[4..8], &code[8..12], &code[12..16])
}

pub fn get_hwid() -> String {
    hwid_from_raw(&raw_machine_id())
}

pub fn same_hwid(a: &str, b: &str) -> bool {
    let norm = |value: &str| -> String {
        value.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_uppercase()).collect()
    };
    let left = norm(a);
    !left.is_empty() && left == norm(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_raw_gives_same_code() {
        assert_eq!(hwid_from_raw("abc|def"), hwid_from_raw("abc|def"));
        assert_ne!(hwid_from_raw("abc|def"), hwid_from_raw("abc|deg"));
    }

    #[test]
    fn display_shape() {
        let code = hwid_from_raw("some machine");
        assert_eq!(code.len(), 19);
        assert_eq!(code.chars().filter(|c| *c == '-').count(), 3);
    }
}
