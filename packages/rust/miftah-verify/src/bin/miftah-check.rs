//! Small CLI used to prove the Rust library works from a shell:
//!   miftah-check <license-file> --public <pub.pem> --product <code> [--hwid <code>] [--now <unix>]
use miftah_verify::{verify_key, VerifyOptions};
use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut file = None;
    let mut public = None;
    let mut product = String::new();
    let mut hwid = miftah_verify::hwid::get_hwid();
    let mut now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;

    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--public" => { index += 1; public = args.get(index).cloned(); }
            "--product" => { index += 1; product = args.get(index).cloned().unwrap_or_default(); }
            "--hwid" => { index += 1; hwid = args.get(index).cloned().unwrap_or_default(); }
            "--now" => { index += 1; now = args.get(index).and_then(|v| v.parse().ok()).unwrap_or(now); }
            other => file = Some(other.to_string()),
        }
        index += 1;
    }

    let Some(file) = file else {
        eprintln!("usage: miftah-check <license-file> --public <pub.pem> --product <code>");
        std::process::exit(2);
    };
    let raw = std::fs::read_to_string(&file).expect("license file");
    let text = if raw.trim_start().starts_with('{') {
        let value: serde_json::Value = serde_json::from_str(&raw).expect("json");
        value["key"].as_str().unwrap_or("").to_string()
    } else {
        raw.trim().to_string()
    };
    let public_key = std::fs::read_to_string(public.expect("--public is required")).expect("public key file");

    let options = VerifyOptions::new(&public_key, &product, &hwid, now);
    match verify_key(&text, &options) {
        Ok(license) => {
            println!("ok: {} — {}", license.code, license.message_ar());
            println!("client: {}", license.client());
            println!("expires_in_days: {:?}", license.days_left);
            std::process::exit(0);
        }
        Err(error) => {
            println!("rejected: {} — {}", error.code(), error.message_ar());
            std::process::exit(2);
        }
    }
}
