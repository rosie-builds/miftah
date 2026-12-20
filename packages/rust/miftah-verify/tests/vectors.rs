//! Parity test: the Rust verifier must return exactly the same status codes as
//! the Node verifier for every case in testdata/vectors.json.
use miftah_verify::{verify_key, VerifyOptions};
use serde_json::Value;

fn vectors_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata/vectors.json")
}

#[test]
fn matches_node_vectors() {
    let raw = std::fs::read_to_string(vectors_path()).expect("testdata/vectors.json");
    let data: Value = serde_json::from_str(&raw).expect("valid json");

    let public_key = data["publicKeyPem"].as_str().unwrap();
    let product = data["product"].as_str().unwrap();
    let hwid = data["hwid"].as_str().unwrap();
    let tolerance = data["clockTolerance"].as_i64().unwrap();
    let warn_days = data["warnDays"].as_i64().unwrap();
    let grace = data["graceSeconds"].as_i64().unwrap();

    let cases = data["cases"].as_array().unwrap();
    assert!(cases.len() >= 10, "expected a useful set of vectors");

    let mut checked = 0;
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let key = case["key"].as_str().unwrap();
        let now = case["now"].as_i64().unwrap();
        let expect = case["expect"].as_str().unwrap();

        let mut options = VerifyOptions::new(public_key, product, hwid, now);
        options.clock_tolerance = tolerance;
        options.warn_days = warn_days;
        options.grace_seconds = grace;

        let actual = match verify_key(key, &options) {
            Ok(license) => license.code.to_string(),
            Err(error) => error.code().to_string(),
        };
        assert_eq!(actual, expect, "case {} produced {}", name, actual);
        checked += 1;
    }
    println!("parity: {} cases matched the Node verifier", checked);
}

#[test]
fn arabic_messages_match_node() {
    let raw = std::fs::read_to_string(vectors_path()).unwrap();
    let data: Value = serde_json::from_str(&raw).unwrap();
    let public_key = data["publicKeyPem"].as_str().unwrap();

    let options = VerifyOptions::new(public_key, "sufra-desktop", "CKYP-XEAG-C8Z5-XG3D", 1797775946);
    let key = data["cases"][0]["key"].as_str().unwrap();
    let error = verify_key(key, &options).unwrap_err();
    assert_eq!(error.code(), "ERR_WRONG_PRODUCT");
    assert!(error.message_ar().contains("nabd-clinic"));
}
