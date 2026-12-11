//! Cross-language interop: the Rust port must agree with the browser byte for byte.
//!
//! The fixtures come from `tools/gen-vectors.mjs`, which runs the same WebCrypto
//! primitives upstream uses. If this test fails, a Rust client would derive a
//! different room id and silently see an empty channel — the worst kind of bug,
//! because it looks like "nobody has posted" rather than an error.

use hive_core::crypto::{unseal, ServerKeys, ServerSecret};

fn vectors() -> serde_json::Value {
    let raw = include_str!("vectors.json");
    serde_json::from_str(raw).expect("vectors.json is valid JSON")
}

#[test]
fn derived_ids_match_the_browser() {
    let v = vectors();
    let d = &v["derivation"];

    let secret = hive_core::crypto::unb64u(d["secret_b64u"].as_str().unwrap()).unwrap();
    assert_eq!(secret.len(), 32, "fixture secret must be 32 bytes");

    let keys = ServerKeys::derive(&secret).unwrap();

    assert_eq!(keys.id, d["id"].as_str().unwrap(), "server id");
    assert_eq!(
        keys.meta_room,
        d["meta_room"].as_str().unwrap(),
        "settings room"
    );
    assert_eq!(keys.proof, d["proof"].as_str().unwrap(), "server proof");
    assert_eq!(keys.wt0, d["wt0"].as_str().unwrap(), "initial write token");
    assert_eq!(
        keys.knock_room,
        d["knock_room"].as_str().unwrap(),
        "knock room"
    );
    assert_eq!(
        keys.knock_token,
        d["knock_token"].as_str().unwrap(),
        "knock token"
    );
    assert_eq!(
        keys.pid,
        d["pid"].as_str().unwrap(),
        "pid (sha256 over the hex proof text)"
    );

    // The AES keys themselves, not just what they produce.
    assert_eq!(
        hex::encode(keys.key),
        d["aes_key_hex"].as_str().unwrap(),
        "message key"
    );
    assert_eq!(
        hex::encode(keys.kx),
        d["kx_key_hex"].as_str().unwrap(),
        "key-exchange key"
    );
}

#[test]
fn channel_room_matches_the_browser() {
    let v = vectors();
    let d = &v["derivation"];

    let secret = hive_core::crypto::unb64u(d["secret_b64u"].as_str().unwrap()).unwrap();
    let s = ServerSecret::from_slice(&secret).unwrap();

    let channel_id = d["channel_id"].as_str().unwrap();
    assert_eq!(
        s.room_for(channel_id),
        d["room_general"].as_str().unwrap(),
        "room for #{channel_id}"
    );
}

#[test]
fn decrypts_a_payload_sealed_by_the_browser() {
    let v = vectors();
    let d = &v["derivation"];
    let sealed = &v["sealed"];

    let secret = hive_core::crypto::unb64u(d["secret_b64u"].as_str().unwrap()).unwrap();
    let keys = ServerKeys::derive(&secret).unwrap();

    let pt = unseal(
        &keys.key,
        sealed["aad"].as_str().unwrap(),
        sealed["iv_b64u"].as_str().unwrap(),
        sealed["ct_b64u"].as_str().unwrap(),
    )
    .expect("must decrypt a browser-sealed row");

    assert_eq!(
        String::from_utf8(pt).unwrap(),
        sealed["plaintext_json"].as_str().unwrap()
    );
}

#[test]
fn decrypts_a_deflated_payload_sealed_by_the_browser() {
    let v = vectors();
    let d = &v["derivation"];
    let sealed = &v["sealed_zip"];

    let secret = hive_core::crypto::unb64u(d["secret_b64u"].as_str().unwrap()).unwrap();
    let keys = ServerKeys::derive(&secret).unwrap();

    let pt = unseal(
        &keys.key,
        sealed["aad"].as_str().unwrap(),
        sealed["iv_b64u"].as_str().unwrap(),
        sealed["ct_b64u"].as_str().unwrap(),
    )
    .expect("must inflate a long browser-sealed row");

    assert_eq!(
        String::from_utf8(pt).unwrap(),
        sealed["plaintext_json"].as_str().unwrap(),
        "the 0x00-prefixed deflate-raw path must round-trip"
    );
}

#[test]
fn rejects_a_row_with_the_wrong_aad() {
    let v = vectors();
    let d = &v["derivation"];
    let sealed = &v["sealed"];

    let secret = hive_core::crypto::unb64u(d["secret_b64u"].as_str().unwrap()).unwrap();
    let keys = ServerKeys::derive(&secret).unwrap();

    // Same bytes, different purpose label: the tag must fail. This is what stops
    // a row from being replayed as a different kind of event.
    let err = unseal(
        &keys.key,
        "hive/saved/other",
        sealed["iv_b64u"].as_str().unwrap(),
        sealed["ct_b64u"].as_str().unwrap(),
    );
    assert!(err.is_err(), "aad must be authenticated");
}
