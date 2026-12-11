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
fn rejects_a_row_with_the_wrong_aad() {    let v = vectors();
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

#[test]
fn canonical_json_matches_the_browser() {
    let v = vectors();
    let cases = v["canon"].as_array().expect("canon cases");

    assert!(!cases.is_empty(), "expected canon fixtures");

    for case in cases {
        let name = case["name"].as_str().unwrap_or("?");
        let json: serde_json::Value =
            serde_json::from_str(case["json"].as_str().unwrap()).unwrap();
        assert_eq!(
            hive_core::canon::canon(&json),
            case["canon"].as_str().unwrap(),
            "canon mismatch for case: {name}"
        );
    }
}

#[test]
fn verifies_and_reproduces_a_browser_signature() {
    let v = vectors();
    let s = &v["signing"];

    let public = hive_core::crypto::unb64u(s["pub_b64u"].as_str().unwrap()).unwrap();
    let payload = s["payload"].as_str().unwrap().as_bytes();
    let browser_sig = s["sig_b64u"].as_str().unwrap();

    // The critical direction: a row signed by the browser must verify in Rust, or
    // a Rust client cannot read anything anyone else wrote.
    hive_core::identity::verify(&public, payload, browser_sig)
        .expect("must verify a WebCrypto-signed payload");

    // The uid derives from the public point, the same way.
    assert_eq!(
        hive_core::identity::uid_of(&public),
        s["uid"].as_str().unwrap(),
        "uid derivation"
    );

    // And the same key imported from its scalar is the same identity.
    let id = hive_core::identity::Identity::from_b64(s["priv_b64u"].as_str().unwrap()).unwrap();
    assert_eq!(
        id.public_b64(),
        s["pub_b64u"].as_str().unwrap(),
        "imported key must produce the same public point"
    );

    // A signature we produce verifies under the browser's public key, which is
    // what makes a Rust client able to post.
    let ours = id.sign(payload);
    hive_core::identity::verify(&public, payload, &ours).expect("our signature must verify");
}

#[test]
fn rejects_der_encoded_signatures() {
    let v = vectors();
    let s = &v["signing"];
    let public = hive_core::crypto::unb64u(s["pub_b64u"].as_str().unwrap()).unwrap();
    let payload = s["payload"].as_str().unwrap().as_bytes();

    // A 70-byte DER signature must be refused, not silently misinterpreted.
    let der_like = hive_core::crypto::b64u(&[0x30, 0x44, 0x02, 0x20, 0, 0, 0, 0]);
    let err = hive_core::identity::verify(&public, payload, &der_like);
    assert!(err.is_err(), "DER must not be accepted");
}
