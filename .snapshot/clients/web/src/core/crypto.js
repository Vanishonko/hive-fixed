// The cryptographic core, mirroring clients/rust/hive-core/src/crypto.rs.
//
// Both implementations are pinned to the same fixtures (tests/vectors.json,
// generated from upstream's WebCrypto by tools/gen-vectors.mjs), so a change that
// breaks interop fails in one of the two test suites instead of in users' faces.
//
// Shape of the derivation (upstream `deriveServer`, app.js:395-417):
//
//   32-byte server secret  ->  HKDF-SHA256(salt = 32 zero bytes, info = label)
//     "hive/server/v1"        -> server id   (hex, groups rows)
//     "hive/meta/v1"          -> settings room
//     "hive/channel/v1/<id>"  -> one room per channel
//     "hive/aes-gcm/v1"       -> the AES-256-GCM key (as raw bytes here)
//     "hive/keys/v1"          -> key-exchange key
//     "hive/write/v2/e0"      -> initial write token
//     "hive/server-proof/v2"  -> proof, and pid = sha256(proof as text)
//
// Keys are held as raw bytes rather than CryptoKey because an extractable key is
// not available from `deriveBits` in every browser, and because comparing key
// material is what makes the Rust/JS parity test possible at all.

import { b64u, dec, enc, hex, unb64u } from "./b64.js";

const ZERO_SALT = new Uint8Array(32);
const KEY_LEN = 32;

/** HKDF-SHA256 with Hive's fixed zero salt, 32 bytes out. */
export async function hkdf32(raw, info) {
  const ikm = await crypto.subtle.importKey("raw", raw, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: ZERO_SALT, info: enc.encode(info) },
    ikm,
    KEY_LEN * 8,
  );
  return new Uint8Array(bits);
}

/** HKDF to lowercase hex. */
export async function hkdfHex(raw, info) {
  return hex(await hkdf32(raw, info));
}

/**
 * SHA-256 over the UTF-8 *text*, as hex.
 *
 * The distinction matters: `pid` is sha256 of the 64-character hex string of the
 * proof, not of the 32 digest bytes.
 */
export async function sha256hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(String(text)));
  return hex(new Uint8Array(digest));
}

/** Raw AES-GCM key bytes -> a CryptoKey usable for encrypt/decrypt. */
export function aesKey(raw) {
  return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}

/**
 * Everything a server secret unlocks.
 *
 * @typedef {object} ServerKeys
 * @property {Uint8Array} secret
 * @property {CryptoKey} key        AES-GCM for message rows
 * @property {Uint8Array} keyRaw
 * @property {string} id
 * @property {string} metaRoom
 * @property {Uint8Array} kxRaw
 * @property {string} wt0
 * @property {string} proof
 * @property {string} pid
 * @property {string} knockRoom
 * @property {string} knockToken
 * @property {(channelId: string) => Promise<string>} roomFor
 */

/**
 * @param {Uint8Array} secret exactly 32 bytes
 * @returns {Promise<ServerKeys>}
 */
export async function deriveServer(secret) {
  const raw = secret instanceof Uint8Array ? secret : new Uint8Array(secret);
  if (raw.length !== 32) throw new Error(`server secret must be 32 bytes, got ${raw.length}`);

  const proof = await hkdfHex(raw, "hive/server-proof/v2");

  return {
    secret: raw,
    key: await aesKey(await hkdf32(raw, "hive/aes-gcm/v1")),
    keyRaw: await hkdf32(raw, "hive/aes-gcm/v1"),
    id: await hkdfHex(raw, "hive/server/v1"),
    metaRoom: await hkdfHex(raw, "hive/meta/v1"),
    kxRaw: await hkdf32(raw, "hive/keys/v1"),
    wt0: await hkdfHex(raw, "hive/write/v2/e0"),
    proof,
    pid: await sha256hex(proof),
    knockRoom: await hkdfHex(raw, "hive/knock/room/v1"),
    knockToken: await hkdfHex(raw, "hive/knock/write/v1"),
    roomFor: (channelId) => hkdfHex(raw, `hive/channel/v1/${channelId}`),
  };
}

/** Parse the `#<secret>` fragment of an invite link. */
export async function deriveServerFromFragment(fragment) {
  return deriveServer(unb64u(String(fragment).trim()));
}

/** A row after sealing: what actually goes in the `iv` and `ct` columns. */
export async function seal(key, aad, obj, { zip = false, iv = null } = {}) {
  const nonce = iv ?? crypto.getRandomValues(new Uint8Array(12));
  if (nonce.length !== 12) throw new Error("AES-GCM nonce must be 12 bytes");

  let pt = enc.encode(JSON.stringify(obj));
  if (zip) {
    const z = await deflateRaw(pt);
    // 0x00 never starts JSON, so unseal can tell the two apart.
    pt = new Uint8Array(z.length + 1);
    pt.set(z, 1);
  }

  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce, additionalData: enc.encode(aad) },
    key,
    pt,
  );

  return { iv: b64u(nonce), ct: b64u(new Uint8Array(ct)) };
}

/** Inverse of {@link seal}; strips the optional deflate marker. */
export async function unseal(key, aad, iv, ct) {
  const pt = new Uint8Array(
    await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: unb64u(iv), additionalData: enc.encode(aad) },
      key,
      unb64u(ct),
    ),
  );
  const body = pt[0] === 0 ? await inflateRaw(pt.subarray(1)) : pt;
  return JSON.parse(dec.decode(body));
}

// A row is capped at 12,000 characters, so a legitimate inflate is far below
// this. The cap is what stops a hostile row from being a zip bomb.
export const ZIP_OUT_MAX = 256 * 1024;

export async function deflateRaw(bytes) {
  const stream = new Blob([bytes]).stream().pipeThrough(new CompressionStream("deflate-raw"));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

export async function inflateRaw(bytes, max = ZIP_OUT_MAX) {
  const reader = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("deflate-raw")).getReader();
  const parts = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > max) {
      await reader.cancel().catch(() => {});
      throw new Error(`inflated past the ${max} byte limit`);
    }
    parts.push(value);
  }
  const out = new Uint8Array(total);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}
