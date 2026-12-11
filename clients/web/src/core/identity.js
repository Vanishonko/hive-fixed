// The identity: a P-256 keypair that signs every event. There are no accounts in
// the message path — a user *is* a key, and the id is derived from the public
// point. Mirrors clients/rust/hive-core/src/identity.rs.
//
//   uid = base64url(sha256(raw public point))[0..22]
//
// The private key is exported as JWK and kept in localStorage. That is a real
// compromise: localStorage is readable by any script on this origin, so a XSS
// here is a stolen identity. Upstream makes the same tradeoff, and fixing it
// properly means a non-extractable key plus a passphrase-wrapped vault, which is
// a later step.

import { b64u, unb64u } from "./b64.js";

const STORAGE_KEY = "hive-web-identity";

// Key algorithms take a curve; sign/verify take a hash. Mixing them up throws
// "hash is required in EcdsaParams", which is exactly what the state test caught.
const KEY_ALG = { name: "ECDSA", namedCurve: "P-256" };
const SIGN_ALG = { name: "ECDSA", hash: "SHA-256" };

export class Identity {
  /** @param {CryptoKey} privateKey @param {Uint8Array} publicRaw @param {string} uid */
  constructor(privateKey, publicRaw, uid) {
    this.privateKey = privateKey;
    this.publicRaw = publicRaw;
    this.uid = uid;
    this._publicB64 = b64u(publicRaw);
  }

  get publicB64() {
    return this._publicB64;
  }

  /** @param {string} payload */
  async sign(payload) {
    const sig = await crypto.subtle.sign(SIGN_ALG, this.privateKey, new TextEncoder().encode(payload));
    // WebCrypto already produces the raw r||s form Hive expects, not DER.
    return b64u(new Uint8Array(sig));
  }

  /** Load the saved identity, or make one on first run. */
  static async loadOrCreate() {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      if (saved) return await Identity.fromJwk(JSON.parse(saved));
    } catch {
      // A corrupt entry must not brick the app: fall through and regenerate.
    }

    const identity = await Identity.generate();
    try {
      const priv = await crypto.subtle.exportKey("jwk", identity.privateKey);
      localStorage.setItem(STORAGE_KEY, JSON.stringify(priv));
    } catch {
      // Storage full or blocked: the session still works, it just will not persist.
    }
    return identity;
  }

  /** @param {JsonWebKey} jwk */
  static async fromJwk(jwk) {
    const privateKey = await crypto.subtle.importKey("jwk", jwk, KEY_ALG, true, ["sign"]);
    const publicRaw = new Uint8Array(await crypto.subtle.exportKey("raw", jwkToPublic(jwk)));
    return new Identity(privateKey, publicRaw, await uidOf(publicRaw));
  }

  static async generate() {
    const pair = await crypto.subtle.generateKey(KEY_ALG, true, ["sign", "verify"]);
    const publicRaw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
    return new Identity(pair.privateKey, publicRaw, await uidOf(publicRaw));
  }
}

/** Rebuild a verifiable public key from a JWK's x/y (WebCrypto needs the pair). */
function jwkToPublic(jwk) {
  return crypto.subtle.importKey(
    "jwk",
    { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y },
    KEY_ALG,
    true,
    ["verify"],
  );
}

/** `base64url(sha256(public point))[0..22]`. */
export async function uidOf(publicRaw) {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", publicRaw));
  return b64u(digest).slice(0, 22);
}

/** Import a sender's raw public point so a signature can be checked. */
export async function importPublicKey(publicRaw) {
  return crypto.subtle.importKey("raw", publicRaw, KEY_ALG, false, ["verify"]);
}

/** Verify `sigB64` over `payload` bytes with a raw public point. */
export async function verifySignature(publicRaw, payload, sigB64) {
  const key = await importPublicKey(publicRaw);
  const sig = unb64u(sigB64);
  if (sig.length !== 64) {
    throw new Error(`signature must be 64 raw bytes, got ${sig.length}`);
  }
  const ok = await crypto.subtle.verify(SIGN_ALG, key, sig, new TextEncoder().encode(payload));
  if (!ok) throw new Error("signature does not verify");
  return true;
}
