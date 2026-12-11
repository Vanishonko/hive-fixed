// Encoding helpers. Hive uses base64url without padding for everything that
// crosses the wire and lowercase hex for everything the database compares.
//
// Hand-rolled rather than pulled from a library: these run on the hot path (every
// row, every event) and a dependency here would be one more origin the CSP has to
// allow.

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

// Reverse table for the URL-safe alphabet. -1 means "not a character we accept".
const B64_INDEX = (() => {
  const table = new Int16Array(128).fill(-1);
  for (let i = 0; i < B64.length; i++) table[B64.charCodeAt(i)] = i;
  return table;
})();

/** bytes -> base64url, no padding. */
export function b64u(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = "";
  for (let i = 0; i < b.length; i += 3) {
    const n = (b[i] << 16) | ((i + 1 < b.length ? b[i + 1] : 0) << 8) | (i + 2 < b.length ? b[i + 2] : 0);
    out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63];
    if (i + 1 < b.length) out += B64[(n >> 6) & 63];
    if (i + 2 < b.length) out += B64[n & 63];
  }
  return out;
}

/**
 * base64url -> bytes. Padding is optional and standard base64 is accepted, so a
 * value copied out of anywhere else still decodes.
 */
export function unb64u(str) {
  const s = String(str).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const out = new Uint8Array(Math.floor((s.length * 6) / 8));
  let acc = 0;
  let bits = 0;
  let o = 0;

  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    const v = code < 128 ? B64_INDEX[code] : -1;
    if (v < 0) {
      throw new Error(`bad base64 character ${JSON.stringify(s[i])} at index ${i}`);
    }
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (acc >> bits) & 0xff;
    }
  }

  return out.subarray(0, o);
}

/** bytes -> lowercase hex, the form ids and tokens take in the database. */
export function hex(buf) {
  const b = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let out = "";
  for (const byte of b) out += byte.toString(16).padStart(2, "0");
  return out;
}

/** lowercase hex -> bytes. */
export function unhex(str) {
  const s = String(str);
  if (s.length % 2) throw new Error("hex string must have an even length");
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) {
    const byte = parseInt(s.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(byte) || !/^[0-9a-fA-F]{2}$/.test(s.slice(i * 2, i * 2 + 2))) {
      throw new Error(`bad hex at index ${i * 2}`);
    }
    out[i] = byte;
  }
  return out;
}

/** n random bytes, base64url encoded. */
export function rand(n) {
  return b64u(crypto.getRandomValues(new Uint8Array(n)));
}

export const enc = new TextEncoder();
export const dec = new TextDecoder();
