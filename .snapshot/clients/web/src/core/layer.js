// The `iv` prefix, which says which key sealed a row. Port of
// clients/rust/hive-core/src/layer.rs and upstream's layerOf (app.js:3947).
//
// | iv                    | layer                                        |
// |-----------------------|----------------------------------------------|
// | `plaintext`           | not encrypted (legacy channel)                |
// | `<base64url>`         | server key, epoch 0                           |
// | `e<n>:<base64url>`    | server key, epoch n (rotated after a kick)    |
// | `x:<base64url>`       | key-exchange key kx (key events)              |
// | `c<v>:<base64url>`    | private channel key, version v                |
// | `c<v>.<kid>:<b64>`    | private channel key, version v, key id kid    |
//
// Reading `iv` as plain base64 works for the common case and breaks the moment a
// server rotates a key, so this is not optional.

const PLAINTEXT = "plaintext";

/**
 * @param {string} iv
 * @returns {{kind: "plaintext"} | {kind: "epoch", epoch: number, iv: string} | {kind: "key-exchange", iv: string} | {kind: "channel", version: number, keyId: string|null, iv: string}}
 */
export function parseLayer(iv) {
  const t = String(iv ?? "");

  if (t === PLAINTEXT) return { kind: "plaintext" };

  if (t.startsWith("x:")) return { kind: "key-exchange", iv: t.slice(2) };

  if (t.startsWith("c")) {
    const m = /^c(\d{1,6})(?:\.([A-Za-z0-9_-]{4,40}))?:(.+)$/.exec(t);
    if (m) {
      return {
        kind: "channel",
        version: Number(m[1]),
        keyId: m[2] ?? null,
        iv: m[3],
      };
    }
  }

  const e = /^e(\d{1,6}):(.+)$/.exec(t);
  if (e) return { kind: "epoch", epoch: Number(e[1]), iv: e[2] };

  // Junk reads as epoch 0, exactly as the browser app does: a stricter parser
  // would start rejecting rows the reference client accepts.
  return { kind: "epoch", epoch: 0, iv: t };
}

/** The bare nonce, or null for a plaintext row. */
export function layerIv(layer) {
  return layer.kind === "plaintext" ? null : layer.iv;
}
