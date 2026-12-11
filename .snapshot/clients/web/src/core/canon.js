// Canonical JSON, as upstream's `canon` defines it (app.js:549-554).
//
// This function is load-bearing for security: every signed event is signed over
// `canon(event) + "|" + serverId + "|" + room`. If two clients disagree about the
// byte string, they disagree about the signature, and a perfectly valid message
// is rejected as forged. That is why the rules are written down here rather than
// left implicit in a JSON.stringify call.
//
// The rules, exactly:
//   - object keys are sorted at every level (default JS `.sort()`, i.e. by UTF-16
//     code unit, not locale-aware)
//   - keys whose value is `undefined` are dropped entirely
//   - arrays keep their order; an `undefined` element becomes `null`
//   - anything else is `JSON.stringify(value)`, so numbers use JS's shortest
//     round-trip formatting
//
// Deliberately NOT RFC 8785 (JCS): JCS has different number and string escaping
// rules, and matching upstream matters more than matching a standard.

/**
 * @param {unknown} v
 * @returns {string} the canonical form
 */
export function canon(v) {
  if (Array.isArray(v)) {
    return "[" + v.map((x) => canon(x === undefined ? null : x)).join(",") + "]";
  }

  if (v && typeof v === "object") {
    const keys = Object.keys(v)
      .filter((k) => v[k] !== undefined)
      .sort();
    return (
      "{" +
      keys.map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") +
      "}"
    );
  }

  return JSON.stringify(v === undefined ? null : v);
}

/**
 * The exact bytes that get signed for an event.
 *
 * @param {object} event      the event without `sig`
 * @param {string} serverId   64 hex chars
 * @param {string} room       64 hex chars
 */
export function signingPayload(event, serverId, room) {
  return canon(event) + "|" + serverId + "|" + room;
}
