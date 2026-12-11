# Hive: accounts, sessions and the vault — reimplementation spec

Source of truth: `upstream-hive/app.js` (31,537 lines in this reference clone), `setup-accounts.sql`
(v1, the base schema), `setup-accounts-v2.sql` (v2, the current sign-in), plus the optional modules
`setup-notes.sql`, `setup-friends.sql`, `setup-trusted.sql`. Every claim cites the JS function and
line (`app.js:1656 accountKeys`) or the SQL file and line (`setup-accounts-v2.sql:82`). Line numbers
are from this clone; use the function/table names as anchors if they drift.

Scope: how a username/password/recovery-code becomes keys, the exact RPC contract of the account
backend (Postgres functions called through Supabase PostgREST), the opaque session token, the
vault/account-data encryption format, what an account unlocks, the client boot flow, and what a Rust
reimplementation needs. Chat messages, servers, invites, roles and presence are other specs; the
general crypto notation is also in `docs/map/crypto.md` §0 and §5.

---

## 0. The model in one picture

```
username + password ──normalize──► PBKDF2-HMAC-SHA256(600 000, salt "hive/v2/"+user) ─► master (32 B)
                                                                        │
                                              HKDF-SHA256(salt=32 zero bytes)
                                      ┌─────────────────┴──────────────────┐
                              info "hive/auth"                    info "hive/vault"
                                      │                                    │
                              auth = 64 lowercase hex            wallet key = AES-256-GCM key
                                      │                          (VK, never leaves the device)
                                      ▼                                    │
                        sent to the server as p_auth                       │ seals account data
                        (never the password)                               ▼
                                                              account key "vault":
                                                              VK wrapped under password's
                                                              vault key and recovery code's
                                                              vault key (AES-GCM, AAD strings)

recovery code (browser-made, XXXX-XXXX-XXXX-XXXX, 80 bits)
        │ same construction, salt "hive/v2-rc/"+user, normalized code
        ├─► rc auth  (bcrypt-hashed by the server; used to recover)
        └─► rc vault key (opens the recovery wrap of VK)
```

The server (anyone who can read the database) sees only: usernames, bcrypt hashes of **auth** and
**rc auth** (cost 10), SHA-256 hashes of session tokens, and opaque JSON: the `vault` record, the
sealed account blobs, plaintext settings/favorites. It never sees the password, the recovery code,
or the vault key.

Facts that decide most of the implementation:

* **v2 accounts** (all new ones; `hive_users.kdf = 2`) derive `auth` client-side. The server stores
  `bcrypt(auth)` in `hive_users.pass_hash` and `bcrypt(rc auth)` in `recovery_hash`
  (`setup-accounts-v2.sql:82-109`, `:119-147`).
* **v1 accounts** (`kdf = 1`, the default) stored `bcrypt(password)` and `bcrypt(normalized code)`;
  the client still supports them once, then upgrades them to v2 at the next sign-in or recovery
  (`app.js:1917-1925 upgradeAccount`, `app.js:2019-2032`, `app.js:2041-2058`).
* The **opaque session token** is 32 random bytes as 64 lowercase hex; the server keeps only
  `sha256(token)` hex and a 90-day expiry (`setup-accounts.sql:27-34`, `:85-110`).
* The **vault key VK** is 32 random bytes made on the device that creates the account (or on
  recovery when the old vault can't be opened); it is kept per device in `hive-vault-key`
  (`app.js:1684-1703`).
* bcrypt exists **only server-side** (Postgres `pgcrypto`); the Rust client implements PBKDF2,
  HKDF, SHA-256 and AES-GCM and never hashes a password with bcrypt.

### Notation

| Notation | Meaning |
|---|---|
| `b64u(b)` | standard base64 of bytes, `+`→`-`, `/`→`_`, all `=` padding stripped (`app.js:67`). Decoder `unb64u` also accepts `+`/`/` and restores padding (`app.js:72`). |
| `hex(b)` | lowercase hex, no separators (`app.js:77`). |
| `SHA256(x)` | SHA-256 over the UTF-8 bytes of `x`, 32-byte digest. |
| `seal(key, aad, obj)` | AES-256-GCM, 12-byte random IV, 128-bit tag appended to the ciphertext (WebCrypto output), `additionalData` = UTF-8 bytes of the AAD string, plaintext = `JSON.stringify(obj)` UTF-8; returns `{iv: b64u(iv), ct: b64u(ct‖tag)}` (`app.js:429-439`). |
| `unseal(key, aad, iv, ct)` | inverse: `JSON.parse(UTF8(decrypt(...)))`; throws on a bad tag. |
| `HKDF-256(ikm, info)` | HKDF-SHA256, **salt = 32 zero bytes** (`new Uint8Array(32)`), info = UTF-8 of the ASCII string, 32 bytes out (`app.js:1656-1665`). |
| `HKDF-AES(ikm, info)` | same parameters, output imported as a non-extractable AES-256-GCM key. |
| `PBKDF2(secret, salt)` | PBKDF2-HMAC-SHA256, **600,000 iterations**, 256-bit output; secret/salt are UTF-8 bytes (`app.js:1656-1658`). |
| `canon(obj)` | JSON with object keys sorted recursively (`app.js:550-554`); only used for equality checks, never for crypto. |
| `uid` | `b64u(SHA256(raw P-256 public key)).slice(0, 22)` — the public identity id (`app.js:487`). |

---

## 1. Derivation: username + password → keys

### 1.1 Input normalization (byte-exact)

This is the part a reimplementation most easily gets wrong, because the **salt contains the
username** and the password is Unicode-normalized.

| Input | Normalization | Where |
|---|---|---|
| Username | client: `String(value).trim().toLowerCase()` before validation and derivation (`app.js:2006`); server: `lower(btrim(coalesce(p_username,'')))` (`setup-accounts-v2.sql:85`, `setup-accounts.sql:149`). Allowed alphabet after normalization: `^[a-z0-9_.-]{3,24}$`. | `app.js:2007`, `setup-accounts-v2.sql:88` |
| Password | `String(password).normalize("NFC")`, then UTF-8 bytes. | `app.js:1666 pwKeys` |
| Recovery code | `String(code ?? "").replace(/[\s-]/g, "").toUpperCase()` (JS `\s`: all Unicode whitespace; strip all hyphens and whitespace; uppercase) then UTF-8 bytes. | `app.js:1655 normCode` |

The salt is an ASCII string: `"hive/v2/" + username` for the password and
`"hive/v2-rc/" + username` for the recovery code (`app.js:1666-1667`). The username in the salt is
the canonical lowercased/trimmed form, i.e. exactly `account.user` as the server returns it. There
is no username-change feature, and a different casing/whitespace at sign-up would produce a
different salt, hence a different `auth` that the server's bcrypt hash would reject.

Password length is a **client-side** policy in v2: at least 8 JS characters (`[...pw].length < 8`,
`app.js:2012`); there is no server-side 72-byte limit on v2 because only `auth` (64 bytes) is sent.
(v1 `hive__check_password` enforced 8 chars and ≤72 bytes — `setup-accounts.sql:73-82`.) The input
field caps at 200 chars (`app.js:1982-1984`). Hidden notes use their own password (min 6, see §4.6).

### 1.2 `accountKeys(secret, salt)` — `app.js:1656-1665`

```js
base   = importKey("raw", UTF8(secret), "PBKDF2")
master = deriveBits({name:"PBKDF2", hash:"SHA-256", salt:UTF8(salt), iterations:600000}, base, 256)
hk     = importKey("raw", master, "HKDF")
info(s)= {name:"HKDF", hash:"SHA-256", salt:new Uint8Array(32), info:UTF8(s)}
return {
  auth:  hex(deriveBits(info("hive/auth"), hk, 256)),                       // 64 lowercase hex
  vault: deriveKey(info("hive/vault"), hk, {name:"AES-GCM", length:256})    // AES key, non-extractable
}
```

* PBKDF2 output is the 32-byte `master`; it is not used directly for anything else.
* Both HKDF expansions use the **same** 32-byte master, the **same** all-zero 32-byte salt, and
  differ only in the info string. Output length 32 bytes each.
* `hive/auth` and `hive/vault` are exact ASCII, no version suffix. The `hive/v2/` version lives in
  the PBKDF2 salt, not in the HKDF info.
* `auth` is what the client sends to the server as the password-equivalent; the server bcrypts it.
* The vault key is imported for AES-GCM use only; in JS it is non-extractable. In a Rust client it
  is simply the 32-byte HKDF output.

Wrapper functions (`app.js:1666-1667`):

```js
pwKeys(user, pw)   = accountKeys(String(pw).normalize("NFC"), "hive/v2/" + user)
rcKeys(user, code) = accountKeys(normCode(code),             "hive/v2-rc/" + user)
```

### 1.3 Vault key and vault id

* **VK** = 32 random bytes from `crypto.getRandomValues` (`app.js:1921`, `:2037`, `:2052`).
* **Vault id** (`app.js:1668-1671 vaultIdOf`):

```js
b   = concat(UTF8("hive/vault-id|"), VK)          // no separator after '|'
id  = b64u(SHA256(b)).slice(0, 16)                // slice the Base64URL STRING to 16 chars
```

16 base64url characters encode exactly the first 12 bytes of the 32-byte digest (16 × 6 = 96 bits),
so character-slicing and encoding-then-slicing are equivalent here. It is used to detect that the
vault key changed (`vid` fields), not as a secret.

### 1.4 Recovery code

The browser makes the code; the database never knows it (`app.js:1651-1654`):

```js
CODE_ABC = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"   // 32 chars, no 0/O/1/I
bytes = crypto.getRandomValues(new Uint8Array(16))   // 16 bytes, 80 bits
code  = for i in 0..15: (i>0 && i%4==0 ? "-" : "") + CODE_ABC[bytes[i] % 32]
      // => "XXXX-XXXX-XXXX-XXXX" (19 chars incl. 3 dashes; 16 symbols)
```

`byte % 32` is unbiased because the alphabet has exactly 32 entries. The server's v1 helper
`hive__new_code()` generated the identical format (`setup-accounts.sql:53-65`), so v1 and v2 codes
are interchangeable in format. The v2 code is only stored as `bcrypt(rc auth)`; the v1 code was
stored as `bcrypt(norm_code(code))`.

The recovery flow derives `rcKeys(user, code)` exactly like the password path (§1.2) and uses
`rc.auth` as the recovery secret and `rc.vault` as the key that opens the recovery wrap of VK.
`rc.auth` and `rc.vault` are independent of the password's pair (different PBKDF2 salt).

### 1.5 The vault record wraps — `app.js:1673-1683`

```js
wrapVault(VK, pwVaultKey, rcVaultKey, rcWrap = null) => ({
  v: 1,
  id: vaultIdOf(VK),
  pw: seal(pwVaultKey, "hive/vault/pw", { k: b64u(VK) }),
  rc: rcWrap || seal(rcVaultKey, "hive/vault/rc", { k: b64u(VK) })
})
unwrapVault(v, key, which) => {                 // which = "pw" | "rc"
  if (!v || typeof v !== "object" || !v[which]) return null;
  try { raw = unb64u(unseal(key, "hive/vault/" + which, v[which].iv, v[which].ct).k);
        return raw.length === 32 ? raw : null } catch { return null }
}
```

* The AADs are exactly `"hive/vault/pw"` and `"hive/vault/rc"`.
* The wrapped plaintext is `{"k":"<b64u(VK)>"}` (JSON, UTF-8).
* `wrapVault`'s fourth argument reuses an existing `rc` wrap byte-for-byte. A password change must
  keep the stored `rc` object (`app.js:2074`: `wrapVault(raw, nk.vault, null, v.rc)`).
* The vault record is stored as the account data value under key `"vault"`
  (`setup-accounts-v2.sql:107`, `:145`, `:214`, `:244`); its own shape is **not** `{v, vid, iv, ct}`.
* Size limit: the server accepts only a JSON object whose `p_vault::text` is ≤ 8192 bytes
  (`setup-accounts-v2.sql:43-50`), exception `Bad vault.` Anything else is rejected before storage.

### 1.6 Legacy v1 derivation (only needed to upgrade old accounts)

For `kdf = 1` accounts the database still holds `bcrypt(password)` and `bcrypt(normalized_code)`
(`setup-accounts.sql:146-171`, `:194-224`). The v2 client:

1. calls `hive_kdf(username)`; on `1` it calls `hive_login(username, password)` with the **raw
   typed password** (no NFC normalization, no PBKDF2) — this is the last time the server sees it;
2. then calls `hive_upgrade_kdf(token, old_password, auth, rc_auth, vault)` with a fresh client-made
   recovery code and a fresh VK (`app.js:1917-1925 upgradeAccount`, `:2021-2024`);
3. on recovery it calls v1 `hive_recover(username, code, new_password)`, then upgrades with the new
   password (`app.js:2043-2047`). The server-made v1 recovery code is shown only if the upgrade
   failed; normally the client shows the **new** v2 code.

Timing equalization: for an unknown username the v1 login/recover functions still run one bcrypt
with a fresh salt so response time does not reveal existence (`setup-accounts.sql:180-183`,
`:204-207`).

### 1.7 Test vectors (informative)

Computed with the same WebCrypto calls as `app.js:1656-1683` (Node 26 `crypto.subtle`, which
follows the same WebCrypto spec as the browser). Fixed inputs: username `alice`, password `Test-Passw0rd!`, recovery
code input `abcd-efgh-jklm-npqr` (normalizes to `ABCDEFGHJKLMNPQR`), VK = bytes `00..1f`, deterministic
IV = bytes `00..0b`.

```
pw.master = f863be906af5d3cee9da6c6c109a131e5e881be09eb90e576c3fa4aa4721c85d
pw.auth   = 1765ea8dc05548294de3f50952ac3786b06829675c9d79534c8be788bc891bae
pw.vault  = 16a4df0b4ea28ed25122df39fda477004677536e17ba1f94064c157aa2af20f2
rc.master = 5182ce314fee2383e1214df3697902af58766732d937ca80c235980447c037ef
rc.auth   = 594655ed4a039273d2c58103c51e62ec0ed9e04dc22639508d4daab05f3d38aa
rc.vault  = ab40c5fdfdbcc67567c13be15a508f817f34da2ff4061764b499834a8de3f938
VK        = 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
b64u(VK)  = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8
vaultId   = vmjFI7F1NRaYvYLN        (b64u(SHA256("hive/vault-id|"‖VK))[0:16])
wrap.pw   = {"iv":"AAECAwQFBgcICQoL","ct":"R7tOBAJX9Mqah8zyGNFi_wB3tUP7UjRG580hqLDmBfaiVYY0VtxjJQdFYfvshn4LNQEbs5wwmNPUEzCqeG1CiU0u0w"}
wrap.rc   = {"iv":"AAECAwQFBgcICQoL","ct":"jjW3IQMIsAutapOWTM0cvWTfaenpgGEHhDRg9rFuDuDzkmFpAxv6E58zKutIdEtBXXf7jY0fJ5Cukzm6CGNxGZasWQ"}
```

(`wrap.pw`/`wrap.rc` use plaintext `{"k":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"}` and AADs
`hive/vault/pw` / `hive/vault/rc`.) A Rust implementation should reproduce `pw.auth`, `pw.vault`,
`vaultId`, `wrap.pw.ct` on the first try — that validates the whole chain.

---

## 2. RPCs

### 2.1 Transport

The page is static HTML/JS. All account calls go through Supabase's PostgREST RPC endpoint with the
project's **public anon key** (`upstream-hive/config.js:4-6`); there is no account JWT, no cookie and
no `Authorization: Bearer <session token>`. The account session token is passed **inside the JSON
arguments** as `p_token`.

* Client: `window.supabase.createClient(supabaseUrl, supabaseAnonKey, {auth:{persistSession:false,
  autoRefreshToken:false}})` (`app.js:708-717`), then `sb.rpc(fn, args)` (`app.js:1338`).
* Wire call: `POST {supabaseUrl}/rest/v1/rpc/{fn}` with headers `apikey: <anon key>`,
  `Authorization: Bearer <anon key>`, `Content-Type: application/json`; body = JSON object whose keys
  are the Postgres parameter names.
* Response: HTTP 200 + JSON of the function result. Exceptions arrive as an error body
  (`{message, code, details, hint}`); the client surfaces `message` and the SQLSTATE as `error.code`.
* Two error styles, deliberately different (`setup-accounts.sql:9-12`):
  * **wrong secret** returns a normal JSON object `{"error": "..."}` (HTTP 200), so the failed-try
    counter commits instead of being rolled back with an exception;
  * **bad input / refused operation** raises a Postgres exception with a human-readable message;
  * a dead token raises SQLSTATE `28000`, which the client treats specially: `account.clear()`,
    toast, and a reset/`hive_reset_info` re-check in 30 s (`app.js:1340-1347`).
* Client wrapper `accountRpc(fn, args)` (`app.js:1333-1349`): if `error` → throw `Error(message)`;
  else if `data` is an object with a string `error` field → throw `Error(data.error)`; else return
  `data`. Result `null` is preserved (used by `hive_whoami`).

Demo mode (`config.js` URLs empty or `?demo` in the URL, `app.js:43`) replaces all of this with
`demoAccountRpc` (`app.js:1425-1631`) which keeps accounts in `localStorage["hive-demo-accounts"]`
and uses SHA-256 stand-ins instead of bcrypt. It is non-normative for a Rust client; the message
texts, argument names, return shapes, 90-day sessions and 10-try lockout are mirrored for app
parity.

### 2.2 Signature and return summary

All functions are `SECURITY DEFINER` with `search_path = ''`, granted to `anon`; the tables they use
have RLS on with no policies and no grants, so the public key can only call these functions
(`setup-accounts.sql:292-308`, `setup-accounts-v2.sql:248-287`).

| RPC (PostgREST name) | Postgres arguments (exact names/types) | Returns (PostgREST JSON) | Writes |
|---|---|---|---|
| `hive_kdf` | `p_username text` | integer `1` or `2` (`2` when unknown) | — |
| `hive_signup_v2` | `p_username text, p_auth text, p_rc_auth text, p_vault jsonb DEFAULT null` | `{"token": "<64hex>", "username": "<canonical>"}` | new `hive_users` row (`kdf=2`), session, `"vault"` data |
| `hive_login` | `p_username text, p_password text` | `{"token", "username"}` or `{"error"}` | new session; failed/lock reset on success |
| `hive_whoami` | `p_token text` | `{"username": "<name>"}` or JSON `null` | — |
| `hive_upgrade_kdf` | `p_token text, p_old_password text, p_auth text, p_rc_auth text, p_vault jsonb DEFAULT null` | `{"ok": true}` or `{"error"}` | `pass_hash`, `recovery_hash`, `kdf=2`, failed/lock reset, `"vault"` |
| `hive_recover_vault` | `p_username text, p_rc_auth text` | `{"vault": <stored value or null>}` or `{"error"}` | failed/lock reset only |
| `hive_change_auth` | `p_token text, p_old_auth text, p_new_auth text, p_vault jsonb DEFAULT null` | `{"ok": true}` or `{"error"}` | `pass_hash`, failed/lock reset, other sessions deleted, `"vault"` |
| supporting: `hive_recover_v2` | `p_username text, p_rc_auth text, p_new_auth text, p_new_rc_auth text, p_vault jsonb DEFAULT null` | `{"token", "username"}` or `{"error"}` | both hashes, all sessions deleted + new one, `"vault"` |
| supporting: `hive_get` | `p_token text, p_key text` | the stored JSONB value or JSON `null` | — |
| supporting: `hive_set` | `p_token text, p_key text, p_value jsonb` | JSON `null` (void) | one `hive_user_data` row (refuses key `vault`) |
| supporting: `hive_logout` | `p_token text` | JSON `null` (void) | deletes that session |
| legacy v1: `hive_signup`, `hive_recover`, `hive_change_password` | `(p_username,p_password)`, `(p_username,p_code,p_new_password)`, `(p_token,p_old,p_new)` | `{"token","recovery_code","username"}` / same / `{"ok":true}` | v1 hashes + session (`hive_login` above serves both kinds) |

The SQL function signatures are literally these, e.g. `public.hive_signup_v2(p_username text,
p_auth text, p_rc_auth text, p_vault jsonb default null)` (`setup-accounts-v2.sql:82`); PostgREST
matches the JSON keys to the parameter names, so **the names above are the wire contract**.
`p_vault` omitted or `null` means "store nothing / leave the stored vault as it is" (`hive__put`
returns early on null, `setup-accounts-v2.sql:53-65`; for an existing account that is "leave it as
it is", for a brand-new account it is "no vault yet").

### 2.3 Per-RPC detail

#### `hive_kdf(p_username)` — `setup-accounts-v2.sql:73-76`

* Canonicalizes with `lower(btrim(coalesce(p_username,'')))`; selects `hive_users.kdf::int`.
* Returns `coalesce(kdf, 2)`: unknown usernames report **2**. This is intentional and does not leak
  more than sign-up already does ("That username is taken"); it only tells whether an existing
  account is still old.
* The client must call this **before** sign-in/recovery/change-password: `2` selects the derived
  path, `1` selects the v1 password/code path and then upgrades. `hive_login` itself has no kdf
  parameter; a v2 auth sent to a v1 account simply fails bcrypt (and vice versa).

#### `hive_signup_v2(p_username, p_auth, p_rc_auth, p_vault)` — `setup-accounts-v2.sql:82-109`

1. Canonical username; enforce `^[a-z0-9_.-]{3,24}$`, else exception
   `Usernames are 3 to 24 characters: letters, numbers, dot, dash or underscore.`
2. `hive__check_auth(p_auth)` and `hive__check_auth(p_rc_auth)`: both must match `^[0-9a-f]{64}$`,
   else exception `This needs the newest version of Hive. Please reload the page.`
3. `hive__check_vault(p_vault)`: null or a JSON object, `octet_length(p_vault::text) <= 8192`, else
   `Bad vault.`
4. Sign-up throttle: if ≥ 200 users were created in the last hour (global), exception
   `Too many new accounts right now. Please try again later.`
5. Insert `hive_users(username, pass_hash, recovery_hash, kdf)` with
   `pass_hash = crypt(p_auth, gen_salt('bf', 10))`,
   `recovery_hash = crypt(p_rc_auth, gen_salt('bf', 10))`, `kdf = 2`. Unique violation →
   `That username is taken.`
6. Store `p_vault` under account data key `"vault"` **in the same transaction** (an account never
   exists without the vault its first device made, unless the caller passed null).
7. Return `{"token": hive__new_token(id), "username": canonical_name}`.

The client generates the recovery code, derives `pk = pwKeys(user,password)` and
`rk = rcKeys(user,code)`, makes a fresh 32-byte VK, and sends
`p_vault = wrapVault(VK, pk.vault, rk.vault)` (`app.js:2034-2040`).

#### `hive_login(p_username, p_password)` — `setup-accounts.sql:173-192`

Used for **both** kinds: for `kdf=2` accounts `p_password` is the 64-hex `auth`; for `kdf=1` it is
the raw password. Behaviour:

1. `select ... for update` the user by canonical username.
2. Not found → run one dummy `crypt(coalesce(p_password,''), gen_salt('bf',10))` (timing), return
   `{"error": "Wrong username or password."}`.
3. `locked_until > now()` → `{"error": "Too many wrong tries. This account is locked for N more
   minute(s)."}` (minutes = `greatest(1, ceil(seconds/60))`, `setup-accounts.sql:123-128`).
4. `pass_hash <> crypt(p_password, pass_hash)` → `hive__fail(id, 'Wrong username or password.')`.
   `hive__fail` increments `failed_count`; at 10 it resets the counter and sets
   `locked_until = now() + 15 minutes`, returning the lock message (`setup-accounts.sql:130-142`).
5. Success: `failed_count = 0`, `locked_until = NULL`, return
   `{"token": hive__new_token(id), "username": username}` (server-canonical username).

The client derives `pk = pwKeys(user, password)` and sends `p_password = pk.auth` for kdf 2
(`app.js:2026-2027`).

#### `hive_whoami(p_token)` — `setup-accounts.sql:256-264`

* Returns `{"username": "..."}` when the token is valid and unexpired, else JSON `null`.
* Does not raise on a bad token and does not extend the session (no sliding expiry).
* Client boot: `null` ⇒ `account.clear()`, toast "You were signed out of your Hive account", schedule
  a reset re-check (`app.js:1869-1870`).

#### `hive_upgrade_kdf(p_token, p_old_password, p_auth, p_rc_auth, p_vault)` — `setup-accounts-v2.sql:119-147`

1. `p_token` → user id (`hive__need_user`, SQLSTATE 28000 if dead) and row lock.
2. Validate both new auth blobs (64 hex) and the vault shape/size.
3. `kdf <> 1` → exception `This account already uses the new sign-in.`
4. Locked → `{"error": <lock message>}`.
5. `pass_hash <> crypt(p_old_password, pass_hash)` → `{"error": "The current password is wrong."}`
   via `hive__fail` (counts).
6. Replace **both** hashes: `crypt(p_auth, gen_salt('bf',10))`, `crypt(p_rc_auth,
   gen_salt('bf',10))`, set `kdf = 2`, reset failed/locked; store `p_vault`.
7. Return `{"ok": true}`. **Other sessions stay signed in.**

Old recovery codes stop working the moment this succeeds; the client shows the new code once
(`app.js:2002 upgraded`, `app.js:2066`, `app.js:2024`).

#### `hive_recover_vault(p_username, p_rc_auth)` — `setup-accounts-v2.sql:154-176`

Recovery step 1: recover the wrapped VK before the new secrets exist.

1. Canonical username; row lock; unknown user ⇒ dummy bcrypt then
   `{"error": "Wrong username or recovery code."}`.
2. `kdf <> 2` ⇒ exception `This account still uses the old sign-in. Please reload the page and try
   again.`
3. Locked ⇒ `{"error": <lock message>}`.
4. `recovery_hash <> crypt(p_rc_auth, recovery_hash)` ⇒
   `{"error": "Wrong username or recovery code."}` via `hive__fail` (counts).
5. Reset failed/locked; return `{"vault": (select value from hive_user_data where user_id=... and
   key='vault')}` — the raw vault record or `null`. **Changes nothing else.**

The client unwraps with `unwrapVault(v, old.vault, "rc")`; if it is null/unopenable it makes a fresh
32-byte VK — the old synced identity/servers are then unreachable (`app.js:2050-2053`).

#### `hive_change_auth(p_token, p_old_auth, p_new_auth, p_vault)` — `setup-accounts-v2.sql:221-246`

Changing the password while signed in.

1. Token → user id and row lock (28000 if dead).
2. Validate `p_new_auth` (64 hex) and vault shape/size (`p_old_auth` is not format-checked here; it
   is compared with bcrypt).
3. `kdf <> 2` ⇒ exception `This account still uses the old sign-in. Please sign in again first.`
4. Locked ⇒ `{"error": <lock message>}`.
5. `pass_hash <> crypt(p_old_auth, pass_hash)` ⇒ `{"error": "The current password is wrong."}` via
   `hive__fail`.
6. Set `pass_hash = crypt(p_new_auth, gen_salt('bf',10))`, reset failed/locked.
7. `delete from hive_sessions where user_id = id and token_hash <> sha256hex(current p_token)`:
   **keeps this session, signs out the others.**
8. Store `p_vault`; return `{"ok": true}`.

The client re-wraps VK under the new password's vault key and passes the existing `vault.rc` object
through unchanged (`app.js:2070-2077`); if it cannot obtain VK (no readable vault and no local raw
key), it sends `p_vault = null` and the stored vault is left alone.

#### Supporting: `hive_recover_v2(p_username, p_rc_auth, p_new_auth, p_new_rc_auth, p_vault)` — `setup-accounts-v2.sql:184-216`

Recovery step 2 / forgot password for v2 accounts.

1. Validate both new auth blobs and the vault.
2. Unknown user ⇒ dummy bcrypt + `{"error": "Wrong username or recovery code."}`.
3. `kdf <> 2` ⇒ exception (reload the page); locked ⇒ lock error.
4. `recovery_hash <> crypt(p_rc_auth, recovery_hash)` ⇒ generic error via `hive__fail`.
5. Replace both hashes (cost 10), reset failed/locked; **delete every session of the user**.
6. Store `p_vault`; mint a new session; return `{"token", "username"}`.

The client derives `old = rcKeys(user, code)`, gets the vault me, unwraps with `old.vault`/`"rc"`
(or fresh VK), makes a new recovery code and `rk`, derives `pk = pwKeys(user,newPassword)`, and sends
both new wrap halves (`app.js:2049-2057`).

#### Supporting: `hive_get` / `hive_set` — `setup-accounts.sql:266-290`, `setup-accounts-v2.sql:269-287`

* `hive_get(p_token,p_key)` → `jsonb` value or `null`; key must match `^[a-z0-9_-]{1,40}$` else
  `Bad key.`; token invalid → 28000.
* `hive_set(p_token,p_key,p_value)`:
  * key regex as above; `p_key = 'vault'` ⇒ exception
    `The vault can only change together with your password.` (a stolen token cannot replace the
    vault);
  * `p_value IS NULL` ⇒ `No value.`;
  * `octet_length(p_value::text) > 262144` ⇒ `That is too much data to save (256 KB at most).`
    (trusted accounts: 1 MB, `setup-trusted.sql:96-124`);
  * new key when the account already has ≥ 20 keys ⇒ `Too many saved settings for this account.`
    (trusted: 60);
  * upsert `hive_user_data(user_id,key,value,updated_at=now())`.

#### Legacy v1 RPCs (only while old accounts still exist)

* `hive_signup(p_username,p_password)` → validates username + password (8 chars…72 bytes), 200/hour
  throttle, generates a code with `hive__new_code()`, stores `bcrypt(password)` and
  `bcrypt(norm_code(code))`, returns `{"token","recovery_code","username"}`.
* `hive_recover(p_username,p_code,p_new_password)` → bcrypt-compares normalized code, sets a new
  password and a **new server-made recovery code**, deletes all sessions, returns
  `{"token","recovery_code","username"}`.
* `hive_change_password(p_token,p_old,p_new)` → bcrypt compare, delete other sessions, `{"ok":true}`.
* `hive_logout` is shared by both versions.

### 2.4 What the server stores (v2)

```sql
-- setup-accounts.sql:17-42 + setup-accounts-v2.sql:27 + setup-trusted.sql:39-42
hive_users(
  id uuid pk default gen_random_uuid(),
  username text not null unique check (username ~ '^[a-z0-9_.-]{3,24}$'),
  pass_hash text not null,              -- bcrypt cost 10 of auth (v2) or of the password (v1)
  recovery_hash text not null,          -- bcrypt cost 10 of rc auth (v2) or of norm_code(code) (v1)
  kdf smallint not null default 1,      -- 1 old, 2 v2
  failed_count int not null default 0,
  locked_until timestamptz,
  created_at timestamptz not null default now(),
  manager boolean not null default false, trusted boolean not null default false,
  trusted_by text, trusted_at timestamptz            -- added by setup-trusted.sql
)
hive_sessions(
  token_hash text primary key,          -- hex(sha256(token)); the token itself is never stored
  user_id uuid not null references hive_users(id) on delete cascade,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default now() + interval '90 days'
)
hive_user_data(
  user_id uuid not null references hive_users(id) on delete cascade,
  key text not null check (key ~ '^[a-z0-9_-]{1,40}$'),
  value jsonb not null,
  updated_at timestamptz not null default now(),
  primary key (user_id, key)
)
```

All three tables have RLS enabled with **no policies** and `revoke all` from `public, anon,
authenticated`; only the SECURITY DEFINER functions (running as their owner) touch them. Every
account gets 20 data keys × 256 KB (60 × 1 MB when trusted).

Bcrypt: `extensions.crypt(secret, extensions.gen_salt('bf', 10))` — bcrypt, cost factor **10**,
per-hash random salt. Each v2 auth is 64 ASCII hex characters (64 bytes < the 72-byte bcrypt input
limit). Recovery auth is likewise hashed. The database never has a reversible form of either.

### 2.5 Error semantics cheat-sheet

| Situation | Shape |
|---|---|
| Wrong password/auth/code, unknown username | HTTP 200 `{"error": "Wrong username or password."}` / `{"error": "Wrong username or recovery code."}`; failed counter committed |
| Account locked | HTTP 200 `{"error": "Too many wrong tries. This account is locked for N more minute(s)."}` |
| Current password wrong (change/upgrade) | HTTP 200 `{"error": "The current password is wrong."}` via `hive__fail` |
| Username taken | exception `That username is taken.` |
| Bad username format | exception `Usernames are 3 to 24 characters: letters, numbers, dot, dash or underscore.` |
| Sign-up flood (≥200/h) | exception `Too many new accounts right now. Please try again later.` |
| `p_auth`/`p_rc_auth` not 64 lowercase hex | exception `This needs the newest version of Hive. Please reload the page.` |
| Vault not an object or > 8192 bytes | exception `Bad vault.` |
| Dead/unknown token on a token function (except `hive_whoami`, which returns JSON `null`) | exception with SQLSTATE `28000`, message `You are signed out. Please sign in again.` |
| `hive_set` on `"vault"` | exception `The vault can only change together with your password.` |
| `hive_set` null / too big / too many keys | exceptions `No value.` / `That is too much data to save (256 KB at most).` / `Too many saved settings for this account.` |
| Wrong kdf generation | exceptions quoted in §2.3 (`This account still uses the old sign-in…`, `This account already uses the new sign-in.`) |
| Optional SQL file missing | PostgREST `PGRST202 Could not find the function …`; the client degrades (flags stay false, notes say setup missing, add-by-username says setup needed) |

The client never trusts a 200 blindly: `accountRpc` inspects `error`, `data.error`, and SQLSTATE
`28000` (`app.js:1333-1349`). The human-facing strings above are used verbatim in the UI; a Rust
client that wants parity should keep them.

### 2.6 Client call sequences

```
SIGN UP (v2)
  rc = newRecoveryCode(); VK = random32
  pk = pwKeys(user, password); rk = rcKeys(user, rc)
  vault = wrapVault(VK, pk.vault, rk.vault)
  POST hive_signup_v2 {p_username, p_auth: pk.auth, p_rc_auth: rk.auth, p_vault: vault}
    -> {token, username}
  store token+username; store VK (hive-vault-key); show rc once ("I saved it" checkbox); afterSignIn()

SIGN IN (v2)
  kdf = POST hive_kdf {p_username}
  if kdf == 2:
    pk = pwKeys(user, password)
    POST hive_login {p_username, p_password: pk.auth} -> {token, username}
    v = POST hive_get {p_token: token, p_key: "vault"} -> vault record
    VK = unwrapVault(v, pk.vault, "pw")            # null => signed in without vault
    store token+username; if VK: store b64u(VK); afterSignIn()
  if kdf == 1: raw hive_login -> hive_upgrade_kdf -> same as above with the new VK

CHANGE PASSWORD (signed in, kdf 2)
  old = pwKeys(user, oldPassword); new = pwKeys(user, newPassword)
  v = hive_get(token, "vault")
  VK = unwrapVault(v, old.vault, "pw") (or local hive-vault-key when v.id matches)
  nv = VK && v && v.rc ? wrapVault(VK, new.vault, null, v.rc) : null
  POST hive_change_auth {p_token, p_old_auth: old.auth, p_new_auth: new.auth, p_vault: nv} -> {ok}

RECOVER (v2)
  old = rcKeys(user, code)
  {vault} = POST hive_recover_vault {p_username, p_rc_auth: old.auth}
  VK = unwrapVault(vault, old.vault, "rc") || random32()
  rc' = newRecoveryCode(); pk' = pwKeys(user, newPassword); rk' = rcKeys(user, rc')
  POST hive_recover_v2 {p_username, p_rc_auth: old.auth, p_new_auth: pk'.auth,
                        p_new_rc_auth: rk'.auth, p_vault: wrapVault(VK, pk'.vault, rk'.vault)}
    -> {token, username}; store; show rc' once
```

---

## 3. Session

### 3.1 Token format

* `token = encode(extensions.gen_random_bytes(32), 'hex')` — **64 lowercase hex characters**
  (32 random bytes = 256 bits), `setup-accounts.sql:85-98`.
* The client validates tokens it receives/stores with `^[0-9a-f]{64}$` (`app.js:1458`,
  `:1573`; SQL `hive__session_user` does the same, `setup-accounts.sql:106`).
* It is **opaque** to the client: it is not derived from anything, is not a JWT, carries no claims,
  and is not valid for Supabase auth. Only the account RPCs interpret it.

### 3.2 Server-side storage, lifetime, limits

* `hive_sessions.token_hash = hex(sha256(token))`; the plaintext token is returned once, at mint
  time, and never stored (`setup-accounts.sql:27-34`, `:85-98`).
* `expires_at = created_at + interval '90 days'` — a **fixed 90-day lifetime**, not renewed on use.
  `hive__session_user` requires `expires_at > now()`.
* `hive__new_token(user)` (called by signup/login/recover) first deletes all expired sessions
  (`delete ... where expires_at < now()`), inserts the new session, then keeps only the **newest 20
  sessions per user** (delete rows not in `order by created_at desc limit 20`).
* Sessions are `on delete cascade` from `hive_users` (deleting a user ends them) and all are deleted
  by `hive_recover_v2`; `hive_change_auth` deletes all except the caller's; `hive_upgrade_kdf` and
  v1 `hive_recover`/`hive_change_password` follow their own rules (see §3.5).
* `hive_logout(p_token)` deletes exactly that token's row; an invalid/expired token is a no-op
  (returns null, no error).

### 3.3 Where the client stores it

Storage goes through the `store` wrapper (`app.js:92-113`), which namespaces per person:

| Situation | Storage | Key names |
|---|---|---|
| Normal tab | `localStorage` | `hive-session` = token string; `hive-session-user` = canonical username |
| Signed-in device also keeps the vault key | `localStorage` | `hive-vault-key` = `b64u(VK)` (32 bytes) |
| Guest tab | `sessionStorage`, prefix `hive-guest:` (+ `-as-<name>:` under `?demo=<name>`) | same key names after the prefix; gone when the tab closes |
| Demo person `?demo=alice` | `localStorage`, prefix `hive-as-alice:` | same key names |
| Demo database (non-normative) | `localStorage` | `hive-demo-accounts` etc. |

`account` (`app.js:1309-1332`) is the in-memory holder:

```js
token = store.get("hive-session") || ""
user  = store.get("hive-session-user") || ""
set(token,user): write both keys; accFlagsLoad(); gifFavs.reset()/load(); settingsSync.reset()/load()
clear():        delete both keys; ACCF flags false; reset syncs; idVault.close(); notesReset()
```

`idVault.open(raw)` writes `hive-vault-key`; `idVault.close()` deletes it
(`app.js:1684-1703`). **Sign-out deliberately keeps** `hive-identity`, `hive-servers` and
`hive-keys-*` — only the session and vault key go. The reset flow would also wipe
`hive-session`, `hive-session-user`, `hive-vault-key`, `hive-saved` (`RESET_WIPE.account`,
`app.js:30500-30519`).

### 3.4 How every other call presents it

* Every account-scoped RPC takes the token as its **first argument, `p_token`** (a plain JSON string
  in the request body), e.g. `hive_get {p_token, p_key}`, `hive_set {p_token, p_key, p_value}`,
  `hive_whoami {p_token}`, `hive_logout {p_token}`, `hive_upgrade_kdf {p_token, ...}`,
  `hive_change_auth {p_token, ...}`, `hive_my_flags {p_token}`, `hive_notes_* {p_token, ...}`,
  `hive_dir_* {p_token, ...}`, `hive_mgr_* {p_token, ...}`.
* It is **not** an HTTP header: the PostgREST request is authenticated only with the public anon key;
  the function resolves `p_token → user_id` itself (`hive__session_user`, `hive__need_user`).
* The unauthenticated account RPCs (`hive_kdf`, `hive_signup_v2`, `hive_login`,
  `hive_recover_vault`, `hive_recover_v2`, and the legacy v1 `hive_signup`/`hive_recover`) take a
  username and the secret instead.
* On SQLSTATE `28000` the client clears the session and schedules a reset re-check; on any other
  error it throws to the caller (the UI shows the message).

### 3.5 Revocation matrix

| Action | Sessions affected |
|---|---|
| sign up / sign in | new session added (old ones kept, up to 20) |
| `hive_change_auth` (v2 password change) | all others deleted, current kept |
| v1 `hive_change_password` | all others deleted, current kept |
| `hive_recover_v2` (recovery step 2) | **all** deleted, then one new token returned |
| v1 `hive_recover` | all deleted, then one new token returned |
| `hive_upgrade_kdf` (v1→v2) | unchanged ("Other sessions stay signed in") |
| `hive_logout` | that one token |
| expiry | 90 days from mint, per session, no renewal |
| reset (`reset-everything.sql`) | users cascade → all sessions |

The client also signs out the previous token when it signs in with a different token in the same
tab: `if (old && old !== token) accountRpc("hive_logout", {p_token: old})` (`app.js:1968`).

---

## 4. The vault

Terminology: the **vault** is (a) the `"vault"` account-data record holding the wrapped VK, and
(b) by extension everything the VK seals. The **vault key VK** is 32 random bytes, generated on the
device that creates the account (`app.js:1921`, `:2037`) or on recovery when the old wrapped VK
cannot be opened (`app.js:2052`).

### 4.1 VK lifecycle

| Event | VK |
|---|---|
| sign up | fresh random 32 bytes; wrapped under password's and code's vault keys |
| sign in | VK = `unwrapVault(vaultRecord, pwKeys(password).vault, "pw")`; then stored as `hive-vault-key` |
| password change | VK unchanged; `pw` wrap replaced under the new password's vault key, `rc` wrap kept byte-for-byte |
| recovery | VK = unwrap with `rcKeys(code).vault`/`"rc"`; if that fails, a fresh VK; both wraps are replaced under the new password and the new code |
| sign out | `hive-vault-key` deleted; VK gone from the device (server record remains) |
| vault record replaced elsewhere (e.g. recovery on another device produced a new VK) | on boot the client compares the server record's `id` with `vaultIdOf(local VK)`; mismatch ⇒ `idVault.close()` + toast "Sign in again on this device to keep your identity and servers in sync" (`app.js:1876-1879`) |

### 4.2 The `"vault"` account-data record — `app.js:1673-1675`

```json
{ "v": 1,
  "id": "<b64u(SHA256(UTF8(\"hive/vault-id|\") ‖ VK))[0:16]>",
  "pw": { "iv": "<b64u 12 B>", "ct": "<b64u ciphertext‖tag>" },
  "rc": { "iv": "<b64u 12 B>", "ct": "<b64u ciphertext‖tag>" } }
```

* `pw` plaintext: `{"k":"<b64u VK>"}`, AAD `"hive/vault/pw"`, encrypted with
  `HKDF(master(password), "hive/vault")`.
* `rc` plaintext: same, AAD `"hive/vault/rc"`, key
  `HKDF(master(normCode(code)), "hive/vault")`.
* `id`: see §1.3; it is the **vault key fingerprint**, used as a change detector.
* The record is only writable through `hive_signup_v2`, `hive_upgrade_kdf`, `hive_recover_v2`,
  `hive_change_auth`; `hive_set` refuses the key `"vault"`. Maximum 8192 bytes.

### 4.3 Sealed account blobs — the `{v, vid, iv, ct}` row shape

Every value sealed with VK is stored as:

```json
{ "v": 1, "vid": "<vaultId>", "iv": "<b64u 12 bytes>", "ct": "<b64u ciphertext‖tag>" }
```

built by `idVault.seal(name, obj)` (`app.js:1697`):

```js
seal(name, obj) = { v: 1, vid: this.id, ...seal(this.key, "hive/" + name + "/v1", obj) }
```

and opened by `idVault.unseal(name, blob)` (`app.js:1699-1702`):

```js
if (!blob || typeof blob !== "object" || blob.vid !== this.id || !this.key) return undefined;
return unseal(this.key, "hive/" + name + "/v1", blob.iv, blob.ct);
```

Important semantics: a blob whose `vid` is not the current vault id is treated as **"nothing there"**
(`undefined`), not as an error — this is how data sealed under an old/replaced VK is ignored rather
than corrupting a device. A blob with the right `vid` but a bad tag throws (caller decides).
`v` is written as 1 but not checked on unseal.

### 4.4 AAD registry

The AAD is the UTF-8 of the string; it is authenticated but not stored.

| Data | AAD | Source |
|---|---|---|
| VK wrap (password) | `hive/vault/pw` | `app.js:1674` |
| VK wrap (recovery) | `hive/vault/rc` | `app.js:1674`, `:1680` |
| account identity | `hive/identity/v1` | `idVault.seal("identity", …)` `app.js:1738`, `:1747` |
| server list | `hive/servers/v1` | `app.js:1861` |
| social graph | `hive/social/v1` | `app.js:22835` |
| read markers | `hive/read/v1` | `app.js:10034` |
| private nicknames | `hive/nicks/v1` | `app.js:8898` |
| hidden-notes record | `hive/hidden/v1` | `app.js:23926` |
| normal note body | `hive/note/v1` | `app.js:23746` `NOTE_AAD` |
| hidden note body | `hive/note-hidden/v1` | `app.js:23746` `HID_AAD` |
| hidden-notes password check | `hive/hidden-check/v1` | `app.js:23746` `HID_CHK` |
| note file bytes | `"note-file:" + path` | `app.js:23807`, `:23815` |
| saved-message snippet | `"hive/saved/" + serverId` (sealed with the **server key**, not VK) | `app.js:22351` |

`vaultIdOf` hashes the concatenation `UTF8("hive/vault-id|") ‖ VK` (no separator after `|`).

### 4.5 Account-data key inventory

`hive_user_data` keys used by the reference app (all `^[a-z0-9_-]{1,40}$`). "Sealed" = stored as
`{v,vid,iv,ct}` under VK; "plain" = JSON stored as-is (the client still trusts the transport only
through the token; these keys are not encrypted).

| Key | Sealed? | Payload (JSON) | Synced by | Evidence |
|---|---|---|---|---|
| `vault` | special | `{v:1, id, pw:{iv,ct}, rc:{iv,ct}}` (wrapped VK record) | account RPCs only | §4.2 |
| `identity` | VK, AAD `hive/identity/v1` | `{v:1, priv:<ECDSA P-256 JWK>, pub:<JWK>, epriv:<ECDH P-256 JWK>, epub:<JWK>}` | `identitySync` | `app.js:1738`, `:1747` |
| `servers` | VK, `hive/servers/v1` | `{v:1, list:[{id:<64hex>,secret:<43-char b64u>,name:<≤60>,at:<ms>}], gone:{<64hex>:<ms>}}` | `serverSync` | `app.js:1810-1863` |
| `social` | VK, `hive/social/v1` | `{v:1, p:{uid:peer}, g:{serverId:{sec,n,at,gone}}}` — friends, DMs, groups, blocks | `socialSync` | `app.js:22730-22837` |
| `read` | VK, `hive/read/v1` | `{v:1, r:{channelId: seenAt}}`, ≤2000 entries | `readSync` | `app.js:9931-10036` |
| `nicks` | VK, `hive/nicks/v1` | `{v:1, n:{uid:{n:<≤32>,at:<ms>}}}`, ≤3000 entries; removal = empty `n` | `myNickSync` | `app.js:8792-8900` |
| `hidden` | VK, `hive/hidden/v1` | `{v:1, salt:<b64u 16B>, it:600000, chk:{iv,ct}}` (hidden-notes password record) | hidden notes | `app.js:23916-23926` |
| `settings` | **plain** | `{v:1, at:<ms>, theme, emoji, emojiMine, sound, prefs:{…}}` (no secrets) | `settingsSync` | `app.js:15552-15608` |
| `gif_favs` | **plain** | `[{url,preview,w,h,title,provider,at}]`, capped to ≈250 KB | `gifFavs` | `app.js:2155-2232` |
| `saved` | **plain** with sealed snippets | `[{sv,ch,id,th?,at,ts,x?,iv,ct}]` — ids plain, text sealed with the server key AAD `hive/saved/<serverId>` | `savedMsgs` | `app.js:22298-22343` |
| (notes) | not user data | rows in `hive_notes` (separate table), body `{iv,ct}` | notes RPCs | §4.6 |

Per-account hard limits: 20 keys × 256 KB (`setup-accounts-v2.sql:53-65`); trusted accounts
60 keys × 1 MB (`setup-trusted.sql:96-124`). The 20-key cap counts all of the above, so `vault`,
`identity`, `servers`, `social`, `read`, `nicks`, `hidden`, `settings`, `gif_favs`, `saved` already
use half of it.

### 4.6 Sealed payload details that matter

**`identity`** — the account's portable signing identity, written by `identitySync`
(`app.js:1728-1779`). `priv`/`pub` are an ECDSA P-256 key pair (JWK, `{kty:"EC", crv:"P-256", x, y,
d?}`); `epriv`/`epub` an ECDH P-256 pair used for protected servers and DM inbox rooms. The raw
public key is the SEC1 uncompressed point (65 bytes), and `uid = b64u(SHA256(raw)).slice(0,22)`
identifies the person. Older identities can lack `epriv`/`epub` (the ECDH pair was added later;
`identitySync` migrates such an account by uploading the device's pair, `app.js:1745-1748`).
The device stores this same object locally in `hive-identity` plus `at` (creation ms) and `acct`
(which account it belongs to), e.g. `{v:1, at, priv, pub, epriv, epub, acct:"alice"}`.

**`servers`** — the account's server list (`serverSync`, `app.js:1797-1863`). Merge rule, per
server id: an entry counts while it is newer than its `gone` time (`gone[id] >= at` means left).
On sync: unseal the account's list; merge in this device's servers with
`at = max(local joinedAt, account.at)`; compute `live = entries not gone>=at`; join locally-missing
live entries when `join` is true and write the union back when it changed; `gone` is capped at 500
entries. Entries are validated: id string, `secret` must decode to 32 bytes, name cleaned to ≤60,
`at` number or 1. Ties never resurrect a left server, and joining/leaving on any device wins
last-writer-wins.

**`social`** — friends/DMs/groups/blocks (`app.js:22730-22837`). `p[uid]` peer fields include
`n, ek, pk, seen, st` (`none|out|in|friend`), `at, note, via, blk, bat, sec, dmo, dmc, hello, lis,
bt, bb, ub, bbE`; `g[serverId]` holds a group DM's `{sec,n,at,gone}`. Merge is field-wise
last-writer-wins by timestamps; caps 3000 peers / 500 groups.

**`read`** — read markers: `{v:1, r:{<channel or DM id>: <timestamp string>}}`, newest 2000,
merge keeps the later per channel and markers only move forward (`app.js:9931-10036`).

**`nicks`** — private nicknames only the account owner sees; later `at` per uid wins, empty name is
a removal, cap 3000 (`app.js:8792-8900`).

**Notes to self** (`setup-notes.sql`; `app.js:23730-24024`) — a separate table, **not**
`hive_user_data`:

```
hive_notes(user_id uuid, id uuid (made by the browser), body jsonb, created_at, updated_at,
           primary key (user_id,id))
body = {iv, ct} only: normal notes sealed with VK AAD "hive/note/v1",
      hidden notes sealed with a second key AAD "hive/note-hidden/v1",
      content {v:1, t:<text>, f?:[{p,k,iv,name,type,size,b?}]}
```

`hive_notes_list(p_token, p_before timestamptz default null, p_limit int default 200)` →
`[{id,b:{iv,ct},at,up}]` newest first, limit clamped 1…500, 40 pages max in the client;
`hive_note_put(p_token,p_id uuid,p_body jsonb)` → `{at,up}` (id from the browser so retries don't
duplicate); `hive_note_del(p_token,p_ids uuid[])` → int count; `hive_notes_count(p_token)` → int.
Limits: 10 000 notes, 60/minute (trusted 100 000 / 300); body ≤ 64 KB, iv ≤32 chars, exactly the
keys `iv` and `ct` (`setup-notes.sql:32-42`). Notes require both a token and the vault key
(`notesOk() = account.token && idVault.key`, `app.js:23754`).

**Hidden notes second password** (`type /unlock`): key = PBKDF2-HMAC-SHA256(NFC(password), random
16-byte salt, 600 000 rounds) → AES-256-GCM key directly (no HKDF stage; `app.js:23912-23914`).
The account record is `{v:1, salt:<b64u 16B>, it:600000, chk: seal(key,"hive/hidden-check/v1",
{ok:1})}`, sealed with VK under key `hidden`; on unlock `it` is clamped to 100 000…5 000 000 and the
`chk` tag proves the password. The key lives in memory only, locks after 5 minutes idle / 60 s in a
hidden tab / leaving the view / sign-out; forgetting it loses the hidden notes (there is no recovery
path). Files attached to notes have their own random AES-256-GCM key inside the sealed note body
(AAD `"note-file:" + path`).

### 4.7 Base64url encoding rules

* Encoder: standard base64 (RFC 4648), then `+`→`-`, `/`→`_`, strip **all** trailing `=`.
  Equivalent to RFC 7515 base64url without padding.
* Decoder (`unb64u`) tolerates the standard alphabet too (`-`→`+`, `_`→`/`, pad to a multiple of 4),
  because older/stored values may not be consistent; a Rust implementation should encode strictly
  and decode tolerantly.
* 32-byte values become 43 chars, 12-byte IVs 16 chars, 16-byte salts 22 chars.
* No base64url appears in SQL for accounts except inside stored JSON (the server treats blobs as
  opaque JSON); the IDs `vaultId`/`vid` are base64url strings, `token`/`token_hash` are hex.

### 4.8 Validation and failure handling

* Wrong password / recovery code never throws to the client as an exception: it is a 200
  `{"error": …}` so the failed-try counter commits. A Rust client must handle both channels.
* A missing/undecryptable `vault` record on sign-in is **not fatal**: the sign-in succeeds, but
  account sync features stay off until the user enters their password on that device again
  (`app.js:2029-2031`, menu item `Sync identity and servers…` at `app.js:1909`). Boot then treats
  `idVault.key == null` as "no vault".
* A `vault` record whose `id` no longer matches the locally stored VK closes the local vault on
  boot with a toast telling the user to sign in again (`app.js:1876-1879`).
* `unseal` of an account blob with a wrong `vid` returns `undefined` (ignored); with a wrong tag it
  throws, and the caller logs the error and skips the write for that sync round
  (e.g. `serverSync.run` would throw out of `run`, caught in `sync`).
* The server validates only the vault envelope (object, ≤8192 bytes) and note envelopes
  (`{iv,ct}` shapes/sizes); it cannot validate any ciphertext.

---

## 5. What accounts unlock (and what they do not)

Chat works without an account: servers are joined by invite secret, messages are anonymous rows
sealed with server keys, and a device identity (an ECDSA/ECDH pair in `hive-identity`) is enough to
sign events, be a member, get roles and send DMs. An account is a separate, optional layer that
makes that identity **portable and recoverable** and unlocks the account-scoped features.

| Capability | Without an account (device identity) | With an account |
|---|---|---|
| Identity | Generated per browser; lost with the browser/profile; cannot be recovered | Sealed `identity` blob under VK; same signing/ECDH identity on every signed-in device; roles/ownership follow it; a different local identity is archived and can be rekeyed over |
| Server list | `localStorage["hive-servers"]` only | Sealed `servers` list; signing in on a new device joins all servers; joins/leaves merge across devices |
| Settings / theme / GIF favorites / saved messages | Local (GIF favorites prompt sign-in) | Plain account keys `settings`, `gif_favs`, `saved` load on every device |
| Read markers (`hive-read-*`) | Local only | Sealed `read`; unread state and notifications are consistent across devices |
| Private nicknames | Local `hive-nicks` | Sealed `nicks`; follow the account |
| Friends / DMs / groups / blocks | Work between identities (ECDH inbox + DM protected servers); friends added from a shared server; **state is local** | Sealed `social` syncs the friend list, requests, DM list, groups, blocks; database block enforcement works "on all your devices" |
| Add friend by username / username directory | Not available | `hive_dir_publish` + `hive_dir_lookup` (setup-friends.sql; rate-limited 30/10 min, 200/day; signed-in accounts only) |
| Notes to self (normal + hidden) | Not available | `hive_notes` RPCs + VK; hidden notes with a second password; 10 000 notes |
| Trusted flag / Hive manager / bigger limits | Not possible | `hive_users.trusted`/`manager` flags; trusted get bigger notes/settings/lookup limits and 50 MB "big" uploads via one-time `hive_big_ticket` (setup-trusted.sql) |
| Recovery | None | Recovery code (80 bits) recovers the vault and sets a new password/code; nobody can reset it otherwise |
| Session management | Nothing to revoke | 90-day sessions; password change signs out other devices; recovery signs out all |
| Display name default | Must be entered | `nameFromAccount()` uses the account username until a name is set (`app.js:12858-12865`) |

Details that matter for a Rust client's feature gating:

* **Notes** are gated by `account.token && idVault.key` (`notesOk`, `app.js:23754`); without it the
  Home → Notes to self view shows "sign in or make an account first"/"Enter password"
  (`app.js:24203-24206`).
* **Add friend by username** explicitly throws a `signin`-coded error without an account
  ("Adding friends by username needs a Hive account: sign in first. You can always add people from
  a server you share…", `app.js:23525`); adding from a shared server works without an account.
* **Trusted / manager**: only `hive_users` rows can be trusted; a Hive manager is made **only** by
  the SQL editor (`update public.hive_users set manager = true where username = '…'`,
  `setup-trusted.sql:8-13`) — no RPC can create one. `hive_my_flags` returns
  `{manager, trusted}` (`trusted` is `trusted OR manager`); the client keeps them in `ACCF` and
  never enforces limits itself — the database does (`app.js:1350-1376`, `setup-trusted.sql:14-27`).
* **What the database still cannot see** with an account: message content, server secrets, server
  names in the account list, the identity's private keys, the VK, the password/recovery code. The
  account username is not used for chatting and rows carry no account id; server flood limits are
  per server, not per account (`setup-trusted.sql:22-23`).
* **No email, no server-side reset, no username change.** If both password and recovery code are
  lost, the sealed identity and synced server list are gone for good (README.md:962); local devices
  keep what they have (servers can be rejoined by invite).

---

## 6. Boot flow

`main()` is at `app.js:30763-31018`. Relevant order: reset check → setup wizard (first visit) →
`loadIdentity()` → UI wiring → `account.booted = accountBoot()` (async) → load saved servers →
`socialBoot()` → `accountAfterServers()` (identity + server sync, may reload) → `bootDone()`.

### 6.1 First run (no account)

`firstVisit()` = not a guest, no `hive-identity`, no saved servers, no account token, and
`hive-setup-done` not set (`app.js:24772-24774`). The setup wizard opens at step `"how"`
(`app.js:24786-24864`) with four choices:

1. **Create an account** (recommended) — opens the sign-up dialog right there (`signUp`).
2. **Sign in** — opens the sign-in dialog.
3. **Use on this device only** — `chose("device")`, then name/look/start steps; `finish()` writes
   `hive-setup-done=1` and closes.
4. **Continue as guest** — wipes the just-created unused identity if this is a true first run, then
   `guestEnter()` writes the guest marker and reloads into a guest tab.

The identity is not created until after the wizard: `await loadIdentity()` (`app.js:30792`). For
choice (3) it generates a fresh ECDSA P-256 pair plus an ECDH P-256 pair and stores
`localStorage["hive-identity"] = {v:1, at, priv:<JWK>, pub:<JWK>, epriv:<JWK>, epub:<JWK>}`
(`app.js:488-536`). No `hive-session`; the account menu then offers "Sign in or create account".
Chat, servers, invites and DMs all work in this mode; account-gated features (§5) are unavailable.

### 6.2 "This device only" (ever after)

Same as a first run's choice 3: identity, servers, settings and keys live only in this browser
profile's `localStorage`; nothing syncs; losing the profile loses the identity (no recovery code
exists). The setup wizard can be re-run from Settings: "Setup wizard" → "Run setup again"
(`setupWizard({again:true})`, `app.js:16273-16274`), and signing in later still works: the local
identity is uploaded to the account (or archived as a previous identity when the account already
has one) as in §6.4.

### 6.3 Guest tab

`guestEnter()` (`app.js:24672-24680`) sets `sessionStorage["hive-guest:on"]="1"`, a random
`Guest-NNNN` name and `hive-setup-step`, then reloads. Because `GUEST` is true, the `store` wrapper
routes every per-user key to `sessionStorage` under `hive-guest:` (and `hive-guest-as-…:` for demo
persons), so the guest never reads or writes the device's own identity/servers/settings
(`app.js:85-113`). A fresh guest identity is generated exactly like a device identity
(`loadIdentity`), but in the guest namespace; closing the tab ends it.
"Keep it: make an account" (`guestKeep`, `app.js:24713-24747`) signs up, runs the normal
`afterSignIn` upload so the guest's identity/servers/settings land in the account, then:

* if this browser has no Hive of its own (`deviceHasHive()` false), copies every guest key to
  `localStorage`, sets `hive-setup-done=1`, clears the guest namespace and reloads as a normal
  signed-in device;
* otherwise leaves the browser's own Hive untouched (the account now holds the guest's identity)
  and tells the user to sign in outside guest mode to make it this browser's Hive.

A guest can also sign in tab-only: the session token and vault key go to `sessionStorage`, and
leaving guest mode wipes them.

### 6.4 Sign in

From Settings ⚙ → "Sign in or create account" (`accountDialog("signin")`, `app.js:1928-2112`):

1. Canonicalize username (`trim().toLowerCase()`), validate `^[a-z0-9_.-]{3,24}$`.
2. `hive_kdf` → if `2` (or unknown, which reports 2): derive `pk = pwKeys(user, password)` and call
   `hive_login {p_username, p_password: pk.auth}`; if `1`: call `hive_login` with the raw password,
   then `hive_upgrade_kdf` (§1.6).
3. On success: `hive_get {p_token, p_key:"vault"}`; `VK = unwrapVault(record, pk.vault, "pw")`.
4. `signedIn(token, user, VK)`: write `hive-session`, `hive-session-user`; `nameFromAccount()`;
   log out a previous different token in this tab; if VK → `idVault.open(VK)` (writes
   `hive-vault-key`) and mark "sync when done"; else `idVault.close()`.
5. Dialog closes; if it had a vault key, `afterSignIn()` runs:
   * `identitySync()` (below) — may set `sessionStorage["hive-switched"]="1"` and `location.reload()`;
   * otherwise `serverSync.sync()` (joins servers carried by the account, writing the merged list
     back), `readSync.sync()`, `myNickSync.sync()`, and once DMs are ready `socialSync.sync()` +
     `dirPublish()`.

`identitySync()` (`app.js:1728-1779`) is the heart of "the account's identity becomes this device's":

* read `hive_get(token,"identity")`; `acc = idVault.unseal("identity", blob)`;
* if `acc === undefined` (nothing stored, or sealed under a replaced VK): upload this device's local
  identity JWKs (including its ECDH pair) sealed under VK, mark the local record `acct=account.user`;
* if the account's public key equals this device's: keep it; adopt/upload the ECDH pair as needed;
* if it differs: validate the account's ECDSA JWKs by importing them, archive this device's current
  identity into `hive-identity-prev` (max 5; only if it was this device's own or the same account's,
  and not a pristine guest), save the account identity + its ECDH pair into `hive-identity` with
  `acct`, save servers with `join:false` (they are joined after the reload), flush GIF/settings, set
  `hive-switched=1`, `location.reload()`;
* the previous identity is later rekeyed: roles/ownership it held move to the account identity via
  signed rekey events (roles/server spec).

The account's ECDH key pair replaces the device's (the device's old pair moves to
`hive-ecdh-prev`, max 5, so server keys wrapped to it can still be unwrapped; `app.js:538-548`).

### 6.5 Boot while signed in

After `main()` starts `account.booted = accountBoot()` (`app.js:1865-1881`):

1. `idVault.restore()`: if a token and `hive-vault-key` exist, `idVault.open(unb64u(...))`; a broken
   value clears the key.
2. `hive_whoami {p_token}`: `null` ⇒ clear account, toast "You were signed out of your Hive
   account", schedule `resetRecheck(30000)`; otherwise refresh `hive-session-user` if the username
   changed.
3. `nameFromAccount()`, `accFlagsLoad()` (`hive_my_flags`), `gifFavs.load()`, `settingsSync.load()`.
4. If a vault key exists, read the `vault` record and compare `v.id` with the local `vaultId`; a
   mismatch closes the vault with the "sign in again" toast (the record was replaced elsewhere).
5. Errors (offline etc.) are logged, not fatal: the session is kept and retried later.

Then saved servers load from `localStorage["hive-servers"]`, `socialBoot()` loads the local social
state and, after `account.booted`, pulls read markers before DMs count unread
(`at most 3 s`, `app.js:24637-24651`). Finally `accountAfterServers()` waits for `account.booted`,
sets `S.serversLoaded`, plays the "now uses the identity of your Hive account" toast if a switch
happened, and runs `afterSignIn()` (identity, then server list and the other syncs).

If signed in but **no vault key** (user signed in without entering the password, or the key was
cleared): `identitySync` and the sealed-key syncs are skipped (`!idVault.key`), while plain settings
and GIF favorites still sync (they only need the token). The account menu offers
"Sync identity and servers…" to enter the password again.

### 6.6 Sign out

`signOut()` (`app.js:1891-1901`): flush GIF/settings/serverSync/readSync/myNickSync, then
`account.clear()` — deletes `hive-session`, `hive-session-user`, clears `ACCF`, resets syncs,
`idVault.close()` (deletes `hive-vault-key`), `notesReset()`; toast "Signed out"; then best-effort
`hive_logout {p_token}` (errors ignored/logged). **The device keeps** its current identity (the
account's, still in `hive-identity` with `acct`), its servers and per-server keys, and its local
settings. Password and recovery code are no longer available; no account features remain until the
next sign-in.

### 6.7 Password change (signed in)

`accountDialog("change")` (`app.js:2059-2078`):

1. `hive_kdf(account.user)`; if `1`, the change is really the v1→v2 upgrade
   (`hive_upgrade_kdf` with `p_old_password` from the "current password" field, a new code and a new
   VK, showing the code once);
2. otherwise derive `old = pwKeys(user, oldPw)`, `new = pwKeys(user, newPw)`;
3. read `vault`; `VK = unwrapVault(v, old.vault, "pw")`, falling back to the local raw key if
   `v.id === idVault.id`;
4. `nv = VK && v && v.rc ? wrapVault(VK, new.vault, null, v.rc) : null`;
5. `hive_change_auth {p_token, p_old_auth: old.auth, p_new_auth: new.auth, p_vault: nv}`; keep this
   session (server deletes the others), toast "Password changed". If the vault key wasn't open on
   this device and is recovered here, `idVault.open(VK)` and sync afterwards.

### 6.8 Recovery (forgot password)

`accountDialog("recover")` (`app.js:2041-2058`): validate the 16-symbol code
(`normCode(code).length === 16`), `hive_kdf`; on `1` use v1 `hive_recover` then upgrade; on `2`:

1. `old = rcKeys(user, code)`; `hive_recover_vault {p_username, p_rc_auth: old.auth}` → vault record
   (wrong code ⇒ `{error}` and a failed try);
2. `VK = unwrapVault(vault, old.vault, "rc") || random32()`;
3. `rc' = newRecoveryCode()`; `pk' = pwKeys(user, newPw)`; `rk' = rcKeys(user, rc')`;
4. `hive_recover_v2 {p_username, p_rc_auth: old.auth, p_new_auth: pk'.auth,
   p_new_rc_auth: rk'.auth, p_vault: wrapVault(VK, pk'.vault, rk'.vault)}` → new token (all old
   sessions deleted);
5. open the vault, show the new code once ("Your old recovery code no longer works.").

### 6.9 Where the identity comes from, per situation

| Situation | Identity used | Record |
|---|---|---|
| Fresh device, "this device only" / first run | generated (ECDSA + ECDH P-256) | `localStorage["hive-identity"] = {v:1, at, priv, pub, epriv, epub}` |
| Guest tab | generated fresh inside the guest namespace | `sessionStorage["hive-guest:hive-identity"]` |
| Signed in, after `identitySync` | the account's sealed `identity` blob | local `hive-identity` with `acct:"<username>"`; previous ones in `hive-identity-prev` (≤5), old ECDH pairs in `hive-ecdh-prev` (≤5) |
| Signed in, before the first sync or without vault key | whatever the device had (possibly generated) | local record, `acct` maybe absent |
| Signed out | the last local identity (the account's, if it synced) stays | `hive-identity` kept; vault key removed |
| `?demo=<name>` person | separate namespace | `localStorage["hive-as-<name>:hive-identity"]` |

Both private key pairs are stored as **plaintext JWKs** in web storage while on the device; the
account's copies are encrypted under VK. The `uid` the world sees is derived from the public key,
so it is stable across devices once the account identity is adopted.

### 6.10 Reset interaction (brief)

`setup-reset.sql`/`reset-everything.sql` bump a reset epoch; on the next start `resetBoot`
(`app.js:30596-30612`) can wipe the account group (`hive-session`, `hive-session-user`,
`hive-vault-key`, `hive-saved`), the identity group (`hive-identity`, `hive-identity-prev`,
`hive-ecdh-prev`), server data, setup and plugin data, then show a notice offering "Create a new
account" or "Continue without an account". Theme/appearance/name stay. A new device just records
the epoch.

---

## 7. Rust notes

### 7.1 Primitives and crates (client side)

| Need | Primitive/parameters | Suggested crate |
|---|---|---|
| Password stretch | PBKDF2-HMAC-SHA256, 600 000 iterations, 32-byte output, salt UTF-8, password UTF-8 NFC | `pbkdf2`, `sha2` |
| Key split | HKDF-SHA256, salt = `[0u8;32]`, info = ASCII `hive/auth` / `hive/vault`, 32-byte output | `hkdf` |
| Data/vault encryption | AES-256-GCM, 12-byte random nonce, 16-byte tag appended to ciphertext | `aes-gcm` |
| Hash | SHA-256 (vault id, uid, token hash if you mirror the server) | `sha2` |
| Encoding | base64url no padding (encode strict, decode tolerant); lowercase hex | `base64`, `hex` |
| Random | OS CSPRNG: VK, 12-byte IV, recovery-code bytes, session tokens are server-made | `getrandom`/`rand` (`OsRng`) |
| JSON | serde_json; insertion order is irrelevant, no canonical form needed for crypto | `serde`, `serde_json` |
| Unicode | NFC normalization of passwords (`String::nfc()`); uppercase/strip for codes | `unicode-normalization` |
| Identity (accounts store it) | ECDSA P-256 SHA-256 + ECDH P-256, JWK import/export, raw SEC1 public key | `p256`, `ecdsa`, `elliptic-curve` |
| bcrypt | **not client-side at all** — server only | — |

PBKDF2 at 600 000 rounds is deliberately expensive (~0.3–1 s in WebCrypto, native browser
thread). Run it on a background/blocking executor (`tokio::task::spawn_blocking`, a rayon pool, or
a dedicated thread) exactly like WebCrypto runs it off the main thread; cancel/ignore the result if
the dialog was dismissed or the user changed the account meanwhile. Hidden notes pay the same cost
per unlock, and the hidden-notes record's `it` is clamped 100 000…5 000 000 on read
(`app.js:23954`).

### 7.2 Byte-level pitfalls (each one has produced interop bugs in similar ports)

1. **HKDF salt is 32 zero bytes**, not absent/empty and not the salt string. Info strings are
   `hive/auth` and `hive/vault` (ASCII, no trailing NUL).
2. **PBKDF2 salt is the literal ASCII string** `hive/v2/<username>` (and `hive/v2-rc/<username>`),
   i.e. the UTF-8 of those characters; the username is canonical lowercase/trimmed.
3. **Password is NFC-normalized first**; the recovery code is whitespace/hyphen-stripped and
   uppercased first. Both then go through UTF-8. PBKDF2 runs over the UTF-8 bytes, not UTF-16 or
   chars.
4. **`auth` is lowercase hex**, 64 chars. The server rejects anything else (and any server
   reimplementation should too).
5. **Vault id**: SHA-256 over `"hive/vault-id|"` bytes ‖ raw VK, then base64url, then **truncate the
   string** to 16 chars (16 chars = the first 12 digest bytes; do not pad and do not byte-slice
   before encoding). All `vid` fields must use it.
6. **WebCrypto ciphertext = ciphertext ‖ 16-byte tag.** RustCrypto's `aes-gcm` `encrypt` returns the
   same layout (`ct ‖ tag`); put the whole thing in `ct`. IV is 12 bytes, random per seal; b64u
   encode both.
7. **AAD bytes are the UTF-8 of the AAD string**, e.g. `b"hive/vault/pw"`. The AAD is not stored.
   Note the inconsistent version suffixes (`hive/vault/pw` has none, `hive/identity/v1` has one) —
   copy the table in §4.4 exactly.
8. **The vault wrap plaintext is JSON**, not the raw key: `{"k":"<b64u VK>"}` (51 UTF-8 bytes for a
   43-char VK string; ciphertext 67 bytes, b64u 90 chars). Do not wrap the 32 raw bytes.
9. **Recovery-code formatting**: 16 symbols from `ABCDEFGHJKLMNPQRSTUVWXYZ23456789` (no `0/O/1/I`),
   grouped 4-4-4-4 with hyphens for display; `% 32` indexing of 16 random bytes. Normalization
   before derivation strips `\s` and `-` and uppercases.
10. **Password change keeps the existing `rc` wrap** object verbatim; do not re-seal it unless the
    recovery code is actually being replaced (signup/recovery/upgrade do replace both).
11. **`hive_set` must never be used for `"vault"`**, and a Rust server must keep the guard.
12. **`vid` mismatch means "no data"** (undefined), not an error; treat it like an absent key and let
    the next sync upload this device's data. A bad GCM tag with the right `vid` is a real error.
13. **Do not persist the VK in the account** — it lives only on devices (`hive-vault-key`); the
    account has only the two wraps.
14. Token is **hex**, not base64; vault payloads/IVs are **base64url without padding**, not hex.

### 7.3 If the RPC backend is also reimplemented in Rust

The reference server is Postgres + PostgREST; the wire contract to preserve for existing clients is
the addressable functions and their JSON. Minimum semantics:

* same names/signatures (§2.2) and same JSON argument keys (`p_*`) and return shapes;
* store `bcrypt(secret, cost 10)` for `auth` and `rc auth`; keep the `kdf` flag and the v1 path
  (`bcrypt(password)`, `bcrypt(norm_code)`) only if old accounts must still sign in;
* store session tokens as `sha256` hex, 90-day fixed expiry, keep the newest 20 per user, delete
  expired opportunistically on mint;
* `failed_count` / `locked_until` with 10 tries → 15-minute lock; wrong secrets return
  `{"error": …}` (200), bad input raises a readable error; token errors use code 28000;
* validate `p_auth`/`p_rc_auth` as `^[0-9a-f]{64}$`, vault as an object ≤8192 bytes, usernames as
  `^[a-z0-9_.-]{3,24}$` after `lower(btrim())`, 200 sign-ups/hour;
* never store the vault key or anything derivable from the password beyond bcrypt;
* enforce the account-data limits (20 keys × 256 KB or 60 × 1 MB trusted), reserve the key `vault`,
  and only write it from the four auth RPCs;
* keep RLS-style isolation: every account-scoped call resolves `user_id` from the token and never
  from caller-supplied ids; all internal storage is reachable only through the RPCs;
* optional modules (notes/friends/trusted) must be independently deployable: the client degrades
  gracefully when a function is missing (`PGRST202`/`42883`/`42P01` handling, `app.js:23755`,
  `:1368`, `:23539-23541`).

### 7.4 Security properties to preserve

* The password/recovery code never leave the device in v2; only 64-hex `auth` values go out.
  Offline guessing per candidate costs one 600 000-round PBKDF2 (to derive `auth`) plus a
  bcrypt(cost 10) check; opening the vault then costs a second 600 000-round PBKDF2 (to derive the
  vault key).
* The VK is never sent; the server sees only AES-GCM ciphertext under it.
* A stolen session token can read/write ordinary account data (settings, favorites, sealed blobs it
  cannot open, social graph it cannot open) but **cannot** replace/wipe the vault (`hive_set` guard)
  and cannot answer the password check; it can, however, call `hive_logout` (self-DoS) and read
  ciphertext.
* Sign-out removes the VK from the device but leaves the private identity and server secrets
  (matching the reference; a Rust client should document the same trade-off or improve it).
* Hidden notes: the second password has no recovery; `chk` is sealed with the derived key; the key
  and plaintext are memory-only and must be dropped on lock/sign-out.

---

## 8. Implement in Rust — numbered checklist

1. Implement `b64u`/`unb64u` (URL-safe, unpadded, tolerant decode) and lowercase `hex`; unit-test
   against `b64u(00..1f) = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8`.
2. Implement `PBKDF2-HMAC-SHA256(secret_utf8, salt_utf8, 600_000) -> [u8;32]` and verify the §1.7
   `pw.master` / `rc.master` vectors.
3. Implement `HKDF-256(master, info)` with a 32-zero-byte salt; derive `hive/auth` (lowercase hex)
   and `hive/vault` (32-byte AES key); verify `pw.auth`, `pw.vault`, `rc.auth`, `rc.vault`.
4. Implement `seal`/`unseal` (AES-256-GCM, 12-byte random IV, 16-byte tag appended, UTF-8 AAD,
   `JSON.stringify`-equivalent serde_json output, `{iv,ct}` with b64u); verify `wrap.pw`/`wrap.rc`
   from §1.7 with a fixed IV and AADs `hive/vault/pw`/`hive/vault/rc`.
5. Implement `vaultIdOf(VK)` = b64u(SHA256(`hive/vault-id|`‖VK))[0..16] characters; unit-test
   `vmjFI7F1NRaYvYLN` for VK `00..1f`.
6. Implement username canonicalization (trim + lowercase) and validation
   `^[a-z0-9_.-]{3,24}$`; use the canonical username in every PBKDF2 salt.
7. Implement the client recovery-code generator (16 CSPRNG bytes, 32-char alphabet, `%32`,
   `XXXX-XXXX-XXXX-XXXX`) and `normCode` (strip Unicode whitespace + `-`, uppercase);
   unit-test `abcd-efgh-jklm-npqr` → `ABCDEFGHJKLMNPQR`.
8. Implement `wrapVault(VK, pwVaultKey, rcVaultKey, rcWrap?)` and `unwrapVault(record, key, "pw"|"rc")`
   (content `{"k": b64u(VK)}`, 32-byte length check); keep the existing `rc` wrap on password change.
9. Implement the RPC transport: `POST {base}/rest/v1/rpc/{fn}` with `apikey` and
   `Authorization: Bearer <anon key>` headers, JSON body of named args, and the error model
   (`error` field vs HTTP error vs SQLSTATE `28000`); expose `hive_kdf`, `hive_signup_v2`,
   `hive_login`, `hive_whoami`, `hive_upgrade_kdf`, `hive_recover_vault`, `hive_change_auth`,
   `hive_recover_v2`, `hive_get`, `hive_set`, `hive_logout` with the exact `p_*` names.
10. Implement the session store: token (64 hex) + username in the device's persistent store;
    vault key `b64u(VK)` beside it; clear token+username+VK on sign-out, keep identity/servers.
11. Implement sign-up: new VK, derived password/code keys, `hive_signup_v2`, persist session, show
    the recovery code once with an "I saved it" gate, then run the post-sign-in sync.
12. Implement sign-in: `hive_kdf`; kdf 2 → derive auth, `hive_login`, `hive_get("vault")`, unwrap
    with the password vault key; kdf 1 → raw `hive_login` then `hive_upgrade_kdf` with a new code +
    VK and show the new code.
13. Implement “signed in without a vault key” as a first-class state: session works, plain
    `settings`/`gif_favs`/`saved` sync, sealed syncs are skipped, and a prompt re-derives the VK
    from the password when needed.
14. Implement the `vault` record read at boot: if the stored `id` ≠ `vaultIdOf(local VK)`, drop the
    vault key and tell the user to sign in again.
15. Implement sealed-blob storage helpers: `sealUnderVK(name, obj) -> {v:1, vid, iv, ct}` with AAD
    `hive/<name>/v1`; `unsealUnderVK(name, blob)` returning `None` when `blob.vid` ≠ current id and
    erroring on a bad tag; use exactly the AAD table of §4.4.
16. Implement the `identity` sync state machine: upload local identity if none; adopt the account's
    identity (validate both JWKs) and archive the old one in `hive-identity-prev` (≤5) +
    `hive-ecdh-prev` (≤5), persist `acct`, reload/re-run the boot sync; upload the device's ECDH
    pair when the account identity has none, adopt the account's pair when it differs.
17. Implement the `servers` merge/sync: sealed `{v:1,list:[{id,secret,name,at}],gone}` with
    last-writer-wins per server and the "gone ≥ at" rule; join missing servers on sign-in, write the
    union only when it changed.
18. Implement the plain-key syncs: `settings` (apply over local, upload local when the account has
    none), `gif_favs` (cap bytes, oldest dropped, only save after a successful load), `saved`
    (merge local into account, snippets sealed with server keys).
19. Implement the sealed social/read/nicks syncs with their merge rules and caps (peers 3000,
    groups 500, read 2000, nicks 3000); gate them on the account token + VK (and on the local
    `identity.acct == account.username` for social/read, matching `app.js:10000-10003`,
    `:22827-22828`).
20. Implement password change: derive old/new keys, unwrap VK (fallback local raw when ids match),
    re-wrap with the new password key while keeping `v.rc`, call `hive_change_auth`, keep the
    session; on a kdf-1 account route to the upgrade flow instead.
21. Implement recovery: `hive_recover_vault`, unwrap with the rc vault key (or fresh VK), new code,
    `hive_recover_v2`, store the new token, show the new code once; handle `{error}` and lock
    messages.
22. Implement the sign-up/login/recovery/upgrade dialogs' validation: username regex, password
    ≥8 JS chars, recovery code 16 symbols after normalization, two-password match, current-password
    requirement; surface the server's verbatim error strings.
23. Implement notes-to-self (only with token + VK): list/put/del/count calls, UUID ids generated by
    the client, body `{iv,ct}` sealed with VK under AAD `hive/note/v1`, content `{v:1,t,f?}`,
    10 000/60-per-minute limits; hidden notes with the second PBKDF2 password, record `hidden`,
    `/unlock` state, auto-lock timers, no recovery.
24. Implement account gating for the rest of the UI: notes, add-friend-by-username + directory
    publish, trusted/manager flags (`hive_my_flags`; degrade to false when the function is missing),
    big-file tickets, and the "Sync identity and servers…" prompt when signed in without a VK.
25. Implement the device-only and guest boot paths: generate the identity (ECDSA+ECDH) when absent,
    keep guest keys in a tab-scoped namespace, support "keep it: make an account" (upload then
    move or leave the browser's own Hive), and never let a guest read the device's identity.
26. Implement sign-out exactly: flush pending syncs, delete token/username/VK, keep identity and
    servers, reset local sync state and lock hidden notes; best-effort `hive_logout`.
27. Implement test coverage for the vectors in §1.7, for `vid` mismatch behavior, for the
    `hive/vault/pw`/`rc` AADs, and for "recovery with an unreadable vault makes a new VK" (old
    sealed blobs ignored, new ones uploaded).
28. Document/decide the same deliberate trade-offs: all keys at rest in the app's storage while
    signed in, VK removed on sign-out but private identity kept, no server-side reset, no username
    change, bcrypt never client-side.

---

## Appendix A — files and line anchors

| Subject | Reference |
|---|---|
| v2 KDF/comment, `accountKeys`, `pwKeys`, `rcKeys`, `KDF_ROUNDS`, code generator, `normCode` | `app.js:1633-1667` |
| vault id, wrap/unwrap, `idVault` | `app.js:1668-1703` |
| `account` object, `accountRpc`, `accFlagsLoad` | `app.js:1299-1376` |
| identity load/generate, ECDH, `adoptEcdh`, `uidOf` | `app.js:473-548` |
| `identitySync`, `afterSignIn` | `app.js:1728-1795` |
| `serverSync` | `app.js:1797-1863` |
| `accountBoot`, `accountAfterServers`, `signOut` | `app.js:1865-1901` |
| `upgradeAccount`, `accountDialog` (sign-in/up/recover/change, recovery-code show) | `app.js:1917-2112` |
| demo backend (`demoAccountRpc`) | `app.js:1425-1631` |
| notes to self, hidden notes | `app.js:23730-24024` |
| private nicknames sync | `app.js:8792-8900` |
| read markers sync | `app.js:9931-10036` |
| settings sync | `app.js:15552-15608` |
| GIF favorites | `app.js:2155-2232` |
| saved messages | `app.js:22298-22343` |
| friends/DMs/block social graph + directory | `app.js:22730-22837`, `23495-23536`, `24637-24651` |
| guest mode + setup wizard | `app.js:24656-24955` |
| boot (`main`), reset boot/wipe | `app.js:30480-31018` |
| `hive_users`/`hive_sessions`/`hive_user_data`, v1 RPCs, token helpers | `setup-accounts.sql:14-308` |
| v2 RPCs and `hive_set` vault guard | `setup-accounts-v2.sql:27-287` |
| notes table/RPCs | `setup-notes.sql:17-111` |
| friends directory | `setup-friends.sql:40-136` |
| trusted accounts/managers, big files, limits | `setup-trusted.sql:8-301` |
| plain-language account/security summary | `README.md:929-966` |
| general primitive notation, storage inventory | `docs/map/crypto.md` §0, §5 |

## Appendix B — known ambiguities / porting notes

* The client's canonical username is `trim().toLowerCase()` (JS Unicode), but only ASCII is accepted
  by the regex, so a plain ASCII lowercase/trim is equivalent.
* `normCode` uses JS `\s`, which includes Unicode spaces; Postgres v1 used `[[:space:]]`. For ASCII
  codes both are equivalent; use "char is whitespace or '-'" in Rust.
* Password NFC normalization: JS operates on UTF-16 strings; Rust `&str` NFC via
  `unicode-normalization` matches for all valid Unicode scalars (JS lone surrogates cannot be
  represented in Rust strings and would PBKDF2 over U+FFFD in the JS UTF-8 encoder — an edge case
  not worth supporting).
* `hive_users.created_at` for the 200/hour sign-up throttle is the database clock; the Rust server
  should use its own clock consistently.
* The reference client stores the account identity and server secrets as plaintext JWKs/secrets in
  the browser while on the device; a Rust client may harden this (OS keystore) as long as the
  on-the-wire formats in this document stay identical.
