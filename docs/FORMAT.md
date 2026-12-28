# Vault File Format — Version 1

Implemented in `crates/vault-core/src/format.rs`. This document and that code must agree. A checked-in test vector (`crates/vault-core/tests/vectors/v1_basic.vault`) guards against accidental changes.

All integers are **little-endian**. A `.vault` file is laid out as:

| Offset | Size | Field | Notes |
|---|---|---|---|
| 0 | 8 | `magic` | ASCII `PWMVAULT` (placeholder until the product is named) |
| 8 | 2 | `version` | u16, `1` |
| 10 | 4 | `header_len` | u32, at most 65 536 |
| 14 | `header_len` | `header` | CBOR map, see below |
| 14 + `header_len` | 24 | `payload_nonce` | Random XChaCha20 nonce, fresh on every save |
| 38 + `header_len` | rest | `ciphertext` | XChaCha20-Poly1305 output, 16-byte tag at the end |

**AAD** for the payload is bytes `[0, 14 + header_len)`: magic, version, length and header. Any change to the header makes the payload fail to decrypt.

## Header (CBOR)

Unknown keys are rejected. Byte fields are CBOR byte strings (major type 2).

```
{
  "vault_id":   bstr(16),          random per vault
  "kdf": {
    "alg":  "argon2id",            only accepted value
    "m":    uint,                  memory in KiB, 65 536 – 2 097 152
    "t":    uint,                  iterations, 2 – 64
    "p":    uint,                  lanes, 1 – 16
    "salt": bstr(16)
  },
  "wraps": [                       exactly one "password", at most one "recovery"
    { "kind": "password" | "recovery", "nonce": bstr(24), "ct": bstr(48) }
  ],
  "created_at": uint,              Unix seconds
  "writer":     tstr               e.g. "vault-core/0.1.0", at most 128 bytes
}
```

The header is read **before** authentication, which is unavoidable because it holds the KDF inputs. KDF bounds (m 64 MiB–1 GiB, t 2–64, m × t at most 32 GiB, p 1–16) are enforced so a crafted file can't exhaust memory or CPU. Files over 256 MiB are refused. Header contents are trusted only after the payload decrypts successfully.

## Keys

- `KEK_pw = Argon2id(NFC(password), salt, m, t, p)` → 32 bytes, Argon2 version 0x13.
- `KEK_rk = HKDF-SHA256(ikm = recovery key (32 bytes), salt = none, info = "pwm/v1/recovery" ‖ vault_id)`.
  The recovery key is shown as 56 RFC 4648 Base32 characters in 14 groups of 4: the 32 key bytes followed by a 3-byte checksum, `SHA-256("pwm/v1/recovery-checksum" ‖ key)[0..3]`. Parsing ignores case, spaces and dashes, and reads 0/1/8 as O/I/B.
- Each wrap is `XChaCha20-Poly1305(KEK, nonce, plaintext = VK, aad = label)`, where `label` is
  `pwm/v1/wrap/password` or `pwm/v1/wrap/recovery` (ASCII).
- Quick-unlock wraps (`pwm/v1/wrap/quick-unlock`) are stored in local app data, **never** in the vault file.
  `KEK_qu = HKDF-SHA256(ikm = quick-unlock secret (≥ 16 bytes), salt = none, info = "pwm/v1/quick-unlock" ‖ vault_id ‖ nonce of the password wrap)`.
  The password wrap gets a fresh nonce on every password change, so a password change invalidates every quick-unlock wrap.
- Writers generate a new VK whenever a credential is revoked: on a password change, and when the recovery key is replaced or removed. Every wrap is then made anew. Readers don't need to know: each file is complete in itself.
  The secret comes from the OS: 32 random bytes in the Secret Service (Linux), or a Windows Hello signature over a fixed challenge (Windows).

## Payload plaintext

```
len (u64 LE) ‖ data (len bytes) ‖ zero bytes
```

The total is padded up to a multiple of 4 096 bytes, with a minimum of one block, so the ciphertext length only reveals the size in 4 KiB steps. Readers reject non-zero padding.

`data` is the CBOR-encoded `model::Vault` (serde, `crates/vault-core/src/model/`):

```
{ "version": 1, "folders": [Folder], "entries": [Entry] }
Folder = { "id": bstr(16) UUID, "name": tstr, "parent_id": UUID | null }
Entry  = { "id", "created_at", "updated_at", "deleted_at": uint | null, "folder_id": UUID | null,
           "tags": [tstr], "content": { "title", "favorite", "notes", "custom_fields", "kind" } }
kind   = { "login": {...} } | { "card": {...} } | { "identity": {...} }   (externally tagged)
```

The payload `version` is separate from the file `version`. Readers reject unknown payload versions and unknown fields, so an older app never drops data written by a newer one. On load, the payload is also checked for duplicate IDs, dangling folder references and folder cycles.

## Versioning

Any change to this layout, the header schema, the labels or the KDF input handling requires bumping `version` and adding a migration for older versions. Readers reject versions they don't know.
