# Known-answer test vectors

Each JSON file holds published vectors for one primitive. `tests/vectors.rs`
loads them and checks our wrappers against them on every target, including
`wasm32`, so platform differences are caught by CI.

| File | Source |
|---|---|
| `argon2id.json` | phc-winner-argon2 reference `test.c` (Argon2id, v1.3) |
| `xchacha20poly1305.json` | draft-irtf-cfrg-xchacha, Appendix A.3.1 |
| `xchacha20poly1305_frozen.json` | Ciphertexts sealed by the chacha20poly1305 0.10 build, matched against libsodium |
| `hkdf_sha256.json` | RFC 5869, Appendix A, test case 1 |
| `blake3.json` | BLAKE3 official test vectors (empty input) |
| `ed25519.json` | RFC 8032, Section 7.1, test 1 |

Never edit an expected value to make a test pass. If a vector fails, the
implementation is wrong.

`sigv4.json` is generated, not copied: `gen_sigv4.py` signs a set of requests with
botocore (AWS's own Python signer) and records the canonical request and
signature it produced. Regenerate with `python gen_sigv4.py > sigv4.json` in an
environment that has `botocore` installed.

`xchacha20poly1305_frozen.json` pins the bytes the vault wrote before the
chacha20poly1305 0.11 upgrade: every case must still open and must re-seal to
the same bytes, so existing vaults stay readable across crate upgrades.
