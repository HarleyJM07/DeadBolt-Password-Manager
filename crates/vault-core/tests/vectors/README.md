# Test vectors

`v1_basic.vault`: format v1, password `correct horse battery staple`, KDF m=65536 t=2 p=1, plaintext `vault-core format v1 test vector`. Checked by `format::tests::reads_v1_test_vector`.

Never regenerate a vector to make a failing test pass: a failure means the format changed. Add a new vector for a new version instead.

`v1_model.vault`: format v1, model v1, same password and KDF settings. One login (in nested folders, with tags, notes and a secret custom field), one card, one identity, and one trashed entry. Checked by `tests/model_vector.rs`; regenerate only via its ignored generator, and only for a new model version.
