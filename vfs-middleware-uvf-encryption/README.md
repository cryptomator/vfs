# vfs-middleware-uvf-encryption

Decorates the underlying VFS with encryption and decryption using the [universal vault format](https://github.com/encryption-alliance/unified-vault-format).

## Glossary

| Term | Meaning |
|------|---------|
| **cleartext** | The frontend-facing (unencrypted) side — paths and file content as seen by the user |
| **ciphertext** | The backend-facing (encrypted) side — paths and file content as stored on disk |
| **delegate** | The underlying `VfsFileSystem` that stores ciphertext |

In code, variables and parameters use these prefixes to indicate which side they belong to (e.g. `ciphertextPath`, `ciphertextFile`, `cleartextName`). The `delegate` field refers to the ciphertext-side filesystem.

## Division of labour with cryptolib

cryptolib (3.x) knows the vault format: `vault.uvf` parsing and unlocking, name encryption, the `d/XX/YYY` layout, `dir.uvf` / `symlink.uvf` contents and the chunked file format. This module only performs I/O on the delegate.

| cryptolib type | Used by | For |
|---|---|---|
| `UvfLockedVault` / `UvfUnlockedVault` | `UvfFileSystem.create` via `VaultUnlocker` | unlocking `vault.uvf`, key material (destroyed on `close()`) |
| `VaultDirectory`, `VaultNode` | `DirectoryPathResolver` | resolving cleartext paths to content directories and encrypted entry names |
| `VaultReader`, `VaultWriter` | `UvfFileSystem` | the only way cryptolib reads or writes metadata files (`dir.uvf`, `symlink.uvf`); backed by `openFile` / `createFile` on the delegate |
| `VaultFile` | `UvfVfsFile` | positional read, write and truncate with `CiphertextReader` / `CiphertextWriter` callbacks mapped to the delegate's `VfsFile` |

Node types are decided here, not by cryptolib: a regular file is a plain `*.uvf` file, whereas directories and symbolic links are `*.uvf` directories containing `dir.uvf` or `symlink.uvf`. As the spec demands, a `*.uvf` directory holding both or neither is rejected: hidden from listings, an error for every other operation. Telling the three cases apart costs two stats per listed directory or symbolic link. Every directory's content directory also holds a `dir.uvf` metadata backup, which listings skip and `deleteDirectory` removes.

Deliberate deviation from the spec: a file whose ciphertext size is invalid (not a header plus whole chunks) and a symbolic link whose `symlink.uvf` cannot be read are not hidden but listed with size 0, so that the user can see and delete them. Opening such a file or reading such a link still fails. Hiding them would leave the damage invisible and the node undeletable through the cleartext view.

## Open file handles

`UvfVfsFile` handles share no state with each other; the ciphertext on the delegate is the single source of truth, so handles in different processes behave the same as handles in this one.

- A writable handle opened on an empty ciphertext writes the header immediately (the `UvfVfsFile` constructor serialises these opens with a lock owned by `UvfFileSystem`, so only one header is ever written). An empty cleartext file is therefore a header-sized ciphertext, and every later open reads that header.
- `TRUNCATE_EXISTING` is applied to the cleartext, not forwarded to the delegate, so the header survives and 0-byte ciphertexts are always files nobody has written to yet.
- Before every write, truncate and metadata read a handle compares the ciphertext size with the one its `VaultFile` was derived from and re-reads header and size on a mismatch. That costs one `readMetadata` per call (a path-based stat on the NIO backend) and makes writes and truncations through other handles visible. Reads are optimistic: chunks are authenticated, so a stale size can only surface as a false end of file, a short chunk or a failed authentication, and only then is the size re-checked and the read retried once.
- Not protected: two handles writing into the same chunk at the same time, where the second read-modify-write wins. Writers that overlap in time are expected to coordinate, as on any file system.

## Directory cache

Every operation on `/a/b/c/file` would otherwise read three `dir.uvf` files. `DirectoryPathResolver` therefore caches resolved `VaultDirectory` objects in a [Caffeine](https://github.com/ben-manes/caffeine) cache keyed by the ciphertext path of the `dir.uvf` file (see `CacheSettings`, default 10 000 entries, 5 s time to live).

- Keyed by ciphertext path on purpose: a rename moves only the renamed entry's `dir.uvf`; descendants live in `d/XX/…` content directories and keep their paths, so one invalidation suffices. Cleartext keys would need prefix invalidation and suffer from path aliasing.
- `UvfFileSystem` invalidates on `createDirectory`, `deleteDirectory` and `rename`. Caffeine's per-key atomic load makes this race-free: an invalidation that overlaps a running load waits for it and discards its result.
- Misses and failures are never cached.
- The time to live bounds staleness caused by changes made to the ciphertext behind this process's back (e.g. a sync client). It cannot detect them; after a stale hit, operations on the vanished content directory fail with `NoSuchFileException` until the entry expires.

## Requirements on the delegate

The delegate must be **case-preserving**: listings must return names exactly as they were created, because ciphertext names are base64url, where case carries information. It does not need to be case-sensitive: ciphertext names within a directory are pseudorandom, so two of them differing only in case occur with negligible probability, and lookups by the exact name work on case-insensitive storage as well. All stored names are ASCII, so the delegate's Unicode normalization does not matter.

Not supported yet: extended attributes. Long ciphertext names are not shortened here; layer [`vfs-middleware-uvf-shortening`](../vfs-middleware-uvf-shortening) between this middleware and the backend if the storage limits name lengths.
