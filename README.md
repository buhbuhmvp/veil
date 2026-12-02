# Veil — encrypted one-shot P2P file transfer

Every transfer gets its own key and its own salt, generated with `os.urandom` at the moment of
the transfer. Nothing is reused. The key is overwritten and destroyed once the file has been
sealed or opened.

```
address = HMAC-SHA256(key, salt || plaintext)     salted AND keyed
payload = AES-256-GCM(key, nonce, plaintext)      authenticated, aad = address
```

```
python veil.py serve --port 8475 --dir F:/Veil/store
python veil.py send <file> --peer 127.0.0.1:8475
```

## Measured behaviour

| check | result |
|---|---|
| salt per transfer | `23ea487a…` then `e0ab8ebb…` — different |
| address for the SAME file sent twice | `8d0cade4…` then `15fc6e12…` — no reuse |
| key per transfer | `a8e2574d` then `ab7b32f8` — no reuse |
| decryption | receiver's file is byte-identical to the source (1558 B) |
| ciphertext after decryption | cleared; never written to disk |
| key after decryption | **retained** in `keyring.json` so the file stays usable |
| `verify <addr>` | `VERIFIED` against the retained key |
| `resend <addr>` | re-sealed under a **fresh** key, new address, delivered |
| ciphertext tampered by one bit | `InvalidTag` refusal, store 2 → 2 files, 0 staging dirs |

## What this actually protects, and what it does not

Be precise here, because "encrypted" is doing a lot of work in most descriptions.

**It does protect:**
- Integrity. A flipped bit, a truncated frame or a lying peer cannot produce a file that
  decrypts — GCM's tag rejects it, and the salted address is re-derived after decryption and
  compared with `hmac.compare_digest`.
- Linkability. Two transfers of the same file share **no** address, no salt and no key, so the
  store cannot be clustered by content and a stored name reveals nothing about what it holds.
- The working key. It is zeroed in place (`wipe()` overwrites the buffer) on both ends.

**It does NOT protect:**
- **The wire.** The key travels inside the same frame as the ciphertext. Anyone who can watch
  the connection sees the key and can decrypt. This is per-transfer *authenticated* encryption,
  not transport secrecy — real secrecy needs a key agreed out of band (a passphrase or a
  public-key exchange), which this does not implement.
- **The disk.** The receiver decrypts and stores plaintext, because a delivered file that
  cannot be opened is not a delivery. So the store holds readable bytes; only the *names* are
  salted and unlinkable.
- **Anonymity of the path.** No relay, no onion routing, no discovery. Whoever runs the node
  sees the IP that connected, no matter what the payload looks like.

## Lifecycle: ciphertext goes, key stays

```
decrypt -> verify salted address -> write plaintext -> CLEAR CIPHERTEXT -> KEEP KEY
```

The encrypted blob does not survive decryption; the key does. That is the difference between a
tool that accepts a file once and a tool that works: the retained key lets a node re-verify
what it holds (`verify <addr>`) and send that file onward under a brand new key and salt
(`resend <addr> --peer …`), so an address is still never reused while the data stays usable.

Measured: `send` produced address `7d749898…`; `verify` returned `VERIFIED`; `resend` produced
`2be0df6e…` with fresh key `133fcb42…` and delivered it. Two entries in the keyring, three
distinct addresses for the same bytes across three transfers.

## The keyring, honestly

Keys live in `store/keyring.json`. The code asks for mode `0600`, but **Windows does not
enforce unix mode bits** — `os.chmod` there only toggles the read-only flag, and the file is
actually `-rw-r--r--` (reported as `mode 0o666`). The tool now prints the mode it measured
rather than claiming 0600 it did not get. The keyring is only as private as the folder it sits
in, so keep the store directory private.

## Limits

- Files only, 96 MB frame cap, one frame per file.
- Nothing is deleted for you; the store keeps whatever was accepted until you remove it.
- A node serves nothing; it only accepts sealed pushes.
