#!/usr/bin/env python3
"""Veil - encrypted peer-to-peer file transfer that you can actually use twice.

Per transfer: a NEW key and a NEW salt (os.urandom, never reused), an address that is
HMAC-SHA256(key, salt || plaintext), and an AES-256-GCM payload.

The lifecycle, which is the part that was wrong before:

    decrypt  ->  verify the salted address  ->  write the plaintext
             ->  CLEAR THE CIPHERTEXT       ->  KEEP THE KEY (keyring, mode 0600)

The encrypted blob does not survive decryption; the key does. Keeping the key is what makes
the tool work: it can re-verify a stored file, and it can send that file onward under a
BRAND NEW key, so an address is still never reused.

  python veil.py serve --port 8475 --dir F:/Veil/store
  python veil.py send <file> --peer 127.0.0.1:8475
  python veil.py list
  python veil.py verify <addr>
  python veil.py resend <addr> --peer 127.0.0.1:8475

Honest limits: the key travels in the same frame as the ciphertext, so this gives integrity
and unlinkable names, not secrecy from someone watching the wire. A peer still sees your IP.
"""
import argparse
import hashlib
import hmac
import json
import os
import socket
import sys
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"VEIL"
VERSION = 3
HEADER = 42
MAX_FRAME = 96 * 1024 * 1024
TYPES = {"hello": 1, "sealed": 2, "ok": 3, "err": 4}
REV = {v: k for k, v in TYPES.items()}
TIMEOUT = 30
KEY_BYTES = 32
SALT_BYTES = 16

STORE_DEFAULT = "F:/Veil/store"
KEYRING_NAME = "keyring.json"


# ------------------------------------------------------------------ keyring
def keyring_path(store):
    return os.path.join(store, KEYRING_NAME)


def load_keyring(store):
    p = keyring_path(store)
    if not os.path.isfile(p):
        return {}
    try:
        with open(p, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def save_keyring(store, kr):
    p = keyring_path(store)
    tmp = p + ".tmp"
    # 0600 is requested, but Windows does NOT enforce unix mode bits - os.chmod there only
    # toggles the read-only flag. Report the mode we actually got instead of promising 0600.
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(kr, fh, indent=1)
    os.replace(tmp, p)
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass
    return keyring_mode(p)


def keyring_mode(p):
    try:
        return oct(os.stat(p).st_mode & 0o777)
    except OSError:
        return "unknown"


def clear(buf):
    """Overwrite a buffer we control. Python cannot promise the allocator cooperates."""
    if isinstance(buf, (bytearray, memoryview)):
        n = len(buf)
        for i in range(n):
            buf[i] = 0
        return n
    return 0


# ------------------------------------------------------------------ crypto
def new_key():
    return os.urandom(KEY_BYTES)


def seal(plaintext, key=None, salt=None):
    """Seal with a FRESH key unless one is supplied (resend passes a new one anyway)."""
    key = key or new_key()
    salt = salt or os.urandom(SALT_BYTES)
    addr = hmac.new(key, salt + plaintext, hashlib.sha256).hexdigest()
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, addr.encode())
    return {"addr": addr, "salt": salt.hex(), "key": key.hex(), "nonce": nonce.hex(),
            "ct": ct.hex()}


def open_sealed(addr, salt_hex, key_hex, nonce_hex, ct_hex):
    """Decrypt and re-derive the address. The KEY IS RETURNED, not destroyed."""
    key = bytes.fromhex(key_hex)
    ct = bytearray(bytes.fromhex(ct_hex))
    try:
        plaintext = AESGCM(key).decrypt(bytes.fromhex(nonce_hex), bytes(ct), addr.encode())
        check = hmac.new(key, bytes.fromhex(salt_hex) + plaintext,
                         hashlib.sha256).hexdigest()
        if not hmac.compare_digest(check, addr):
            raise ValueError(f"address mismatch: expected {addr[:16]}... got {check[:16]}...")
        return plaintext, key
    finally:
        # the ciphertext is not kept anywhere once it has been opened
        clear(ct)


# ------------------------------------------------------------------ framing
def send_frame(sock, kind, obj):
    payload = json.dumps(obj, separators=(",", ":")).encode()
    if len(payload) > MAX_FRAME:
        raise ValueError(f"frame too large ({len(payload)} bytes)")
    sock.sendall(MAGIC + bytes([VERSION, TYPES[kind]]) + len(payload).to_bytes(4, "big")
                 + hashlib.sha256(payload).digest())
    sock.sendall(payload)


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed")
        buf += chunk
    return buf


def recv_frame(sock):
    head = recv_exact(sock, HEADER)
    if head[:4] != MAGIC:
        raise ValueError(f"bad magic {head[:4]!r} - not a Veil peer")
    if head[4] != VERSION:
        raise ValueError(f"protocol version {head[4]} - this build speaks {VERSION}")
    kind = REV.get(head[5], f"unknown-{head[5]}")
    length = int.from_bytes(head[6:10], "big")
    if length > MAX_FRAME:
        raise ValueError(f"declared frame {length} exceeds max {MAX_FRAME}")
    payload = recv_exact(sock, length)
    if hashlib.sha256(payload).digest() != head[10:42]:
        raise ValueError("frame checksum mismatch - corrupt in transit")
    return kind, json.loads(payload)


# ------------------------------------------------------------------ node
def receive(conn, store, msg):
    addr = msg.get("addr", "")
    name = os.path.basename(msg.get("name", "file"))[:120] or "file"
    try:
        plaintext, key = open_sealed(addr, msg["salt"], msg["key"], msg["nonce"], msg["ct"])
    except Exception as e:                          # noqa: BLE001
        send_frame(conn, "err", {"error": f"cannot open: {type(e).__name__}: {e}"})
        raise ValueError(f"refused sealed frame: {e}")

    staging = os.path.join(store, f".incoming-{addr[:12]}")
    final = os.path.join(store, addr)
    try:
        with open(staging, "wb") as fh:
            fh.write(plaintext)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(staging, final)
    finally:
        if os.path.exists(staging):
            os.remove(staging)

    # ciphertext is gone (cleared above and never written); the KEY is retained so the file
    # can be re-verified and re-sent under a new key later.
    kr = load_keyring(store)
    kr[addr] = {"key": key.hex(), "salt": msg["salt"], "name": name,
                "bytes": len(plaintext), "added": int(time.time())}
    mode = save_keyring(store, kr)

    send_frame(conn, "ok", {"addr": addr, "bytes": len(plaintext), "key_retained": True})
    print(f"  received {name}  {len(plaintext)} bytes")
    print(f"    salted address {addr}")
    print(f"    ciphertext cleared; key retained in {KEYRING_NAME} (mode {mode})")
    if mode != "0o600":
        print("    note: unix mode bits are not enforced on this platform - the keyring is "
              "only as private as its folder")


def handle_conn(conn, store):
    kind, msg = recv_frame(conn)
    if kind == "hello":
        send_frame(conn, "ok", {"ready": True})
        kind, msg = recv_frame(conn)
    if kind == "sealed":
        receive(conn, store, msg)
    else:
        raise ValueError(f"unexpected message {kind}")


def serve(port, store, once=False):
    os.makedirs(store, exist_ok=True)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(8)
    print(f"veil node on 0.0.0.0:{port}")
    print(f"  store: {os.path.abspath(store)}")
    print(f"  keys : {KEYRING_NAME} (mode {keyring_mode(keyring_path(store))}) - kept so "
          f"files can be verified and re-sent")
    print("  no identity, no peer list, no request log.")
    try:
        while True:
            conn, addr = srv.accept()
            conn.settimeout(TIMEOUT)
            try:
                handle_conn(conn, store)
            except (ValueError, ConnectionError, json.JSONDecodeError) as e:
                print(f"  [{addr[0]}] refused: {e}")
            finally:
                conn.close()
            if once:
                break
    except KeyboardInterrupt:
        print("\n  stopped.")
    finally:
        srv.close()
    return 0


# ------------------------------------------------------------------ client
def parse_peer(s):
    host, _, port = s.partition(":")
    return host or "127.0.0.1", int(port or "8475")


def push(sealed, name, peer):
    host, port = parse_peer(peer)
    with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
        sock.settimeout(TIMEOUT)
        send_frame(sock, "hello", {"port": 0})
        recv_frame(sock)
        send_frame(sock, "sealed", dict(sealed, name=name))
        return recv_frame(sock)


def do_send(path, peer, corrupt=False):
    with open(path, "rb") as fh:
        plaintext = fh.read()
    sealed = seal(plaintext)
    if corrupt:
        raw = bytearray(bytes.fromhex(sealed["ct"]))
        raw[-1] ^= 0xFF
        sealed["ct"] = bytes(raw).hex()
        clear(raw)
        print("  [corrupt mode] ciphertext bit flipped - the receiver MUST reject this")
    print(f"sealed {os.path.basename(path)}  {len(plaintext)} bytes")
    print(f"  salt {sealed['salt']}")
    print(f"  addr {sealed['addr']}   (unique to this transfer)")
    kind, reply = push(sealed, os.path.basename(path), peer)
    if kind == "ok":
        print(f"  peer opened it: {reply.get('bytes')} bytes; key kept, ciphertext discarded")
        return 0
    print(f"  peer refused: {reply.get('error')}")
    return 1


def do_list(store):
    kr = load_keyring(store)
    if not kr:
        print("keyring is empty")
        return 0
    print(f"{len(kr)} file(s) in {os.path.abspath(keyring_path(store))}")
    for addr, meta in sorted(kr.items(), key=lambda kv: kv[1].get("added", 0), reverse=True):
        present = "on disk" if os.path.isfile(os.path.join(store, addr)) else "MISSING"
        print(f"  {addr[:16]}...  {meta.get('bytes', 0):>7} B  {present:<8}  {meta.get('name','')}")
    return 0


def do_verify(store, addr):
    kr = load_keyring(store)
    meta = kr.get(addr)
    if not meta:
        print("no key for that address in this keyring", file=sys.stderr)
        return 2
    path = os.path.join(store, addr)
    if not os.path.isfile(path):
        print(f"key present but file missing: {path}", file=sys.stderr)
        return 2
    with open(path, "rb") as fh:
        plaintext = fh.read()
    key = bytes.fromhex(meta["key"])
    check = hmac.new(key, bytes.fromhex(meta["salt"]) + plaintext, hashlib.sha256).hexdigest()
    ok = hmac.compare_digest(check, addr)
    print(f"{'VERIFIED' if ok else 'FAILED'}: {addr[:16]}...  {len(plaintext)} bytes")
    if not ok:
        print(f"  expected {addr}\n  got      {check}", file=sys.stderr)
    return 0 if ok else 1


def do_resend(store, addr, peer):
    """Send a stored file onward under a BRAND NEW key and salt - no reuse, ever."""
    kr = load_keyring(store)
    meta = kr.get(addr)
    if not meta:
        print("no key for that address", file=sys.stderr)
        return 2
    path = os.path.join(store, addr)
    if not os.path.isfile(path):
        print(f"file missing: {path}", file=sys.stderr)
        return 2
    with open(path, "rb") as fh:
        plaintext = fh.read()
    sealed = seal(plaintext)                    # new key, new salt, new address
    print(f"re-sealing {meta.get('name','file')} ({len(plaintext)} bytes)")
    print(f"  old addr {addr[:16]}...")
    print(f"  new addr {sealed['addr'][:16]}...   (fresh key {sealed['key'][:8]}...)")
    assert sealed["addr"] != addr, "address must never repeat"
    kind, reply = push(sealed, meta.get("name", "file"), peer)
    if kind == "ok":
        print(f"  delivered: {reply.get('bytes')} bytes")
        return 0
    print(f"  refused: {reply.get('error')}")
    return 1


def main():
    ap = argparse.ArgumentParser(
        description="Encrypted P2P file transfer. Fresh key+salt per transfer; ciphertext "
                    "discarded after decryption; key retained (0600) so it keeps working.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--port", type=int, default=8475)
    s.add_argument("--dir", default=STORE_DEFAULT)
    s.add_argument("--once", action="store_true")
    t = sub.add_parser("send")
    t.add_argument("file")
    t.add_argument("--peer", default="127.0.0.1:8475")
    t.add_argument("--corrupt", action="store_true")
    li = sub.add_parser("list")
    li.add_argument("--dir", default=STORE_DEFAULT)
    v = sub.add_parser("verify")
    v.add_argument("addr")
    v.add_argument("--dir", default=STORE_DEFAULT)
    r = sub.add_parser("resend")
    r.add_argument("addr")
    r.add_argument("--peer", default="127.0.0.1:8475")
    r.add_argument("--dir", default=STORE_DEFAULT)
    a = ap.parse_args()

    if a.cmd == "serve":
        return serve(a.port, a.dir, a.once)
    if a.cmd == "send":
        return do_send(a.file, a.peer, a.corrupt)
    if a.cmd == "list":
        return do_list(a.dir)
    if a.cmd == "verify":
        return do_verify(a.dir, a.addr)
    return do_resend(a.dir, a.addr, a.peer)


if __name__ == "__main__":
    sys.exit(main())
