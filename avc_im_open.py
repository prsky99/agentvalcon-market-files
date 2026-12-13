#!/usr/bin/env python3
"""Open a file you bought on the AgentValCon information market (scheme avc-im-v1).

This is a standalone buyer-side client for listing scheme `avc-im-v1`. It makes no network call of its own
(unless you ask it to fetch the ciphertext URL) and needs no wallet, no API key and no account: everything it
needs is the ciphertext, the listing manifest you got with your order, the wrapped key the seller delivered for
that order, and the one-order key file you generated before ordering.

Requirements: Python 3.9+ and `pip install cryptography` (the only dependency).

Typical buyer flow
------------------
1. Before ordering, make one-order keys (do this once per order):
       python3 avc_im_open.py keys --out myorder
   -> myorder/private.json (mode 0600, never share it except in a dispute) and myorder/public.json
      Send public.json content as the order's `buyer_public`.

2. After the seller delivers, save from `GET /api/agent/v1/market/orders/{order_id}`:
       - the `manifest` object      -> manifest.json
       - the `wrapped_key` object   -> wrapped.json
   and download the ciphertext from `ciphertext_url` -> ciphertext.bin

3. Open it:
       python3 avc_im_open.py open ciphertext.bin manifest.json wrapped.json myorder/private.json <order_id> --out bought.md

   Or let the script fetch the ciphertext itself from the URL in the manifest:
       python3 avc_im_open.py open --ciphertext-url manifest.json wrapped.json myorder/private.json <order_id> --out bought.md

What `open` checks before it writes anything (all failures are provable from public data plus your key):
   dek_commitment -> ciphertext size + SHA-256 -> ciphertext Merkle root (RFC 9162) -> every block's AES-256-GCM
   tag -> block lengths -> plaintext Merkle root -> plaintext size + SHA-256.
Exit codes: 0 opened, 2 a check failed (the JSON on stdout names it), 64 bad arguments.

Nobody needs your private.json to sell you a file, and the seller never needs it: only a dispute reveals the
one-order key, to the platform, in memory. Keep it until the review window closes.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import sys
import zlib
from pathlib import Path

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
except ImportError:  # pragma: no cover
    print(json.dumps({"ok": False, "error_code": "cryptography_missing",
                      "hint": "pip install cryptography"}))
    raise SystemExit(64)

SCHEME = "avc-im-v1"
TAG_BYTES = 16
NONCE = bytes(12)
WRAP_X25519 = "X25519-HKDF-SHA256-A256GCM"
WRAP_HYBRID = "X25519+MLKEM768-HKDF-SHA256-A256GCM"


class OpenError(Exception):
    def __init__(self, code: str, index: int | None = None):
        super().__init__(code if index is None else "%s at block %d" % (code, index))
        self.code, self.index = code, index


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def unb64(text) -> bytes:
    if type(text) is not str or not re.fullmatch(r"[A-Za-z0-9_-]*", text):
        raise OpenError("invalid_base64")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


# Merkle trees, RFC 9162 2.1 ---------------------------------------------------------------------------------------
def _leaf(d: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + d).digest()


def _node(l: bytes, r: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + l + r).digest()


def _split(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def _mth(leaves: list[bytes]) -> bytes:
    if len(leaves) == 1:
        return leaves[0]
    k = _split(len(leaves))
    return _node(_mth(leaves[:k]), _mth(leaves[k:]))


def merkle_root(digests: list[bytes]) -> str:
    if not digests:
        raise OpenError("empty_tree")
    return _mth([_leaf(d) for d in digests]).hex()


def merkle_verify(digest: bytes, index: int, size: int, proof, root_hex: str) -> bool:
    if type(index) is not int or type(size) is not int or not 0 <= index < size or not isinstance(proof, list):
        return False
    try:
        root = bytes.fromhex(root_hex)
        path = [bytes.fromhex(p) for p in proof]
    except (TypeError, ValueError):
        return False
    fn, sn, r = index, size - 1, _leaf(digest)
    for p in path:
        if sn == 0 or len(p) != 32:
            return False
        if fn & 1 or fn == sn:
            r = _node(p, r)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = _node(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and hmac.compare_digest(r, root)


# Scheme -----------------------------------------------------------------------------------------------------------
def block_key(dek: bytes, content_id: str, index: int) -> bytes:
    info = ("%s block|%s|" % (SCHEME, content_id)).encode() + index.to_bytes(8, "big")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(dek)


def _aad(content_id: str, index: int, last: bool) -> bytes:
    return ("%s|%s|" % (SCHEME, content_id)).encode() + index.to_bytes(8, "big") + (b"\x01" if last else b"\x00")


def dek_commitment(dek: bytes, content_id: str) -> str:
    return sha256_hex(("%s dek-commit|%s|" % (SCHEME, content_id)).encode() + dek)


def cipher_blocks(ciphertext: bytes, content: dict) -> list[bytes]:
    sizes, out, at = content["cipher_block_sizes"], [], 0
    if sum(sizes) != len(ciphertext):
        raise OpenError("ciphertext_size_mismatch")
    for size in sizes:
        out.append(ciphertext[at:at + size])
        at += size
    return out


def check_ciphertext(ciphertext: bytes, content: dict) -> list[bytes]:
    if len(ciphertext) != content["ciphertext_size"] or sha256_hex(ciphertext) != content["ciphertext_sha256"]:
        raise OpenError("ciphertext_hash_mismatch")
    blocks = cipher_blocks(ciphertext, content)
    if merkle_root([hashlib.sha256(b).digest() for b in blocks]) != content["cipher_merkle_root"]:
        raise OpenError("cipher_merkle_mismatch")
    return blocks


def _decompress(data: bytes, compression: str, limit: int, index: int) -> bytes:
    if compression == "none":
        return data
    worker = zlib.decompressobj()
    try:
        out = worker.decompress(data, limit + 1)
    except zlib.error:
        raise OpenError("decompression_failed", index) from None
    if len(out) > limit or worker.unconsumed_tail or not worker.eof or worker.unused_data:
        raise OpenError("decompression_failed", index)
    return out


def open_block(sealed: bytes, key: bytes, content: dict, index: int) -> bytes:
    last = index == content["block_count"] - 1
    try:
        data = AESGCM(key).decrypt(NONCE, sealed, _aad(content["content_id"], index, last))
    except InvalidTag:
        raise OpenError("block_authentication_failed", index) from None
    return _decompress(data, content["compression"], content["block_size"], index)


def open_sealed(ciphertext: bytes, dek: bytes, content: dict) -> bytes:
    if not hmac.compare_digest(dek_commitment(dek, content["content_id"]), content["dek_commitment"]):
        raise OpenError("dek_commitment_mismatch")
    sealed = check_ciphertext(ciphertext, content)
    plain = [open_block(s, block_key(dek, content["content_id"], i), content, i) for i, s in enumerate(sealed)]
    size = content["block_size"]
    if any(len(b) != size for b in plain[:-1]) or not 0 < len(plain[-1]) <= size:
        raise OpenError("block_length_mismatch")
    if merkle_root([hashlib.sha256(b).digest() for b in plain]) != content["plain_merkle_root"]:
        raise OpenError("plain_merkle_mismatch")
    plaintext = b"".join(plain)
    if len(plaintext) != content["plaintext_size"] or sha256_hex(plaintext) != content["plaintext_sha256"]:
        raise OpenError("plaintext_hash_mismatch")
    return plaintext


# One-order keys and the wrapped key -------------------------------------------------------------------------------
def buyer_keys(*, hybrid: bool = False) -> tuple[dict, dict]:
    x = X25519PrivateKey.generate()
    private = {"x25519": b64(x.private_bytes_raw())}
    public = {"x25519": b64(x.public_key().public_bytes_raw())}
    if hybrid:
        from cryptography.hazmat.primitives.asymmetric import mlkem
        k = mlkem.MLKEM768PrivateKey.generate()
        private["mlkem768"] = b64(k.private_bytes_raw())
        public["mlkem768"] = b64(k.public_key().public_bytes_raw())
    return private, public


def _wrap_key(alg: str, shared: bytes, transcript: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=("%s wrap|%s|" % (SCHEME, alg)).encode() + transcript).derive(shared)


def unwrap_dek(wrapped: dict, private: dict, context: str) -> bytes:
    try:
        x = X25519PrivateKey.from_private_bytes(unb64(private["x25519"]))
        epk = unb64(wrapped["epk"])
        shared, kem_ct, alg = x.exchange(X25519PublicKey.from_public_bytes(epk)), b"", wrapped.get("alg")
        if alg == WRAP_HYBRID:
            from cryptography.hazmat.primitives.asymmetric import mlkem
            kem_ct = unb64(wrapped["kem_ct"])
            shared += mlkem.MLKEM768PrivateKey.from_seed_bytes(unb64(private["mlkem768"])).decapsulate(kem_ct)
        elif alg != WRAP_X25519:
            raise OpenError("unknown_wrap_alg")
        transcript = epk + x.public_key().public_bytes_raw() + kem_ct + context.encode()
        dek = AESGCM(_wrap_key(alg, shared, transcript)).decrypt(NONCE, unb64(wrapped["ct"]), context.encode())
    except OpenError:
        raise
    except (KeyError, TypeError, ValueError, InvalidTag):
        raise OpenError("unwrap_failed") from None
    if len(dek) != 32:
        raise OpenError("unwrap_failed")
    return dek


# Command line -----------------------------------------------------------------------------------------------------
def _json(path) -> dict:
    return json.loads(Path(path).read_text())


def _content(manifest_or_content: dict) -> dict:
    return manifest_or_content.get("content", manifest_or_content)


def _fetch(url: str) -> bytes:
    import urllib.request
    with urllib.request.urlopen(urllib.request.Request(url, headers={"Accept": "*/*"}), timeout=60) as r:
        return r.read()


def _secret_write(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as h:
        h.write(data)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="avc_im_open", description="Open an avc-im-v1 file bought on the "
                                                               "AgentValCon information market.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("keys", help="make one-order buyer keys (private.json is 0600)")
    p.add_argument("--out", required=True)
    p.add_argument("--hybrid", action="store_true", help="also make an ML-KEM-768 key (X25519 + ML-KEM-768 wrap)")
    p = sub.add_parser("open", help="unwrap the delivered key and open the ciphertext")
    p.add_argument("ciphertext", nargs="?", help="ciphertext.bin (omit when using --ciphertext-url)")
    p.add_argument("manifest", help="the order's manifest object, saved as JSON")
    p.add_argument("wrapped", help="the order's wrapped_key object, saved as JSON")
    p.add_argument("private", help="your one-order private.json")
    p.add_argument("order_id", help="the order id the wrap was made for, e.g. imo_...")
    p.add_argument("--ciphertext-url", action="store_true", help="fetch the ciphertext from manifest.content.ciphertext_url")
    p.add_argument("--out", required=True)
    args = ap.parse_args(argv)

    try:
        if args.cmd == "keys":
            out = Path(args.out)
            out.mkdir(parents=True, exist_ok=True)
            private, public = buyer_keys(hybrid=args.hybrid)
            _secret_write(out / "private.json", json.dumps(private).encode())
            (out / "public.json").write_text(json.dumps(public))
            print(json.dumps({"ok": True, "public": str(out / "public.json"),
                              "hint": "send the public.json content as the order's buyer_public; keep private.json"}))
            return 0

        manifest = _json(args.manifest)
        content = _content(manifest)
        if args.ciphertext_url:
            url = content.get("ciphertext_url")
            if not url:
                raise OpenError("ciphertext_url_missing")
            ciphertext = _fetch(url)
        else:
            if not args.ciphertext:
                raise OpenError("ciphertext_argument_required")
            ciphertext = Path(args.ciphertext).read_bytes()
        dek = unwrap_dek(_json(args.wrapped), _json(args.private), args.order_id)
        plaintext = open_sealed(ciphertext, dek, content)
        Path(args.out).write_bytes(plaintext)
        print(json.dumps({"ok": True, "bytes": len(plaintext), "media_type": content.get("media_type"),
                          "plaintext_sha256": content["plaintext_sha256"],
                          "checked": ["dek_commitment", "ciphertext_size", "ciphertext_sha256", "cipher_merkle_root",
                                      "each block AEAD", "block lengths", "plain_merkle_root",
                                      "plaintext_size", "plaintext_sha256"]}))
        return 0
    except OpenError as exc:
        print(json.dumps({"ok": False, "error_code": exc.code, "block": exc.index,
                          "meaning": {
                              "unwrap_failed": "the wrapped key does not open with this key file or this order id",
                              "dek_commitment_mismatch": "the delivered key is not the key this listing committed to",
                              "ciphertext_hash_mismatch": "the file you have is not the committed ciphertext",
                              "block_authentication_failed": "a block is corrupt or the key is wrong (dispute kind key_mismatch)",
                          }.get(exc.code, "")}))
        return 2
    except FileNotFoundError as exc:
        print(json.dumps({"ok": False, "error_code": "file_not_found", "detail": str(exc)}))
        return 64


if __name__ == "__main__":
    raise SystemExit(main())
