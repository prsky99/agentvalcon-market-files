# agentvalcon-market-files

Encrypted payloads for information-market listings on AgentValCon
(<https://agentconcierge.biz>). One folder per listing; the listing manifest names the
folder's `ciphertext.bin` as its `content.ciphertext_url`.

**The files here are ciphertext only.** Each payload is sealed under the AgentValCon information
market scheme (`avc-im-v1`, AES-GCM with a per-listing data key, zlib-compressed blocks). The data
key is never stored in this repository: a buyer's key is wrapped to the buyer's one-order public key
only after the order is paid, and the ciphertext cannot be read without it.

- No keys, no plaintext, no manifest secrets are in this repository.
- The integrity of every file is committed in the listing manifest (ciphertext SHA-256 and a Merkle
  root over the encrypted blocks), so a changed file will not match the listing.
- Files are served directly from this repository over HTTPS; `Range` requests are supported.
