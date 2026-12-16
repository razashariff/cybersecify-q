#!/usr/bin/env python3
"""
Verify the integrity and authenticity of this cybersecify-q release.

It recomputes the SHA-256 of every shipped file, checks each against the
signed manifest (RELEASE-MANIFEST.json), then verifies the manifest's
ECDSA P-256 / SHA-256 signature made with the CyberSecAI release key.

  python3 verify.py

Trust anchor: compare the public-key fingerprint this prints against the
fingerprint CyberSecAI publishes out of band (README, the release post, and
https://cybersecai.co.uk). If they match and every file verifies, this copy
is exactly what CyberSecAI signed: no tampering in transit or at rest.

Needs the `cryptography` package for the signature step:  pip install cryptography
(The per-file hash check runs even without it.)
"""
import sys, os, json, hashlib, base64

HERE = os.path.dirname(os.path.abspath(__file__))
MANIFEST = os.path.join(HERE, "RELEASE-MANIFEST.json")


def main():
    if not os.path.exists(MANIFEST):
        print("verify: RELEASE-MANIFEST.json not found; cannot verify.")
        return 2
    m = json.load(open(MANIFEST))
    files = m["files"]

    # 1. per-file integrity (no third-party deps needed)
    bad = []
    for rel, want in sorted(files.items()):
        p = os.path.join(HERE, rel)
        if not os.path.exists(p):
            bad.append((rel, "MISSING"))
            continue
        got = hashlib.sha256(open(p, "rb").read()).hexdigest()
        if got != want:
            bad.append((rel, "HASH MISMATCH"))
    if bad:
        print("verify: FILE INTEGRITY FAILED:")
        for rel, why in bad:
            print("  %-28s %s" % (rel, why))
        return 1
    print("verify: %d files match the manifest." % len(files))

    # 2. signature authenticity (needs cryptography)
    try:
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import hashes, serialization
    except ImportError:
        print("verify: file hashes OK. Install 'cryptography' to verify the")
        print("        signature too:  pip install cryptography")
        return 0

    body = {k: v for k, v in m.items() if k not in ("pubkey_pem", "signature")}
    canon = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    pub = serialization.load_pem_public_key(m["pubkey_pem"].encode())
    der = pub.public_bytes(serialization.Encoding.DER,
                           serialization.PublicFormat.SubjectPublicKeyInfo)
    fp = hashlib.sha256(der).hexdigest()
    try:
        pub.verify(base64.b64decode(m["signature"]), canon,
                   ec.ECDSA(hashes.SHA256()))
    except Exception:
        print("verify: SIGNATURE INVALID. Do not trust this copy.")
        return 1

    print("verify: SIGNATURE VALID.")
    print("        signer:  %s" % m.get("signer", "?"))
    print("        version: %s" % m.get("version", "?"))
    print("        public key fingerprint (SHA-256):")
    print("        %s" % fp)
    print("        Compare this against the fingerprint CyberSecAI publishes")
    print("        out of band. If it matches, authenticity is proven.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
