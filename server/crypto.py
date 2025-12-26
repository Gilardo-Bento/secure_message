import os
from cryptography.hazmat.primitives.asymmetric import x25519, padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ===================== ECDHE =====================

def generate_ecdh_keypair():
    private_key = x25519.X25519PrivateKey.generate()
    public_key = private_key.public_key()
    return private_key, public_key

def ecdh_shared_secret(private_key, peer_public_bytes):
    peer_public = x25519.X25519PublicKey.from_public_bytes(peer_public_bytes)
    return private_key.exchange(peer_public)

# ===================== HKDF (TLS 1.3) =====================

def derive_keys(shared_secret, salt):
    prk = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"handshake",
    ).derive(shared_secret)

    key_c2s = HKDF(
        algorithm=hashes.SHA256(),
        length=16,
        salt=None,
        info=b"c2s",
    ).derive(prk)

    key_s2c = HKDF(
        algorithm=hashes.SHA256(),
        length=16,
        salt=None,
        info=b"s2c",
    ).derive(prk)

    return key_c2s, key_s2c

# ===================== AES-128-GCM =====================

def encrypt(key, nonce, plaintext, aad):
    aesgcm = AESGCM(key)
    return aesgcm.encrypt(nonce, plaintext, aad)

def decrypt(key, nonce, ciphertext, aad):
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, aad)
