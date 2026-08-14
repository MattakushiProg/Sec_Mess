import os

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


def generate_rsa_keypair(key_size: int = 2048):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    return private_key, private_key.public_key()


def serialize_public_key(pub_key) -> bytes:
    return pub_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def deserialize_public_key(data: bytes):
    return serialization.load_der_public_key(data)


def generate_session_key() -> bytes:
    return os.urandom(32)


def rsa_encrypt(pub_key, data: bytes) -> bytes:
    return pub_key.encrypt(
        data,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        )
    )


def rsa_decrypt(priv_key, data: bytes) -> bytes:
    return priv_key.decrypt(
        data,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        )
    )


def aead_encrypt(key: bytes, plaintext: bytes):
    nonce = os.urandom(12)  # ChaCha20Poly1305 требует 12-байтный nonce
    cipher = ChaCha20Poly1305(key)
    ciphertext = cipher.encrypt(nonce, plaintext, associated_data=None)
    return nonce, ciphertext


def aead_decrypt(key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    cipher = ChaCha20Poly1305(key)
    return cipher.decrypt(nonce, ciphertext, associated_data=None)


def fingerprint(pub_key) -> str:
    pub_bytes = serialize_public_key(pub_key)
    digest = hashes.Hash(hashes.SHA256())
    digest.update(pub_bytes)
    fp = digest.finalize()
    return ":".join(f"{b:02x}" for b in fp[:16])
