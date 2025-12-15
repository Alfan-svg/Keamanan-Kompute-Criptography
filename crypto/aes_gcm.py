import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def encrypt_aes_gcm(plaintext: bytes):
    # Generate AES-256 key (32 bytes)
    key = AESGCM.generate_key(bit_length=256)

    # Generate nonce (12 bytes recommended)
    nonce = os.urandom(12)

    aesgcm = AESGCM(key)

    ciphertext = aesgcm.encrypt(
        nonce,
        plaintext,
        None  # Associated Data (AAD) optional
    )

    return {
        "key": key,
        "nonce": nonce,
        "ciphertext": ciphertext
    }

def decrypt_aes_gcm(key: bytes, nonce: bytes, ciphertext: bytes):
    aesgcm = AESGCM(key)

    plaintext = aesgcm.decrypt(
        nonce,
        ciphertext,
        None
    )

    return plaintext
