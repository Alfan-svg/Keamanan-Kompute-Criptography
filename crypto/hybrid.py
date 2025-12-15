import base64
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding
from crypto.aes_gcm import encrypt_aes_gcm, decrypt_aes_gcm

# --- HYBRID ENCRYPT ---
def hybrid_encrypt(plaintext: bytes, public_key_path: str):
    aes_result = encrypt_aes_gcm(plaintext)

    with open(public_key_path, "rb") as f:
        public_key = serialization.load_pem_public_key(f.read())

    encrypted_aes_key = public_key.encrypt(
        aes_result["key"],
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    return {
        "ciphertext": base64.b64encode(aes_result["ciphertext"]).decode(),
        "nonce": base64.b64encode(aes_result["nonce"]).decode(),
        "encrypted_key": base64.b64encode(encrypted_aes_key).decode()
    }

# --- HYBRID DECRYPT ---
def hybrid_decrypt(ciphertext, nonce, encrypted_key, private_key_path):
    with open(private_key_path, "rb") as f:
        private_key = serialization.load_pem_private_key(
            f.read(),
            password=None
        )

    aes_key = private_key.decrypt(
        base64.b64decode(encrypted_key),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    plaintext = decrypt_aes_gcm(
        aes_key,
        base64.b64decode(nonce),
        base64.b64decode(ciphertext)
    )

    return plaintext.decode()
