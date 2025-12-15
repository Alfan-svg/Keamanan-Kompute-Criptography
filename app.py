from flask import Flask, jsonify, request
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
# Asumsi modul crypto Anda sudah benar. Jika belum, lihat bagian bawah jawaban.
from crypto.aes_gcm import encrypt_aes_gcm, decrypt_aes_gcm
from crypto.hybrid import hybrid_encrypt, hybrid_decrypt
import hashlib, json, uuid, os, base64
from datetime import datetime

app = Flask(__name__)

# ================== KONFIGURASI ==================
KEY_DIR = "keys"
ENCRYPTED_DIR = "storage/encrypted"
DECRYPTED_DIR = "storage/decrypted"
METADATA_FILE = "database/metadata.json"
PRIVATE_KEY_PATH = os.path.join(KEY_DIR, "private.pem")
PUBLIC_KEY_PATH = os.path.join(KEY_DIR, "public.pem")

# Buat folder jika belum ada
os.makedirs(KEY_DIR, exist_ok=True)
os.makedirs(ENCRYPTED_DIR, exist_ok=True)
os.makedirs(DECRYPTED_DIR, exist_ok=True)
os.makedirs("database", exist_ok=True)

if not os.path.exists(METADATA_FILE):
    with open(METADATA_FILE, "w") as f:
        json.dump([], f)

# ================== HELPER ==================
def load_metadata():
    try:
        with open(METADATA_FILE, "r") as f:
            return json.load(f)
    except (json.JSONDecodeError, FileNotFoundError):
        return []

def save_metadata(data):
    with open(METADATA_FILE, "w") as f:
        json.dump(data, f, indent=4)

def check_keys():
    """Cek apakah kunci RSA sudah ada. Jika tidak, error."""
    if not os.path.exists(PUBLIC_KEY_PATH) or not os.path.exists(PRIVATE_KEY_PATH):
        return False
    return True

# ================= RSA KEY GEN (PENTING: JALANKAN DULU) =================
@app.route('/keys/generate', methods=['POST'])
def generate_rsa_keys():
    try:
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )

        # Simpan Private Key
        with open(PRIVATE_KEY_PATH, "wb") as f:
            f.write(private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            ))

        # Simpan Public Key
        with open(PUBLIC_KEY_PATH, "wb") as f:
            f.write(private_key.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ))

        return jsonify({"message": "RSA key pair generated successfully", "path": KEY_DIR})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ================= VAULT UPLOAD (FIXED) =================
@app.route('/vault/upload', methods=['POST'])
def upload_vault():
    # 1. Cek Kunci Dulu
    if not check_keys():
        return jsonify({"error": "RSA Keys not found. Please hit /keys/generate first."}), 500

    # 2. Ambil File dari Key 'file' (sesuai standar Postman)
    if 'file' not in request.files:
        return jsonify({"error": "No file part in the request (Key must be 'file')"}), 400
    
    files = request.files.getlist("file") # Support multiple files dengan key yang sama
    
    if not files or files[0].filename == '':
        return jsonify({"error": "No file selected"}), 400

    metadata = load_metadata()
    uploaded_files_info = []

    try:
        for file in files:
            # Baca konten asli file (bytes)
            content = file.read()
            
            # Generate ID unik
            file_id = str(uuid.uuid4())
            
            # Enkripsi Hybrid (Konten -> AES-GCM, Kunci AES -> RSA)
            # Hasil encrypted harus dictionary: ciphertext, nonce, encrypted_key (semua base64 strings)
            encrypted_data = hybrid_encrypt(content, PUBLIC_KEY_PATH) 

            # Simpan File Terenkripsi (Simpan sebagai binary atau base64 string di file .bin)
            # Di sini kita simpan ciphertext-nya saja ke file fisik
            # Karena hybrid_encrypt mengembalikan base64 string, kita decode dulu ke bytes biar hemat
            ciphertext_bytes = base64.b64decode(encrypted_data["ciphertext"])
            
            save_path = os.path.join(ENCRYPTED_DIR, f"{file_id}.bin")
            with open(save_path, "wb") as f:
                f.write(ciphertext_bytes)

            # Simpan Metadata
            file_meta = {
                "id": file_id,
                "original_filename": file.filename,
                "original_size": len(content),
                "original_hash_sha256": hashlib.sha256(content).hexdigest(),
                "nonce": encrypted_data["nonce"],                 # Tetap Base64
                "encrypted_key": encrypted_data["encrypted_key"], # Tetap Base64
                "storage_path": save_path,
                "timestamp": datetime.utcnow().isoformat()
            }
            metadata.append(file_meta)
            uploaded_files_info.append({"filename": file.filename, "id": file_id})

        save_metadata(metadata)

        return jsonify({
            "message": "Upload & Encryption Successful",
            "files": uploaded_files_info
        }), 201

    except Exception as e:
        return jsonify({"error": f"Encryption failed: {str(e)}"}), 500

# ================= DOWNLOAD & DECRYPT =================
@app.route('/vault/download/<file_id>', methods=['GET'])
def download_vault(file_id):
    if not check_keys():
        return jsonify({"error": "Keys missing"}), 500

    metadata = load_metadata()
    # Cari file berdasarkan ID
    file_data = next((item for item in metadata if item["id"] == file_id), None)

    if not file_data:
        return jsonify({"error": "File not found in metadata"}), 404

    try:
        # Baca file terenkripsi dari disk
        with open(file_data["storage_path"], "rb") as f:
            ciphertext_bytes = f.read()

        # Konversi bytes kembali ke base64 string karena hybrid_decrypt butuh input string base64
        ciphertext_b64 = base64.b64encode(ciphertext_bytes).decode('utf-8')

        # Dekripsi
        plaintext_bytes = hybrid_decrypt(
            ciphertext=ciphertext_b64,
            nonce=file_data["nonce"],
            encrypted_key=file_data["encrypted_key"],
            private_key_path=PRIVATE_KEY_PATH
        )

        # Simpan ke folder decrypted (untuk bukti)
        output_path = os.path.join(DECRYPTED_DIR, file_data["original_filename"])
        with open(output_path, "wb") as f:
            f.write(plaintext_bytes)

        return jsonify({
            "message": "File decrypted successfully",
            "saved_to": output_path,
            "original_filename": file_data["original_filename"]
        })

    except Exception as e:
        return jsonify({"error": f"Decryption failed: {str(e)}"}), 500

if __name__ == '__main__':
    app.run(debug=True, port=5000)