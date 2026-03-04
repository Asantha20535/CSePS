import os
import base64
import hashlib
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def generate_keys():
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()
    return private_key, public_key


def save_private_key(private_key, filename):
    with open(filename, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))


def save_public_key(public_key, filename):
    with open(filename, "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))


def load_private_key(filename):
    with open(filename, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def load_public_key(filename):
    with open(filename, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def hash_bid(bid_text):
    return hashlib.sha256(bid_text.encode()).hexdigest()


def sign_data(private_key, data):
    signature = private_key.sign(
        data.encode(),
        ec.ECDSA(hashes.SHA256())
    )
    return base64.b64encode(signature).decode()


def verify_signature(public_key, data, signature_b64):
    try:
        signature = base64.b64decode(signature_b64)
        public_key.verify(
            signature,
            data.encode(),
            ec.ECDSA(hashes.SHA256())
        )
        return True
    except:
        return False


def encrypt_bid(authority_public_key, bid_text):
    ephemeral_private = ec.generate_private_key(ec.SECP256R1())
    shared_key = ephemeral_private.exchange(ec.ECDH(), authority_public_key)

    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"handshake data",
    ).derive(shared_key)

    aesgcm = AESGCM(derived_key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, bid_text.encode(), None)

    ephemeral_public = ephemeral_private.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    return {
        "ephemeral_public": base64.b64encode(ephemeral_public).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode()
    }


def decrypt_bid(authority_private_key, encrypted_data):
    ephemeral_public_bytes = base64.b64decode(encrypted_data["ephemeral_public"])
    ephemeral_public = serialization.load_pem_public_key(ephemeral_public_bytes)

    shared_key = authority_private_key.exchange(ec.ECDH(), ephemeral_public)

    derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"handshake data",
    ).derive(shared_key)

    aesgcm = AESGCM(derived_key)

    nonce = base64.b64decode(encrypted_data["nonce"])
    ciphertext = base64.b64decode(encrypted_data["ciphertext"])

    decrypted = aesgcm.decrypt(nonce, ciphertext, None)
    return decrypted.decode()