import os
import sys
import base64
import getpass
import argparse

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


# Security parameters
SALT_SIZE = 16
IV_SIZE = 16
KEY_SIZE = 32          # 32 bytes = AES-256
HMAC_SIZE = 32
PBKDF2_ITERATIONS = 600_000


def derive_key(password, salt):
    """Derive a 256-bit encryption key using PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=PBKDF2_ITERATIONS
    )

    return kdf.derive(password.encode("utf-8"))


def add_padding(data):
    """PKCS7-style padding for AES block size."""
    padding_length = 16 - (len(data) % 16)
    return data + bytes([padding_length]) * padding_length


def remove_padding(data):
    """Remove PKCS7-style padding."""
    padding_length = data[-1]

    if padding_length < 1 or padding_length > 16:
        raise ValueError("Invalid padding.")

    if data[-padding_length:] != bytes([padding_length]) * padding_length:
        raise ValueError("Invalid padding.")

    return data[:-padding_length]


def calculate_hmac(key, data):
    """Calculate HMAC-SHA256 for integrity verification."""
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(data)
    return h.finalize()


def encrypt_file(input_file, output_file, password):
    """Encrypt a file using AES-256-CBC and HMAC-SHA256."""

    if not os.path.isfile(input_file):
        print("[ERROR] Input file does not exist.")
        return False

    # Generate random salt and IV
    salt = os.urandom(SALT_SIZE)
    iv = os.urandom(IV_SIZE)

    # Derive 256-bit key
    key = derive_key(password, salt)

    # Read original file
    with open(input_file, "rb") as f:
        plaintext = f.read()

    # Add padding
    padded_data = add_padding(plaintext)

    # AES-256-CBC encryption
    cipher = Cipher(
        algorithms.AES(key),
        modes.CBC(iv)
    )

    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()

    # Create authentication data
    authenticated_data = salt + iv + ciphertext

    # HMAC for integrity
    mac = calculate_hmac(key, authenticated_data)

    # Store:
    # SALT + IV + CIPHERTEXT + HMAC
    with open(output_file, "wb") as f:
        f.write(salt)
        f.write(iv)
        f.write(ciphertext)
        f.write(mac)

    print("\n========== ENCRYPTION SUCCESS ==========")
    print(f"Input file      : {input_file}")
    print(f"Encrypted file  : {output_file}")
    print("Algorithm       : AES-256-CBC")
    print("Key derivation  : PBKDF2-HMAC-SHA256")
    print(f"PBKDF2 rounds   : {PBKDF2_ITERATIONS:,}")
    print("Integrity       : HMAC-SHA256")
    print("Status          : SUCCESS")
    print("=========================================\n")

    return True


def decrypt_file(input_file, output_file, password):
    """Verify HMAC and decrypt an encrypted file."""

    if not os.path.isfile(input_file):
        print("[ERROR] Encrypted file does not exist.")
        return False

    # Read encrypted package
    with open(input_file, "rb") as f:
        encrypted_data = f.read()

    # Minimum:
    # salt + IV + HMAC
    if len(encrypted_data) < SALT_SIZE + IV_SIZE + HMAC_SIZE:
        print("[ERROR] Invalid encrypted file.")
        return False

    # Extract components
    salt = encrypted_data[:SALT_SIZE]
    iv = encrypted_data[SALT_SIZE:SALT_SIZE + IV_SIZE]
    ciphertext = encrypted_data[SALT_SIZE + IV_SIZE:-HMAC_SIZE]
    stored_mac = encrypted_data[-HMAC_SIZE:]

    # Derive key from password
    key = derive_key(password, salt)

    # Recalculate HMAC
    authenticated_data = salt + iv + ciphertext

    try:
        h = hmac.HMAC(key, hashes.SHA256())
        h.update(authenticated_data)
        h.verify(stored_mac)

    except Exception:
        print("\n========== DECRYPTION FAILED ==========")
        print("[ERROR] MAC verification failed.")
        print("Possible causes:")
        print("- Wrong password")
        print("- Encrypted file was modified")
        print("- Encrypted file is corrupted")
        print("=======================================\n")
        return False

    # AES-256-CBC decryption
    cipher = Cipher(
        algorithms.AES(key),
        modes.CBC(iv)
    )

    decryptor = cipher.decryptor()
    padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

    try:
        plaintext = remove_padding(padded_plaintext)
    except ValueError:
        print("[ERROR] Invalid encrypted data.")
        return False

    # Write decrypted file
    with open(output_file, "wb") as f:
        f.write(plaintext)

    print("\n========== DECRYPTION SUCCESS ==========")
    print(f"Encrypted file  : {input_file}")
    print(f"Output file     : {output_file}")
    print("MAC verification: PASSED")
    print("Integrity       : VERIFIED")
    print("Algorithm       : AES-256-CBC")
    print("Status          : SUCCESS")
    print("=========================================\n")

    return True


def main():
    parser = argparse.ArgumentParser(
        description="AES-256 File Protection Utility"
    )

    parser.add_argument(
        "operation",
        choices=["encrypt", "decrypt"],
        help="Choose encrypt or decrypt"
    )

    parser.add_argument(
        "input",
        help="Input file"
    )

    parser.add_argument(
        "output",
        help="Output file"
    )

    args = parser.parse_args()

    print("\n========================================")
    print("       AES-256 FILE PROTECTION")
    print("========================================")

    password = getpass.getpass("Enter password: ")

    if len(password) < 8:
        print("[ERROR] Password must contain at least 8 characters.")
        sys.exit(1)

    if args.operation == "encrypt":
        encrypt_file(
            args.input,
            args.output,
            password
        )

    elif args.operation == "decrypt":
        decrypt_file(
            args.input,
            args.output,
            password
        )


if __name__ == "__main__":
    main()