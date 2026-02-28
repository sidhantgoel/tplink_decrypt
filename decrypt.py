#!/usr/bin/env python3
"""
Verify a file signature using RSA-PSS with MGF1-SHA256 or RSA-PKCS1-v1_5 (pycryptodome).
Also decrypt the data file if required and signature is valid.
"""

import sys
from pathlib import Path

from Cryptodome.Hash import SHA256
from Cryptodome.PublicKey import RSA
from Cryptodome.Signature import pss, PKCS1_v1_5
from Cryptodome.Util.number import bytes_to_long, ceil_div, long_to_bytes
from Cryptodome.Util.py3compat import bchr, bord, iter_range
from Cryptodome.Util.strxor import strxor
from Cryptodome.Cipher import AES
from Cryptodome.Hash import MD5
from Cryptodome.Hash import SHA1

IMAGE_FILE_SIZE_OFFSET = 0x0
IMAGE_FILE_SIZE_LENGTH = 0x4
IMAGE_MD5_OFFSET = IMAGE_FILE_SIZE_OFFSET + IMAGE_FILE_SIZE_LENGTH
IMAGE_MD5_LENGTH = 0x10
IMAGE_FWTYPE_OFFSET = IMAGE_MD5_OFFSET + IMAGE_MD5_LENGTH

IMAGE_RSA_VERSION_OFFSET = IMAGE_FWTYPE_OFFSET + 0xFE
IMAGE_RSA_VERSION_LENGTH = 0x1
IMAGE_RSA_VERSION_RSA2048 = 0x2

IMAGE_RSA_SIGNATURE_OFFSET = IMAGE_FWTYPE_OFFSET + 0x11C
IMAGE_RSA2048_SIGNATURE_LENGTH = 0x100
IMAGE_RSA1024_SIGNATURE_LENGTH = 0x80

IMAGE_RSA2048_CIPHER_TEXT_OFFSET = IMAGE_RSA_SIGNATURE_OFFSET + \
    IMAGE_RSA2048_SIGNATURE_LENGTH

SHA256_HASH_LENGTH = 32

RSA1024_PUBLIC_KEY = b"""-----BEGIN PUBLIC KEY-----
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC01mXkVkLWgx8iRZkDuMC8zlNJ
jAwj1QHhlpJrrRFHztHK4FVtoxn+uFP43/odevO8qziynnkkLaHu3wD1/q+2qCmL
1VDtIRU3NQD7wbI2yhvbieqU0KEJ6rA3rQXrSOJp4Vh1JowAvjNlnAFWGEOUmTmZ
k7gGCSY1xZBDwhCX/QIDAQAB
-----END PUBLIC KEY-----"""

RSA2048_PUBLIC_KEY = b"""-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtsejiMPOKuh/OQ9/MKiJ
RQsHk0/UtzfrNFUKto2PTIgg8sjS5hRHRRnHqQmi5bOB3LI4VeoREAOaAqsxky69
lEcGd4H2zGH74c0EZI5jn/eOsxPJkf9E4GlIlezKle6K93u7WZWMnsl4Azgsolkr
hUwa1ViUmQyEmAcN+n3DFvggHvBfZi3uszXyOxCtdcLWsbZzm8Sb2gq7WhHiefO7
oi5n72uGUp4QxnXidG5d8IzCHIPtvh209zJzvWRroAhgn1FLRY0Vaba17ZjO5CkK
GLpzINVZQuCOOLVlEmngwAYAFjh1TIkIVw3qZrxWqvPjcViiy9WUXmMuJPBKHcOh
nQIDAQAB
-----END PUBLIC KEY-----"""


def verify_rsa1024(
    data: bytes
) -> bool:
    """
    Verify that the signature over the data file was produced with the private
    key corresponding to the given public key, using RSA-PKCS1-v1_5.
    Args:
        data: The data file to verify.
    Returns:
        True if the signature is valid, False otherwise.
    """
    key = RSA.import_key(RSA1024_PUBLIC_KEY)

    signature = bytes(reversed(
        data[IMAGE_RSA_SIGNATURE_OFFSET:IMAGE_RSA_SIGNATURE_OFFSET+IMAGE_RSA1024_SIGNATURE_LENGTH]))

    # Zero out the signature
    data_array = bytearray(data)
    data_array[IMAGE_RSA_SIGNATURE_OFFSET:IMAGE_RSA_SIGNATURE_OFFSET +
               IMAGE_RSA1024_SIGNATURE_LENGTH] = [0] * IMAGE_RSA1024_SIGNATURE_LENGTH
    data = bytes(data_array)
    md5 = MD5.new(data[IMAGE_FWTYPE_OFFSET:]).digest()

    h = SHA1.new(md5)
    verifier = PKCS1_v1_5.new(key)
    try:
        return type(verifier).verify(verifier, h, signature)
    except ValueError:
        return False

def decrypt_salt_from_signature(
    key: RSA.RsaKey,
    signature: bytes
) -> bytes:
    """
    Extract the salt from the signature.
    Args:
        key: The public key to use for verification.
        signature: The signature to extract the salt from.
    Returns:
        The salt extracted from the signature.
    Raises:
        ValueError: If the signature is invalid.
    """
    sig_int = bytes_to_long(signature)
    em_int = pow(sig_int, key.e, key.n)
    em_bits = 2048 - 1
    em_length = ceil_div(em_bits, 8)
    em = long_to_bytes(em_int, em_length)
    salt_length = 222
    lmask = 0
    for _ in iter_range(8 * em_length-em_bits):
        lmask = lmask >> 1 | 0x80

    if em_length < SHA256_HASH_LENGTH + salt_length + 2:
        raise ValueError("Incorrect signature")

    if ord(em[-1:]) != 0xBC:
        raise ValueError("Incorrect signature")

    masked_db = em[:em_length - SHA256_HASH_LENGTH - 1]
    h = em[em_length - SHA256_HASH_LENGTH - 1:-1]

    if lmask & bord(em[0]):
        raise ValueError("Incorrect signature")

    db_mask = pss.MGF1(h, em_length - SHA256_HASH_LENGTH - 1, SHA256)
    db = strxor(masked_db, db_mask)
    db = bchr(bord(db[0]) & ~lmask) + db[1:]
    if not db.startswith(bchr(0)*(em_length-SHA256_HASH_LENGTH-salt_length-2) + bchr(1)):
        raise ValueError("Incorrect signature")

    if salt_length > 0:
        salt = db[-salt_length:]
    else:
        salt = b""
    return salt


def verify_and_decrypt_rsa2048(
    data: bytes,
    out_path: Path
) -> bool:
    """
    Verify that the signature over the data file was produced with the private
    key corresponding to the given public key, using RSA-PSS MGF1-SHA256.
    Also decrypt the data file if the signature is valid.
    Args:
        data: The data file to verify and decrypt.
        out_path: The path to the output file.
    Returns:
        True if the signature is valid and the data file is decrypted, False otherwise.
    Raises:
        FileNotFoundError: If the data file is not found.
        IOError: If the data file cannot be read or written.
    """
    key = RSA.import_key(RSA2048_PUBLIC_KEY)

    # Header is the data up to the cipher text
    header = data[:IMAGE_RSA2048_CIPHER_TEXT_OFFSET]
    # Signature (reversed)
    signature = bytes(reversed(
        data[IMAGE_RSA_SIGNATURE_OFFSET:IMAGE_RSA_SIGNATURE_OFFSET+IMAGE_RSA2048_SIGNATURE_LENGTH]))
    # length of cipher text (encrypted data)
    cipher_text_length = (
        len(data) - IMAGE_RSA2048_CIPHER_TEXT_OFFSET) // 16 * 16
    # Cipher text is the encrypted data
    cipher_text = data[IMAGE_RSA2048_CIPHER_TEXT_OFFSET:
                       IMAGE_RSA2048_CIPHER_TEXT_OFFSET+cipher_text_length]
    # Tail is the data after the cipher text (not encrypted)
    tail = data[IMAGE_RSA2048_CIPHER_TEXT_OFFSET+cipher_text_length:]

    # Zero out the signature
    data_array = bytearray(data)
    data_array[IMAGE_RSA_SIGNATURE_OFFSET:IMAGE_RSA_SIGNATURE_OFFSET +
               IMAGE_RSA2048_SIGNATURE_LENGTH] = [0] * IMAGE_RSA2048_SIGNATURE_LENGTH
    data = bytes(data_array)

    # Message part of the data is signed
    message = data[IMAGE_FWTYPE_OFFSET:]

    h = SHA256.new(message)
    verifier = pss.new(key, salt_bytes=222)
    try:
        type(verifier).verify(verifier, h, signature)
    except ValueError:
        return False

    print("Decrypting data file...")
    try:
        salt = decrypt_salt_from_signature(key, signature)
    except ValueError:
        return False

    cipher = AES.new(salt[:16], AES.MODE_CBC, salt[16:32])
    plain_text = cipher.decrypt(cipher_text)

    with open(out_path, "wb") as f:
        f.write(header + plain_text + tail)

    return True


def verify_and_decrypt(
    data_path: str | Path
) -> bool:
    """
    Verify that the signature over the data file was produced with the private
    key corresponding to the given public key, using RSA-PSS MGF1-SHA256 or RSA-PKCS1-v1_5.
    Also decrypt the data file if required and signature is valid.
    Args:
        data_path: The path to the data file.
    Returns:
        True if the signature is valid and the data file is decrypted, False otherwise.
    Raises:
        FileNotFoundError: If the data file is not found.
        IOError: If the data file cannot be read or written.
    """
    data_file = Path(data_path)

    if not data_file.is_file():
        raise FileNotFoundError(f"Data file not found: {data_file}")

    data = data_file.read_bytes()
    if data[IMAGE_RSA_VERSION_OFFSET] == IMAGE_RSA_VERSION_RSA2048:
        print("RSA2048 PSS")
        return verify_and_decrypt_rsa2048(data, data_file.with_suffix(".dec"))
    print("RSA1024 PKCS")
    return verify_rsa1024(data)


def main() -> None:
    """ Main function to verify and decrypt the data file. """
    valid = verify_and_decrypt(sys.argv[1])
    print("Signature is valid." if valid else "Signature is invalid.")
    sys.exit(0 if valid else 1)


if __name__ == "__main__":
    main()
