"""AES-128-CBC - the ONLY place a library cipher is used (pycryptodome,
explicitly allowed by the project brief). Fresh key and IV for every paper.
"""
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

KEY_SIZE = 16  # AES-128, as fixed by the brief's attack section


def new_key():
    return get_random_bytes(KEY_SIZE)


def new_iv():
    return get_random_bytes(AES.block_size)


def encrypt(plaintext_bytes, key, iv):
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return cipher.encrypt(pad(plaintext_bytes, AES.block_size))


def decrypt(ciphertext_bytes, key, iv):
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ciphertext_bytes), AES.block_size)
