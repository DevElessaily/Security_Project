"""Manual RSA (PKCS#1 v1.5 padding).

This is a teaching implementation, not a production crypto library.
The project uses it only to wrap a random AES session key during the
TCP handshake.  It is intentionally kept small and readable.
"""
import os
import secrets


def is_probable_prime(n, rounds=12):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p

    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1

    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits):
    while True:
        p = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(p):
            return p


def generate_keypair(bits=1024):
    """Return ((n, e, d), (n, e)).

    bits=1024 is fast enough for the classroom demo.  Use 2048+ for real
    deployments.
    """
    if bits < 512 or bits % 2:
        raise ValueError("bits must be an even number >= 512")
    p = generate_prime(bits // 2)
    q = generate_prime(bits // 2)
    while q == p:
        q = generate_prime(bits // 2)
    n = p * q
    phi = (p - 1) * (q - 1)
    e = 65537
    d = pow(e, -1, phi)
    return (n, e, d), (n, e)


def _i2osp(x, length):
    return x.to_bytes(length, "big")


def _os2ip(data):
    return int.from_bytes(data, "big")


def max_plaintext_len(public_key):
    n, _e = public_key
    k = (n.bit_length() + 7) // 8
    return k - 11


def encrypt(plaintext, public_key):
    n, e = public_key
    k = (n.bit_length() + 7) // 8
    if len(plaintext) > max_plaintext_len(public_key):
        raise ValueError("message too long for RSA key")

    ps = bytearray()
    while len(ps) < k - len(plaintext) - 3:
        b = os.urandom(1)
        if b != b"\x00":
            ps += b

    em = b"\x00\x02" + bytes(ps) + b"\x00" + plaintext
    c = pow(_os2ip(em), e, n)
    return _i2osp(c, k)


def decrypt(ciphertext, private_key):
    n, _e, d = private_key
    k = (n.bit_length() + 7) // 8
    if len(ciphertext) != k:
        raise ValueError("invalid RSA ciphertext length")

    m = pow(_os2ip(ciphertext), d, n)
    em = _i2osp(m, k)
    if len(em) < 11 or em[0] != 0 or em[1] != 2:
        raise ValueError("RSA decryption error")

    idx = em.find(b"\x00", 2)
    if idx < 2:
        raise ValueError("RSA decryption error")
    return em[idx + 1:]


def serialize_public(public_key):
    n, e = public_key
    return {"n": n, "e": e}


def load_public(data):
    return (int(data["n"]), int(data["e"]))
