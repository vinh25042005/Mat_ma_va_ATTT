
from .utils import (
    gcd, lcm, mod_inverse, mod_pow, generate_prime,
    bytes_to_int, int_to_bytes, sha256, sha256_int,
    pkcs1_v15_pad, pkcs1_v15_unpad, mgf1, secure_random_bits
)


class RSAKeyPair:

    def __init__(self, n, e, d=None, p=None, q=None):
        self.n = n                   
        self.e = e                           
        self.d = d                            
        self.p = p                              
        self.q = q                               


        if p and q and d:
            self.dp = d % (p - 1)                   
            self.dq = d % (q - 1)                   
            self.qinv = mod_inverse(q, p)                
        else:
            self.dp = None
            self.dq = None
            self.qinv = None

    @property
    def public_key(self):
        return (self.n, self.e)

    @property
    def private_key(self):
        return (self.n, self.d)

    @property
    def key_size_bits(self):
        return self.n.bit_length()

    @property
    def key_size_bytes(self):
        return (self.key_size_bits + 7) // 8

    def export_public_key(self):
        return {
            'n': hex(self.n),
            'e': hex(self.e)
        }

    def export_private_key(self):
        return {
            'n': hex(self.n),
            'e': hex(self.e),
            'd': hex(self.d),
            'p': hex(self.p) if self.p else None,
            'q': hex(self.q) if self.q else None
        }


def generate_rsa_keypair(bits=4096, e=65537):

    p_bits = bits // 2
    q_bits = bits - p_bits

    while True:
        p = generate_prime(p_bits)
        q = generate_prime(q_bits)


        if p != q and abs(p - q).bit_length() > bits // 2 - 100:
            break


    n = p * q


    phi_n = (p - 1) * (q - 1)
    lambda_n = lcm(p - 1, q - 1)


    if gcd(e, phi_n) != 1:
        raise ValueError("e is not coprime to φ(n)")


    d = mod_inverse(e, lambda_n)

    return RSAKeyPair(n, e, d, p, q)


def rsa_encrypt_raw(plaintext_int, n, e):
    if plaintext_int >= n:
        raise ValueError("Plaintext too large for key size")
    return mod_pow(plaintext_int, e, n)


def rsa_decrypt_raw(ciphertext_int, n, d):
    return mod_pow(ciphertext_int, d, n)


def rsa_decrypt_crt(ciphertext_int, key):
    if key.dp is None or key.dq is None or key.qinv is None:
        return rsa_decrypt_raw(ciphertext_int, key.n, key.d)


    m1 = mod_pow(ciphertext_int, key.dp, key.p)

    m2 = mod_pow(ciphertext_int, key.dq, key.q)

    h = (key.qinv * (m1 - m2)) % key.p

    m = m2 + h * key.q

    return m


class RSA:

    def __init__(self, key=None, bits=4096):
        if key is None:
            self.key = generate_rsa_keypair(bits)
        else:
            self.key = key

    def encrypt(self, plaintext):
        if isinstance(plaintext, str):
            plaintext = plaintext.encode('utf-8')


        padded = pkcs1_v15_pad(plaintext, self.key.key_size_bytes)


        m = bytes_to_int(padded)
        c = rsa_encrypt_raw(m, self.key.n, self.key.e)

        return int_to_bytes(c, self.key.key_size_bytes)

    def decrypt(self, ciphertext):
        if self.key.d is None:
            raise ValueError("Private key not available")


        c = bytes_to_int(ciphertext)
        m = rsa_decrypt_crt(c, self.key)


        padded = int_to_bytes(m, self.key.key_size_bytes)

        return pkcs1_v15_unpad(padded)

    def encrypt_int(self, plaintext_int):
        return rsa_encrypt_raw(plaintext_int, self.key.n, self.key.e)

    def decrypt_int(self, ciphertext_int):
        return rsa_decrypt_crt(ciphertext_int, self.key)


class RSASignature:

    def __init__(self, key=None, bits=4096):
        if key is None:
            self.key = generate_rsa_keypair(bits)
        else:
            self.key = key

    def _pkcs1_v15_sign_pad(self, digest, key_size_bytes):

        digest_info_prefix = bytes([
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86,
            0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
            0x00, 0x04, 0x20
        ])

        t = digest_info_prefix + digest

        if key_size_bytes < len(t) + 11:
            raise ValueError("Key too short for signature")

        ps_len = key_size_bytes - len(t) - 3
        ps = b'\xff' * ps_len

        return b'\x00\x01' + ps + b'\x00' + t

    def sign(self, message):
        if self.key.d is None:
            raise ValueError("Private key not available for signing")

        if isinstance(message, str):
            message = message.encode('utf-8')


        digest = sha256(message)


        padded = self._pkcs1_v15_sign_pad(digest, self.key.key_size_bytes)


        m = bytes_to_int(padded)
        s = rsa_decrypt_crt(m, self.key)                      

        return int_to_bytes(s, self.key.key_size_bytes)

    def verify(self, message, signature):
        if isinstance(message, str):
            message = message.encode('utf-8')


        digest = sha256(message)


        expected_padded = self._pkcs1_v15_sign_pad(digest, self.key.key_size_bytes)


        s = bytes_to_int(signature)
        m = rsa_encrypt_raw(s, self.key.n, self.key.e)                      


        recovered_padded = int_to_bytes(m, self.key.key_size_bytes)

        return recovered_padded == expected_padded

    def get_public_key(self):
        return RSAKeyPair(self.key.n, self.key.e)


class RSAOAEP:

    def __init__(self, key=None, bits=4096):
        if key is None:
            self.key = generate_rsa_keypair(bits)
        else:
            self.key = key

        self.hash_len = 32                         

    def _oaep_encode(self, message, label=b''):
        k = self.key.key_size_bytes
        m_len = len(message)


        max_m_len = k - 2 * self.hash_len - 2
        if m_len > max_m_len:
            raise ValueError(f"Message too long: {m_len} > {max_m_len}")


        l_hash = sha256(label)


        ps_len = k - m_len - 2 * self.hash_len - 2
        ps = b'\x00' * ps_len


        db = l_hash + ps + b'\x01' + message


        import os
        seed = os.urandom(self.hash_len)


        db_mask = mgf1(seed, k - self.hash_len - 1)


        masked_db = bytes(a ^ b for a, b in zip(db, db_mask))


        seed_mask = mgf1(masked_db, self.hash_len)


        masked_seed = bytes(a ^ b for a, b in zip(seed, seed_mask))


        return b'\x00' + masked_seed + masked_db

    def _oaep_decode(self, encoded_message, label=b''):
        k = self.key.key_size_bytes

        if len(encoded_message) != k:
            raise ValueError("Invalid encoded message length")


        y = encoded_message[0]
        masked_seed = encoded_message[1:self.hash_len + 1]
        masked_db = encoded_message[self.hash_len + 1:]

        if y != 0:
            raise ValueError("Decryption error")


        seed_mask = mgf1(masked_db, self.hash_len)


        seed = bytes(a ^ b for a, b in zip(masked_seed, seed_mask))


        db_mask = mgf1(seed, k - self.hash_len - 1)


        db = bytes(a ^ b for a, b in zip(masked_db, db_mask))


        l_hash = sha256(label)
        l_hash_prime = db[:self.hash_len]

        if l_hash != l_hash_prime:
            raise ValueError("Decryption error")


        i = self.hash_len
        while i < len(db) and db[i] == 0:
            i += 1

        if i >= len(db) or db[i] != 1:
            raise ValueError("Decryption error")

        return db[i + 1:]

    def encrypt(self, plaintext, label=b''):
        if isinstance(plaintext, str):
            plaintext = plaintext.encode('utf-8')

        encoded = self._oaep_encode(plaintext, label)
        m = bytes_to_int(encoded)
        c = rsa_encrypt_raw(m, self.key.n, self.key.e)

        return int_to_bytes(c, self.key.key_size_bytes)

    def decrypt(self, ciphertext, label=b''):
        if self.key.d is None:
            raise ValueError("Private key not available")

        c = bytes_to_int(ciphertext)
        m = rsa_decrypt_crt(c, self.key)

        encoded = int_to_bytes(m, self.key.key_size_bytes)

        return self._oaep_decode(encoded, label)



class RSAPSS:

    def __init__(self, key=None, bits=4096, salt_length=32):
        if key is None:
            self.key = generate_rsa_keypair(bits)
        else:
            self.key = key

        self.hash_len = 32           
        self.salt_length = salt_length

    def _emsa_pss_encode(self, message, em_bits):
        import os

        em_len = (em_bits + 7) // 8


        m_hash = sha256(message)


        salt = os.urandom(self.salt_length)


        m_prime = b'\x00' * 8 + m_hash + salt


        h = sha256(m_prime)


        ps_len = em_len - self.hash_len - self.salt_length - 2
        db = b'\x00' * ps_len + b'\x01' + salt


        db_mask = mgf1(h, em_len - self.hash_len - 1)


        masked_db = bytes(a ^ b for a, b in zip(db, db_mask))


        leftmost_bits = 8 * em_len - em_bits
        if leftmost_bits > 0:
            mask = 0xff >> leftmost_bits
            masked_db = bytes([masked_db[0] & mask]) + masked_db[1:]


        return masked_db + h + b'\xbc'

    def _emsa_pss_verify(self, message, em, em_bits):
        em_len = (em_bits + 7) // 8

        if len(em) != em_len:
            return False


        m_hash = sha256(message)


        if em[-1] != 0xbc:
            return False


        masked_db = em[:em_len - self.hash_len - 1]
        h = em[em_len - self.hash_len - 1:-1]


        leftmost_bits = 8 * em_len - em_bits
        if leftmost_bits > 0:
            mask = 0xff >> leftmost_bits
            if masked_db[0] & ~mask:
                return False


        db_mask = mgf1(h, em_len - self.hash_len - 1)


        db = bytes(a ^ b for a, b in zip(masked_db, db_mask))


        if leftmost_bits > 0:
            db = bytes([db[0] & mask]) + db[1:]


        ps_len = em_len - self.hash_len - self.salt_length - 2
        for i in range(ps_len):
            if db[i] != 0:
                return False
        if db[ps_len] != 1:
            return False


        salt = db[ps_len + 1:]


        m_prime = b'\x00' * 8 + m_hash + salt
        h_prime = sha256(m_prime)

        return h == h_prime

    def sign(self, message):
        if self.key.d is None:
            raise ValueError("Private key not available")

        if isinstance(message, str):
            message = message.encode('utf-8')

        em_bits = self.key.key_size_bits - 1
        em = self._emsa_pss_encode(message, em_bits)

        m = bytes_to_int(em)
        s = rsa_decrypt_crt(m, self.key)

        return int_to_bytes(s, self.key.key_size_bytes)

    def verify(self, message, signature):
        if isinstance(message, str):
            message = message.encode('utf-8')

        s = bytes_to_int(signature)
        m = rsa_encrypt_raw(s, self.key.n, self.key.e)

        em_bits = self.key.key_size_bits - 1
        em_len = (em_bits + 7) // 8
        em = int_to_bytes(m, em_len)

        return self._emsa_pss_verify(message, em, em_bits)


def test_rsa():
    print("Generating 2048-bit RSA key pair for testing...")
    key = generate_rsa_keypair(2048)

    print(f"Key size: {key.key_size_bits} bits")
    print(f"Public exponent e: {key.e}")


    rsa = RSA(key)
    message = b"Hello, RSA encryption!"

    print(f"\nOriginal message: {message}")

    ciphertext = rsa.encrypt(message)
    print(f"Ciphertext length: {len(ciphertext)} bytes")

    decrypted = rsa.decrypt(ciphertext)
    print(f"Decrypted message: {decrypted}")
    print(f"Decryption successful: {message == decrypted}")


    sig = RSASignature(key)
    signature = sig.sign(message)
    print(f"\nSignature length: {len(signature)} bytes")

    is_valid = sig.verify(message, signature)
    print(f"Signature valid: {is_valid}")


    is_valid_tampered = sig.verify(b"Tampered message", signature)
    print(f"Tampered message detected: {not is_valid_tampered}")


if __name__ == "__main__":
    test_rsa()
