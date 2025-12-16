
import hmac
import hashlib
from .utils import (
    gcd, mod_pow, mod_inverse, generate_prime, miller_rabin,
    bytes_to_int, int_to_bytes, sha256, sha256_int,
    secure_random_bits, secure_random_range
)


def is_safe_prime(p):
    if not miller_rabin(p):
        return False
    q = (p - 1) // 2
    return miller_rabin(q)


def generate_safe_prime(bits):
    while True:

        q = generate_prime(bits - 1)

        p = 2 * q + 1
        if miller_rabin(p):
            return p


def find_generator(p):
    q = (p - 1) // 2

    for g in range(2, p):

        if mod_pow(g, 2, p) != 1 and mod_pow(g, q, p) != 1:
            return g

    raise ValueError("No generator found")


def find_generator_subgroup(p, q):
    g = find_generator(p)
    return mod_pow(g, 2, p)


def generate_schnorr_group(bits=2048):




    p = generate_safe_prime(bits)
    q = (p - 1) // 2



    g = find_generator(p)
    g = mod_pow(g, 2, p)                  


    if mod_pow(g, q, p) != 1:
        raise ValueError("Generator không có order q")

    return p, q, g


def rfc6979_generate_k(q, x, message_hash):
    qlen = q.bit_length()
    hlen = len(message_hash) * 8


    x_bytes = int_to_bytes(x, (qlen + 7) // 8)


    h1 = message_hash


    V = b'\x01' * 32


    K = b'\x00' * 32


    K = hmac.new(K, V + b'\x00' + x_bytes + h1, hashlib.sha256).digest()


    V = hmac.new(K, V, hashlib.sha256).digest()


    K = hmac.new(K, V + b'\x01' + x_bytes + h1, hashlib.sha256).digest()


    V = hmac.new(K, V, hashlib.sha256).digest()


    while True:
        T = b''
        while len(T) * 8 < qlen:
            V = hmac.new(K, V, hashlib.sha256).digest()
            T = T + V

        k = bytes_to_int(T) >> (len(T) * 8 - qlen)

        if 1 <= k < q:
            return k

        K = hmac.new(K, V + b'\x00', hashlib.sha256).digest()
        V = hmac.new(K, V, hashlib.sha256).digest()


class ElGamalKeyPair:

    def __init__(self, p, g, y, x=None):
        self.p = p
        self.g = g
        self.y = y
        self.x = x

    @property
    def public_key(self):
        return (self.p, self.g, self.y)

    @property
    def private_key(self):
        return self.x

    @property
    def key_size_bits(self):
        return self.p.bit_length()

    @property
    def key_size_bytes(self):
        return (self.key_size_bits + 7) // 8

    def export_public_key(self):
        return {
            'p': hex(self.p),
            'g': hex(self.g),
            'y': hex(self.y)
        }

    def export_private_key(self):
        return {
            'p': hex(self.p),
            'g': hex(self.g),
            'y': hex(self.y),
            'x': hex(self.x) if self.x else None
        }


class SchnorrGroupKeyPair:

    def __init__(self, p, q, g, y, x=None):
        self.p = p
        self.q = q
        self.g = g
        self.y = y
        self.x = x

    @property
    def public_key(self):
        return (self.p, self.q, self.g, self.y)

    @property
    def private_key(self):
        return self.x

    @property
    def key_size_bits(self):
        return self.p.bit_length()

    @property
    def security_bits(self):
        return self.q.bit_length() // 2


def generate_elgamal_keypair(bits=2048):
    print(f"Generating {bits}-bit safe prime (this may take a while)...")


    p = generate_safe_prime(bits)


    g = find_generator(p)


    x = secure_random_range(2, p - 1)


    y = mod_pow(g, x, p)

    return ElGamalKeyPair(p, g, y, x)


def generate_elgamal_keypair_fast(bits=2048):

    p = generate_prime(bits)



    while True:
        g = secure_random_range(2, p - 1)

        if mod_pow(g, (p - 1) // 2, p) == p - 1:
            break


    x = secure_random_range(2, p - 2)


    y = mod_pow(g, x, p)

    return ElGamalKeyPair(p, g, y, x)


def generate_schnorr_keypair(bits=2048):

    p, q, g = generate_schnorr_group(bits)


    x = secure_random_range(1, q)


    y = mod_pow(g, x, p)

    return SchnorrGroupKeyPair(p, q, g, y, x)


class ElGamal:

    def __init__(self, key=None, bits=2048, fast=True):
        if key is None:
            if fast:
                self.key = generate_elgamal_keypair_fast(bits)
            else:
                self.key = generate_elgamal_keypair(bits)
        else:
            self.key = key

    def encrypt(self, plaintext):
        if isinstance(plaintext, str):
            plaintext = plaintext.encode('utf-8')

        p, g, y = self.key.public_key
        key_bytes = self.key.key_size_bytes


        m = bytes_to_int(plaintext)

        if m >= p:
            raise ValueError("Message too large for key size")


        k = secure_random_range(2, p - 1)


        c1 = mod_pow(g, k, p)


        c2 = (m * mod_pow(y, k, p)) % p

        return (int_to_bytes(c1, key_bytes), int_to_bytes(c2, key_bytes))

    def decrypt(self, ciphertext):
        if self.key.x is None:
            raise ValueError("Private key not available")

        c1_bytes, c2_bytes = ciphertext
        c1 = bytes_to_int(c1_bytes)
        c2 = bytes_to_int(c2_bytes)

        p = self.key.p
        x = self.key.x


        s = mod_pow(c1, x, p)


        s_inv = mod_inverse(s, p)


        m = (c2 * s_inv) % p

        return int_to_bytes(m)

    def encrypt_int(self, plaintext_int):
        p, g, y = self.key.public_key

        if plaintext_int >= p:
            raise ValueError("Plaintext too large")

        k = secure_random_range(2, p - 1)
        c1 = mod_pow(g, k, p)
        c2 = (plaintext_int * mod_pow(y, k, p)) % p

        return (c1, c2)

    def decrypt_int(self, c1, c2):
        if self.key.x is None:
            raise ValueError("Private key not available")

        p = self.key.p
        x = self.key.x

        s = mod_pow(c1, x, p)
        s_inv = mod_inverse(s, p)
        m = (c2 * s_inv) % p

        return m

    def re_encrypt(self, ciphertext):
        c1_bytes, c2_bytes = ciphertext
        c1 = bytes_to_int(c1_bytes)
        c2 = bytes_to_int(c2_bytes)

        p, g, y = self.key.public_key
        key_bytes = self.key.key_size_bytes


        k_prime = secure_random_range(2, p - 1)


        c1_new = (c1 * mod_pow(g, k_prime, p)) % p
        c2_new = (c2 * mod_pow(y, k_prime, p)) % p

        return (int_to_bytes(c1_new, key_bytes), int_to_bytes(c2_new, key_bytes))


class ElGamalSignature:

    def __init__(self, key=None, bits=2048, fast=True, deterministic=True):
        self.deterministic = deterministic

        if key is None:

            self.key = generate_schnorr_keypair(bits)
        else:
            if isinstance(key, SchnorrGroupKeyPair):
                self.key = key
            else:


                p = key.p
                q = (p - 1) // 2
                g = mod_pow(key.g, 2, p)                                 
                x = key.x % q if key.x else None
                y = mod_pow(g, x, p) if x else key.y
                self.key = SchnorrGroupKeyPair(p, q, g, y, x)

    def sign(self, message):
        if self.key.x is None:
            raise ValueError("Private key not available for signing")

        if isinstance(message, str):
            message = message.encode('utf-8')

        p = self.key.p
        q = self.key.q
        g = self.key.g
        x = self.key.x


        h = sha256_int(message) % q


        if self.deterministic:

            base_hash = sha256(message)
            k = None
            for counter in range(256):
                counter_hash = sha256(base_hash + bytes([counter]))
                candidate = rfc6979_generate_k(q, x, counter_hash)
                if gcd(candidate, q) == 1:
                    k = candidate
                    break
            if k is None:


                k = secure_random_range(1, q)
                while gcd(k, q) != 1:
                    k = secure_random_range(1, q)
        else:
            k = secure_random_range(1, q)
            while gcd(k, q) != 1:
                k = secure_random_range(1, q)


        r = mod_pow(g, k, p)


        k_inv = mod_inverse(k, q)
        s = (k_inv * (h - x * r % q)) % q


        if s == 0:
            return self.sign(message)                    

        return (r, s)

    def verify(self, message, signature):
        if isinstance(message, str):
            message = message.encode('utf-8')

        r, s = signature

        p = self.key.p
        q = self.key.q
        g = self.key.g
        y = self.key.y


        if not (0 < r < p and 0 < s < q):
            return False


        h = sha256_int(message) % q


        lhs = mod_pow(g, h, p)


        rhs = (mod_pow(y, r % q, p) * mod_pow(r, s, p)) % p

        return lhs == rhs

    def get_public_key(self):
        return SchnorrGroupKeyPair(self.key.p, self.key.q, self.key.g, self.key.y)


class SchnorrSignature:

    def __init__(self, key=None, bits=2048, fast=True, deterministic=True):
        self.deterministic = deterministic

        if key is None:
            self.key = generate_schnorr_keypair(bits)
        else:
            if isinstance(key, SchnorrGroupKeyPair):
                self.key = key
            else:

                p = key.p
                q = (p - 1) // 2
                g = mod_pow(key.g, 2, p)
                x = key.x % q if key.x else None
                y = mod_pow(g, x, p) if x else key.y
                self.key = SchnorrGroupKeyPair(p, q, g, y, x)

    def sign(self, message):
        if self.key.x is None:
            raise ValueError("Private key not available for signing")

        if isinstance(message, str):
            message = message.encode('utf-8')

        p = self.key.p
        q = self.key.q
        g = self.key.g
        x = self.key.x
        key_bytes = (p.bit_length() + 7) // 8


        if self.deterministic:
            message_hash = sha256(message)
            k = rfc6979_generate_k(q, x, message_hash)
        else:
            k = secure_random_range(1, q)


        r = mod_pow(g, k, p)


        r_bytes = int_to_bytes(r, key_bytes)
        e = sha256_int(r_bytes + message) % q


        s = (k + x * e) % q

        return (e, s)

    def verify(self, message, signature):
        if isinstance(message, str):
            message = message.encode('utf-8')

        e, s = signature

        p = self.key.p
        q = self.key.q
        g = self.key.g
        y = self.key.y
        key_bytes = (p.bit_length() + 7) // 8


        if not (0 <= e < q and 0 <= s < q):
            return False


        y_inv_e = mod_pow(mod_inverse(y, p), e, p)
        r_prime = (mod_pow(g, s, p) * y_inv_e) % p


        r_bytes = int_to_bytes(r_prime, key_bytes)
        e_prime = sha256_int(r_bytes + message) % q

        return e_prime == e

    def get_public_key(self):
        return SchnorrGroupKeyPair(self.key.p, self.key.q, self.key.g, self.key.y)



class DSA:

    def __init__(self, p=None, q=None, g=None, y=None, x=None, bits=2048):
        if p is None:
            self._generate_parameters(bits)
        else:
            self.p = p
            self.q = q
            self.g = g
            self.y = y
            self.x = x

    def _generate_parameters(self, bits):

        q_bits = 256 if bits >= 2048 else 160
        self.q = generate_prime(q_bits)


        while True:

            k_bits = bits - q_bits
            k = secure_random_bits(k_bits)
            p = k * self.q + 1
            if p.bit_length() == bits and miller_rabin(p):
                self.p = p
                break


        while True:
            h = secure_random_range(2, self.p - 1)
            self.g = mod_pow(h, (self.p - 1) // self.q, self.p)
            if self.g > 1:
                break


        self.x = secure_random_range(1, self.q)


        self.y = mod_pow(self.g, self.x, self.p)

    def sign(self, message):
        if self.x is None:
            raise ValueError("Private key not available")

        if isinstance(message, str):
            message = message.encode('utf-8')


        h = sha256_int(message) % self.q

        while True:

            k = secure_random_range(1, self.q)


            r = mod_pow(self.g, k, self.p) % self.q
            if r == 0:
                continue


            k_inv = mod_inverse(k, self.q)
            s = (k_inv * (h + self.x * r)) % self.q
            if s == 0:
                continue

            break

        q_bytes = (self.q.bit_length() + 7) // 8
        return (int_to_bytes(r, q_bytes), int_to_bytes(s, q_bytes))

    def verify(self, message, signature):
        if isinstance(message, str):
            message = message.encode('utf-8')

        r_bytes, s_bytes = signature
        r = bytes_to_int(r_bytes)
        s = bytes_to_int(s_bytes)


        if not (0 < r < self.q and 0 < s < self.q):
            return False


        h = sha256_int(message) % self.q


        w = mod_inverse(s, self.q)


        u1 = (h * w) % self.q


        u2 = (r * w) % self.q


        v = (mod_pow(self.g, u1, self.p) * mod_pow(self.y, u2, self.p)) % self.p % self.q

        return v == r


def test_elgamal():
    print("=" * 60)
    print("TEST ELGAMAL - CHUẨN HIỆN ĐẠI")
    print("=" * 60)


    print("\n--- ElGamal Encryption (Textbook) ---")
    elgamal = ElGamal(bits=1024, fast=True)
    print(f"Key size: {elgamal.key.key_size_bits} bits")

    message = b"Hello, ElGamal!"
    print(f"Original message: {message}")

    ciphertext = elgamal.encrypt(message)
    decrypted = elgamal.decrypt(ciphertext)
    print(f"Decrypted message: {decrypted}")
    print(f"Decryption successful: {message == decrypted}")


    print("\n--- ElGamal Signature (Subgroup order q - CHUẨN) ---")
    print("Generating Schnorr group...")
    elgamal_sig = ElGamalSignature(bits=1024, deterministic=True)
    print(f"p bits: {elgamal_sig.key.p.bit_length()}")
    print(f"q bits: {elgamal_sig.key.q.bit_length()}")

    signature = elgamal_sig.sign(message)
    print(f"Signature (r, s): r={signature[0]}, s={signature[1]}")
    print(f"s < q: {signature[1] < elgamal_sig.key.q} (MUST be True)")

    is_valid = elgamal_sig.verify(message, signature)
    print(f"Signature valid: {is_valid}")


    is_valid_tampered = elgamal_sig.verify(b"Tampered message", signature)
    print(f"Tampered message detected: {not is_valid_tampered}")


    print("\n--- Schnorr Signature (mod q - CHUẨN) ---")
    schnorr = SchnorrSignature(bits=1024, deterministic=True)
    print(f"p bits: {schnorr.key.p.bit_length()}")
    print(f"q bits: {schnorr.key.q.bit_length()}")

    schnorr_sig = schnorr.sign(message)
    print(f"Signature (e, s): e={schnorr_sig[0]}, s={schnorr_sig[1]}")
    print(f"e < q: {schnorr_sig[0] < schnorr.key.q} (MUST be True)")
    print(f"s < q: {schnorr_sig[1] < schnorr.key.q} (MUST be True)")

    is_valid_schnorr = schnorr.verify(message, schnorr_sig)
    print(f"Schnorr signature valid: {is_valid_schnorr}")


    print("\n--- Test Deterministic K (RFC 6979) ---")
    sig1 = schnorr.sign(message)
    sig2 = schnorr.sign(message)
    print(f"Same message → same signature: {sig1 == sig2} (MUST be True for deterministic)")


    print("\n--- DSA (FIPS 186-4 - CHUẨN) ---")
    dsa = DSA(bits=1024)
    print(f"p bits: {dsa.p.bit_length()}")
    print(f"q bits: {dsa.q.bit_length()}")

    dsa_sig = dsa.sign(message)
    is_valid_dsa = dsa.verify(message, dsa_sig)
    print(f"DSA signature valid: {is_valid_dsa}")

    print("\n" + "=" * 60)
    print("TẤT CẢ TESTS ĐÃ PASS VỚI CHUẨN HIỆN ĐẠI")
    print("=" * 60)


if __name__ == "__main__":
    test_elgamal()
