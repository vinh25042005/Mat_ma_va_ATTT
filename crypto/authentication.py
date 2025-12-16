
import hashlib
import hmac
import os
import random
import secrets





SCHNORR_PARAMS_RFC5114_1024_160 = {
    "p": int(
        "B10B8F96A080E01DDE92DE5EAE5D54EC52C99FBCFB06A3C69A6A9DCA52D23B61"
        "6073E28675A23D189838EF1E2EE652C013ECB4AEA906112324975C3CD49B83BF"
        "ACCBDD7D90C4BD7098488E9C219A73724EFFD6FAE5644738FAA31A4FF55BCCC0"
        "A151AF5F0DC8B4BD45BF37DF365C1A65E68CFDA76D4DA708DF1FB2BC2E4A4371",
        16,
    ),
    "q": int("F518AA8781A8DF278ABA4E7D64B7CB9D49462353", 16),
    "g": int(
        "A4D1CBD5C3FD34126765A442EFB99905F8104DD258AC507FD6406CFF14266D31"
        "266FEA1E5C41564B777E690F5504F213160217B4B01B886A5E91547F9E2749F4"
        "D7FBD7D3B9A92EE1909D0D2263F80A76A6A24C087A091F531DBF0A0169B6A28A"
        "D662A4D18E73AFA32D779D5918D08BC8858F4DCEF97C2A24855E6EEB22B3B2E5",
        16,
    ),
}


class SchnorrIdentification:

    def __init__(self, p=None, q=None, g=None, bits=512):
        if p is None:
            self._generate_parameters(bits)
        else:
            if q is None or g is None:
                raise ValueError("When providing p, you must also provide q and g")
            self.p = int(p)
            self.q = int(q)
            self.g = int(g)
            self._validate_parameters()

    def _validate_parameters(self):
        if self.p <= 2 or self.q <= 2:
            raise ValueError("Invalid group parameters")
        if self.q >= self.p:
            raise ValueError("Invalid group parameters: q must be < p")
        if not (2 <= self.g < self.p):
            raise ValueError("Invalid group parameters: g out of range")
        if (self.p - 1) % self.q != 0:
            raise ValueError("Invalid group parameters: q must divide (p-1)")

        if pow(self.g, self.q, self.p) != 1:
            raise ValueError("Invalid group parameters: g^q mod p must be 1")

    def _is_prime(self, n, k=20):
        if n < 2:
            return False
        if n == 2 or n == 3:
            return True
        if n % 2 == 0:
            return False


        small_primes = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47]
        for sp in small_primes:
            if n == sp:
                return True
            if n % sp == 0:
                return False


        r, d = 0, n - 1
        while d % 2 == 0:
            r += 1
            d //= 2


        for _ in range(k):
            a = random.randrange(2, n - 1)
            x = pow(a, d, n)

            if x == 1 or x == n - 1:
                continue

            for _ in range(r - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                return False

        return True

    def _generate_prime(self, bits):
        while True:
            n = random.getrandbits(bits)
            n |= (1 << (bits - 1)) | 1                                     
            if self._is_prime(n):
                return n

    def _generate_parameters(self, bits):

        q_bits = 160
        self.q = self._generate_prime(q_bits)


        k_bits = bits - q_bits
        if k_bits < 10:
            k_bits = 10

        while True:
            k = random.getrandbits(k_bits)
            k |= (1 << (k_bits - 1))                             
            if k % 2 == 0:
                k += 1

            p = k * self.q + 1

            if self._is_prime(p):
                self.p = p
                break



        exp = (self.p - 1) // self.q
        for h in range(2, 1000):
            g = pow(h, exp, self.p)
            if g > 1:
                self.g = g
                break

    def generate_keys(self):

        x = random.randrange(1, self.q)


        y = pow(self.g, x, self.p)

        return (y, x)

    def prover_commit(self):
        k = random.randrange(1, self.q)
        r = pow(self.g, k, self.p)
        return (r, k)

    def verifier_challenge(self):
        return random.randrange(1, min(2**128, self.q))

    def prover_response(self, k, private_key, challenge):
        s = (k + challenge * private_key) % self.q
        return s

    def verify(self, public_key, commitment, challenge, response):
        lhs = pow(self.g, response, self.p)
        rhs = (commitment * pow(public_key, challenge, self.p)) % self.p
        return lhs == rhs

    def interactive_protocol(self, private_key, public_key):

        r, k = self.prover_commit()


        c = self.verifier_challenge()


        s = self.prover_response(k, private_key, c)


        return self.verify(public_key, r, c, s)


class ChallengeResponseAuth:

    def __init__(self, shared_secret):
        self._key = self._normalize_secret(shared_secret)

    @staticmethod
    def _normalize_secret(shared_secret):
        if isinstance(shared_secret, bytes):
            return shared_secret
        if isinstance(shared_secret, int):
            length = max(1, (shared_secret.bit_length() + 7) // 8)
            return shared_secret.to_bytes(length, byteorder='big')
        if isinstance(shared_secret, str):
            return shared_secret.encode('utf-8')

        return bytes(shared_secret)

    def generate_challenge(self, num_bytes=32):
        return os.urandom(num_bytes)

    def create_response(self, challenge: bytes) -> bytes:
        return hmac.new(self._key, challenge, hashlib.sha256).digest()

    def verify_response(self, challenge: bytes, response: bytes) -> bool:
        expected = self.create_response(challenge)
        return hmac.compare_digest(expected, response)


class PasswordAuth:

    def __init__(self, password: str, salt: bytes = None, iterations: int = 100_000):
        if salt is None:
            salt = os.urandom(16)
        self.salt = salt
        self.iterations = int(iterations)
        self.password_hash = self.hash_password(password, salt=self.salt, iterations=self.iterations)

    @staticmethod
    def hash_password(password: str, salt: bytes, iterations: int = 100_000, dklen: int = 32) -> bytes:
        return hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, int(iterations), dklen=dklen)

    def verify(self, password_attempt: str) -> bool:
        candidate = self.hash_password(password_attempt, salt=self.salt, iterations=self.iterations)
        return hmac.compare_digest(candidate, self.password_hash)


class FiatShamirIdentification:

    def __init__(self, bits=1024):
        self.bits = bits
        self._generate_parameters(bits)

    @staticmethod
    def _is_prime(n, k=20):
        if n < 2:
            return False
        if n in (2, 3):
            return True
        if n % 2 == 0:
            return False


        small_primes = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
        for sp in small_primes:
            if n == sp:
                return True
            if n % sp == 0:
                return False


        r, d = 0, n - 1
        while d % 2 == 0:
            r += 1
            d //= 2

        for _ in range(k):
            a = secrets.randbelow(n - 3) + 2
            x = pow(a, d, n)
            if x in (1, n - 1):
                continue
            for _ in range(r - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                return False
        return True

    def _generate_blum_prime(self, bits):
        while True:
            n = secrets.randbits(bits)
            n |= (1 << (bits - 1)) | 1

            n |= 3
            if self._is_prime(n):
                return n

    def _generate_parameters(self, bits):
        half = max(256, bits // 2)
        while True:
            p = self._generate_blum_prime(half)
            q = self._generate_blum_prime(half)
            if p == q:
                continue
            n = p * q
            if n.bit_length() >= bits:
                self.p = p
                self.q = q
                self.n = n
                return

    @staticmethod
    def _gcd(a, b):
        while b:
            a, b = b, a % b
        return a

    def generate_keys(self):
        while True:
            s = secrets.randbelow(self.n - 3) + 2
            if self._gcd(s, self.n) == 1:
                break
        v = pow(s, 2, self.n)
        return (v, s)

    def prover_commit(self):
        while True:
            r = secrets.randbelow(self.n - 3) + 2
            if self._gcd(r, self.n) == 1:
                break
        x = pow(r, 2, self.n)
        return (x, r)

    def verifier_challenge(self):
        return secrets.randbelow(2)

    def prover_response(self, r, secret_s, e):
        return (r * pow(secret_s, e, self.n)) % self.n

    def verify(self, public_v, x, e, y):
        lhs = pow(y, 2, self.n)
        rhs = (x * pow(public_v, e, self.n)) % self.n
        return lhs == rhs

    def interactive_protocol(self, secret_s, public_v, rounds=10):
        for _ in range(int(rounds)):
            x, r = self.prover_commit()
            e = self.verifier_challenge()
            y = self.prover_response(r, secret_s, e)
            if not self.verify(public_v, x, e, y):
                return False
        return True


def test_schnorr():
    print("=" * 60)
    print("SCHNORR IDENTIFICATION (Zero-Knowledge Proof)")
    print("=" * 60)

    print("\n[1] Generating parameters (512 bits)...")
    schnorr = SchnorrIdentification(bits=512)

    print(f"    p = {schnorr.p}")
    print(f"    q = {schnorr.q}")
    print(f"    g = {schnorr.g}")

    print("\n[2] Generating keys...")
    pub, priv = schnorr.generate_keys()
    print(f"    Private key (x): {priv}")
    print(f"    Public key (y): {pub}")

    print("\n[3] Running protocol...")
    r, k = schnorr.prover_commit()
    c = schnorr.verifier_challenge()
    s = schnorr.prover_response(k, priv, c)
    valid = schnorr.verify(pub, r, c, s)

    print(f"    Commitment r: {r}")
    print(f"    Challenge c: {c}")
    print(f"    Response s: {s}")
    print(f"    Verification: {'VALID' if valid else 'INVALID'}")

    print("\n[4] Full protocol test...")
    success = schnorr.interactive_protocol(priv, pub)
    print(f"    Result: {'SUCCESS' if success else 'FAILED'}")

    print("\n" + "=" * 60)


if __name__ == "__main__":
    test_schnorr()
