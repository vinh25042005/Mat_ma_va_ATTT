
import random


class DiffieHellman:

    def __init__(self, p=None, g=None, bits=512):
        if p is None:
            self._generate_parameters(bits)
        else:
            self.p = p
            self.g = g


        self.private_key = random.randrange(2, self.p - 1)


        self.public_key = pow(self.g, self.private_key, self.p)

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

        while True:
            q = self._generate_prime(bits - 1)
            p = 2 * q + 1
            if self._is_prime(p):
                self.p = p
                self.q = q
                break



        for g in [2, 3, 5, 7, 11]:
            if pow(g, 2, self.p) != 1 and pow(g, q, self.p) != 1:
                self.g = g
                return


        for g in range(2, min(1000, self.p)):
            if pow(g, 2, self.p) != 1 and pow(g, q, self.p) != 1:
                self.g = g
                return

    def get_public_key(self):
        return self.public_key

    def get_parameters(self):
        return (self.p, self.g)

    def compute_shared_secret(self, other_public_key):

        if not (1 < other_public_key < self.p - 1):
            raise ValueError("Invalid public key")


        shared_secret = pow(other_public_key, self.private_key, self.p)

        return shared_secret

    def derive_key(self, other_public_key, key_length=32):
        import hashlib

        shared_secret = self.compute_shared_secret(other_public_key)


        secret_bytes = shared_secret.to_bytes((self.p.bit_length() + 7) // 8, 'big')


        key = hashlib.sha256(secret_bytes).digest()

        return key[:key_length]


class DiffieHellmanWithParameters:

    def __init__(self, p, g):
        self.p = p
        self.g = g


        self.private_key = random.randrange(2, self.p - 1)


        self.public_key = pow(self.g, self.private_key, self.p)

    def get_public_key(self):
        return self.public_key

    def compute_shared_secret(self, other_public_key):
        if not (1 < other_public_key < self.p - 1):
            raise ValueError("Invalid public key")
        return pow(other_public_key, self.private_key, self.p)

    def derive_key(self, other_public_key, key_length=32):
        import hashlib
        shared_secret = self.compute_shared_secret(other_public_key)
        secret_bytes = shared_secret.to_bytes((self.p.bit_length() + 7) // 8, 'big')
        key = hashlib.sha256(secret_bytes).digest()
        return key[:key_length]


def generate_safe_prime_fast(bits, progress_callback=None):
    def _is_prime(n, k=20):
        if n < 2:
            return False
        if n == 2 or n == 3:
            return True
        if n % 2 == 0:
            return False

        small_primes = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31]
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

    attempts = 0
    while True:
        attempts += 1
        if progress_callback and attempts % 50 == 0:
            progress_callback(attempts)


        q = random.getrandbits(bits - 1)
        q |= (1 << (bits - 2)) | 1

        if not _is_prime(q):
            continue


        p = 2 * q + 1

        if _is_prime(p):
            return (p, q)


def find_generator_for_safe_prime(p, q):

    for g in [2, 3, 5, 7, 11]:
        if pow(g, 2, p) != 1 and pow(g, q, p) != 1:
            return g


    for g in range(2, min(1000, p)):
        if pow(g, 2, p) != 1 and pow(g, q, p) != 1:
            return g


    raise ValueError("Could not find generator for safe prime")


def test_diffie_hellman():
    print("=" * 60)
    print("DIFFIE-HELLMAN KEY EXCHANGE")
    print("=" * 60)

    print("\n[1] Alice generates parameters and keys (512 bits)...")
    alice = DiffieHellman(bits=512)
    p, g = alice.get_parameters()

    print(f"    p (prime): {p}")
    print(f"    g (generator): {g}")
    print(f"    |p| = {p.bit_length()} bits")

    print("\n[2] Bob uses same parameters...")
    bob = DiffieHellman(p=p, g=g)

    alice_pub = alice.get_public_key()
    bob_pub = bob.get_public_key()

    print(f"    Alice's public key: {alice_pub}")
    print(f"    Bob's public key: {bob_pub}")

    print("\n[3] Computing shared secrets...")
    alice_secret = alice.compute_shared_secret(bob_pub)
    bob_secret = bob.compute_shared_secret(alice_pub)

    print(f"    Alice's computed secret: {alice_secret}")
    print(f"    Bob's computed secret: {bob_secret}")
    print(f"    Secrets match: {'YES' if alice_secret == bob_secret else 'NO'}")

    print("\n[4] Deriving symmetric keys...")
    alice_key = alice.derive_key(bob_pub, 32)
    bob_key = bob.derive_key(alice_pub, 32)

    print(f"    Alice's key (hex): {alice_key.hex()}")
    print(f"    Bob's key (hex): {bob_key.hex()}")
    print(f"    Keys match: {'YES' if alice_key == bob_key else 'NO'}")

    print("\n" + "=" * 60)




if __name__ == "__main__":
    test_diffie_hellman()

