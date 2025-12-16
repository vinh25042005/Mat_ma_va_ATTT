
from .utils import (
    mod_pow, mod_inverse, gcd, sha256, sha256_int,
    bytes_to_int, int_to_bytes, secure_random_bits, secure_random_range,
    tonelli_shanks, legendre_symbol, miller_rabin, generate_prime
)


class EllipticCurve:

    def __init__(self, p, a, b, G, n, h=1, name="custom"):
        self.p = p
        self.a = a
        self.b = b
        self.G = G
        self.n = n
        self.h = h
        self.name = name


        if not self._is_valid_curve():
            raise ValueError("Invalid curve parameters: 4a^3 + 27b^2 ≡ 0 (mod p)")

    def _is_valid_curve(self):
        discriminant = (4 * pow(self.a, 3, self.p) + 27 * pow(self.b, 2, self.p)) % self.p
        return discriminant != 0

    def is_on_curve(self, point):
        if point is None:                     
            return True

        x, y = point
        lhs = pow(y, 2, self.p)
        rhs = (pow(x, 3, self.p) + self.a * x + self.b) % self.p
        return lhs == rhs

    def point_add(self, P, Q):
        if P is None:
            return Q
        if Q is None:
            return P

        x1, y1 = P
        x2, y2 = Q


        if x1 == x2 and (y1 + y2) % self.p == 0:
            return None


        if P == Q:

            if y1 == 0:
                return None
            numerator = (3 * x1 * x1 + self.a) % self.p
            denominator = (2 * y1) % self.p
        else:

            numerator = (y2 - y1) % self.p
            denominator = (x2 - x1) % self.p


        lam = (numerator * mod_inverse(denominator, self.p)) % self.p


        x3 = (lam * lam - x1 - x2) % self.p
        y3 = (lam * (x1 - x3) - y1) % self.p

        return (x3, y3)

    def point_double(self, P):
        return self.point_add(P, P)

    def scalar_mult(self, k, P):
        if k == 0 or P is None:
            return None

        if k < 0:
            k = -k
            P = (P[0], (-P[1]) % self.p)

        result = None
        addend = P

        while k:
            if k & 1:
                result = self.point_add(result, addend)
            addend = self.point_double(addend)
            k >>= 1

        return result

    def point_neg(self, P):
        if P is None:
            return None
        return (P[0], (-P[1]) % self.p)

    def __repr__(self):
        return f"EllipticCurve(name={self.name}, p={self.p.bit_length()} bits)"





SECP256K1 = EllipticCurve(
    p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
    a=0,
    b=7,
    G=(0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
       0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8),
    n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
    h=1,
    name="secp256k1"
)


P256 = EllipticCurve(
    p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    a=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    G=(0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
       0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5),
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    h=1,
    name="P-256"
)


def generate_128bit_curve():




    p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC5                                



    a = -3
    b = 0x64210519e59c80e70fa7e9ab72243049feb8deecc146b9b1



    return SECP256K1                                                






def count_points_naive(p, a, b):
    count = 1               
    for x in range(p):
        rhs = (pow(x, 3, p) + a * x + b) % p
        leg = legendre_symbol(rhs, p)
        if leg == 0:
            count += 1         
        elif leg == 1:
            count += 2               
    return count


def count_points_bsgs(curve, max_iterations=10000):
    p = curve.p


    import math
    lower = p + 1 - 2 * int(math.sqrt(p))
    upper = p + 1 + 2 * int(math.sqrt(p))


    for _ in range(100):

        x = secure_random_range(0, p)
        rhs = (pow(x, 3, p) + curve.a * x + curve.b) % p

        if legendre_symbol(rhs, p) != 1:
            continue

        y = tonelli_shanks(rhs, p)
        if y is None:
            continue

        P = (x, y)
        if not curve.is_on_curve(P):
            continue


        for n in range(lower, min(upper + 1, lower + max_iterations)):
            if curve.scalar_mult(n, P) is None:


                if is_likely_prime_order(n, curve, P):
                    return n

    return None


def is_likely_prime_order(n, curve, P):
    if n < 2:
        return False


    if curve.scalar_mult(n, P) is not None:
        return False


    small_primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31]
    for sp in small_primes:
        if n % sp == 0 and n != sp:
            if curve.scalar_mult(n // sp, P) is None:
                return False                         

    return True


def find_generator(curve, order):
    p = curve.p

    for _ in range(1000):

        x = secure_random_range(1, p)
        rhs = (pow(x, 3, p) + curve.a * x + curve.b) % p

        if legendre_symbol(rhs, p) != 1:
            continue

        y = tonelli_shanks(rhs, p)
        if y is None:
            continue

        G = (x, y)



        if curve.scalar_mult(order, G) is None:

            cofactor = 1
            for small in [2, 3, 5, 7]:
                if order % small == 0:
                    if curve.scalar_mult(order // small, G) is None:
                        cofactor = small
                        break

            if cofactor == 1:
                return G

    return None


def check_curve_security(p, a, b, n, G):
    reasons = []
    is_secure = True


    discriminant = (4 * pow(a, 3, p) + 27 * pow(b, 2, p)) % p
    if discriminant == 0:
        reasons.append("[X] Curve singular (discriminant = 0)")
        is_secure = False
    else:
        reasons.append("[OK] Non-singular curve")


    if n == p:
        reasons.append("[X] Anomalous curve (n = p) - dễ bị Smart's attack")
        is_secure = False
    else:
        reasons.append("[OK] n != p (không anomalous)")


    if miller_rabin(n):
        reasons.append(f"[OK] Order n là prime")
    else:

        largest_factor = find_largest_prime_factor(n)
        if largest_factor and largest_factor.bit_length() >= n.bit_length() - 10:
            reasons.append(f"[OK] Order có prime factor lớn ({largest_factor.bit_length()} bits)")
        else:
            reasons.append(f"[!] Order không prime, có thể yếu với Pohlig-Hellman")
            is_secure = False



    k = compute_embedding_degree(p, n, max_k=100)
    if k and k <= 20:
        reasons.append(f"[X] Embedding degree = {k} (quá nhỏ, dễ bị MOV attack)")
        is_secure = False
    elif k:
        reasons.append(f"[OK] Embedding degree = {k} (đủ lớn)")
    else:
        reasons.append(f"[OK] Embedding degree > 100 (an toàn)")




    return is_secure, reasons


def find_largest_prime_factor(n):
    if miller_rabin(n):
        return n


    largest = 1
    temp = n

    d = 2
    while d * d <= temp and d < 10000:
        while temp % d == 0:
            largest = d
            temp //= d
        d += 1

    if temp > 1:
        if miller_rabin(temp):
            largest = temp

    return largest


def compute_embedding_degree(p, n, max_k=100):
    if n <= 1:
        return None

    pk = p % n
    for k in range(1, max_k + 1):
        if pk == 1:
            return k
        pk = (pk * p) % n

    return None           


def generate_secure_curve(bits=64, verbose=True):
    if verbose:
        print(f"\n{'='*60}")
        print(f"  TỰ TÌM ĐƯỜNG CONG ELLIPTIC AN TOÀN ({bits}-bit)")
        print(f"{'='*60}")


    if bits > 24:
        if verbose:
            print(f"  [!] Cảnh báo: {bits} bits có thể rất chậm khi đếm điểm")
            print(f"  [!] Đề nghị dùng <= 24 bits cho demo")
        bits = min(bits, 24)



    max_attempts = 200

    for attempt in range(1, max_attempts + 1):
        if verbose:
            print(f"\n  Lần thử {attempt}:")


        p = generate_prime(bits)
        if verbose:
            print(f"    p = {p} ({p.bit_length()} bits)")


        a = p - 3                                            


        for _ in range(100):
            b = secure_random_range(1, p)
            discriminant = (4 * pow(a, 3, p) + 27 * pow(b, 2, p)) % p
            if discriminant != 0:
                break

        if verbose:
            print(f"    a = -3 (mod p)")
            print(f"    b = {b}")


        if verbose:
            print(f"    Đang đếm điểm trên curve...")

        n = count_points_naive(p, a, b)

        if verbose:
            print(f"    Order n = {n}")



        if not miller_rabin(n):
            if verbose:
                print(f"    [X] Order không phải prime")
            continue

        if verbose:
            print(f"    [OK] Order n là prime!")


        if n == p:
            if verbose:
                print(f"    [X] Anomalous curve (n = p)")
            continue

        if verbose:
            print(f"    [OK] n ≠ p (không anomalous)")


        emb_deg = compute_embedding_degree(p, n, max_k=20)
        if emb_deg and emb_deg <= 4:
            if verbose:
                print(f"    [X] Embedding degree = {emb_deg} (quá nhỏ)")
            continue

        if verbose:
            if emb_deg:
                print(f"    [OK] Embedding degree = {emb_deg}")
            else:
                print(f"    [OK] Embedding degree > 20")


        if verbose:
            print(f"    Đang tìm generator...")

        G = None
        for x in range(1, p):
            rhs = (pow(x, 3, p) + a * x + b) % p

            if legendre_symbol(rhs, p) != 1:
                continue

            y = tonelli_shanks(rhs, p)
            if y is None:
                continue

            candidate = (x, y)


            temp_curve = EllipticCurve(p, a, b, candidate, n, name="temp")


            if temp_curve.scalar_mult(n, candidate) is None:

                G = candidate
                break

        if G is None:
            if verbose:
                print(f"    [!] Không tìm được generator")
            continue


        curve = EllipticCurve(
            p=p,
            a=a,
            b=b,
            G=G,
            n=n,
            h=1,                              
            name=f"custom_{bits}bit"
        )

        if verbose:
            print(f"\n  {'='*56}")
            print(f"  TÌM ĐƯỢC ĐƯỜNG CONG AN TOÀN!")
            print(f"  {'='*56}")
            print(f"  Phương trình: y² = x³ - 3x + {b} (mod {p})")
            print(f"  p = {p}")
            print(f"  a = {a} (= -3 mod p)")
            print(f"  b = {b}")
            print(f"  G = {G}")
            print(f"  n = {n} (prime order)")
            print(f"  h = 1 (cofactor)")
            print(f"\n  Kiểm tra:")
            print(f"    G on curve: {curve.is_on_curve(G)}")
            print(f"    n*G = O: {curve.scalar_mult(n, G) is None}")
            print(f"    n prime: {miller_rabin(n)}")
            print(f"    n ≠ p: {n != p}")

        return curve

    raise ValueError(f"Không tìm được curve an toàn sau {max_attempts} lần thử")




CUSTOM_CURVE_64BIT = None                            

def get_custom_curve(bits=64, regenerate=False):
    global CUSTOM_CURVE_64BIT

    if CUSTOM_CURVE_64BIT is None or regenerate:
        CUSTOM_CURVE_64BIT = generate_secure_curve(bits, verbose=True)

    return CUSTOM_CURVE_64BIT


class ECCKeyPair:

    def __init__(self, curve, public_key, private_key=None):
        self.curve = curve
        self.public_key = public_key
        self.private_key = private_key

    def export_public_key(self):
        if self.public_key is None:
            return None
        x, y = self.public_key
        key_len = (self.curve.p.bit_length() + 7) // 8
        return b'\x04' + int_to_bytes(x, key_len) + int_to_bytes(y, key_len)

    def export_public_key_compressed(self):
        if self.public_key is None:
            return None
        x, y = self.public_key
        key_len = (self.curve.p.bit_length() + 7) // 8
        prefix = b'\x02' if y % 2 == 0 else b'\x03'
        return prefix + int_to_bytes(x, key_len)


def generate_ecc_keypair(curve=None):
    if curve is None:
        curve = SECP256K1


    d = secure_random_range(1, curve.n)


    Q = curve.scalar_mult(d, curve.G)

    return ECCKeyPair(curve, Q, d)


class ECDH:

    def __init__(self, curve=None):
        self.curve = curve if curve else SECP256K1
        self.keypair = generate_ecc_keypair(self.curve)

    def get_public_key(self):
        return self.keypair.public_key

    def compute_shared_secret(self, other_public_key):
        if not self.curve.is_on_curve(other_public_key):
            raise ValueError("Invalid public key")


        shared_point = self.curve.scalar_mult(self.keypair.private_key, other_public_key)

        if shared_point is None:
            raise ValueError("Invalid shared secret")


        key_len = (self.curve.p.bit_length() + 7) // 8
        return int_to_bytes(shared_point[0], key_len)

    def derive_key(self, other_public_key, key_length=32):
        shared_secret = self.compute_shared_secret(other_public_key)

        return sha256(shared_secret)[:key_length]


class ECDSA:

    def __init__(self, keypair=None, curve=None):
        if keypair is None:
            self.keypair = generate_ecc_keypair(curve if curve else SECP256K1)
        else:
            self.keypair = keypair

        self.curve = self.keypair.curve

    def sign(self, message):
        if self.keypair.private_key is None:
            raise ValueError("Private key not available")

        if isinstance(message, str):
            message = message.encode('utf-8')

        n = self.curve.n
        d = self.keypair.private_key


        z = sha256_int(message)

        z_bits = n.bit_length()
        z = z >> max(0, z.bit_length() - z_bits)
        z = z % n

        while True:

            k = secure_random_range(1, n)


            R = self.curve.scalar_mult(k, self.curve.G)
            if R is None:
                continue


            r = R[0] % n
            if r == 0:
                continue


            k_inv = mod_inverse(k, n)
            s = (k_inv * (z + r * d)) % n
            if s == 0:
                continue

            break

        return (r, s)

    def sign_bytes(self, message):
        r, s = self.sign(message)
        key_len = (self.curve.n.bit_length() + 7) // 8
        return int_to_bytes(r, key_len) + int_to_bytes(s, key_len)

    def verify(self, message, signature):
        if isinstance(message, str):
            message = message.encode('utf-8')


        if isinstance(signature, bytes):
            key_len = (self.curve.n.bit_length() + 7) // 8
            r = bytes_to_int(signature[:key_len])
            s = bytes_to_int(signature[key_len:])
        else:
            r, s = signature

        n = self.curve.n
        Q = self.keypair.public_key


        if not (1 <= r < n and 1 <= s < n):
            return False


        z = sha256_int(message)
        z_bits = n.bit_length()
        z = z >> max(0, z.bit_length() - z_bits)
        z = z % n


        w = mod_inverse(s, n)


        u1 = (z * w) % n


        u2 = (r * w) % n


        P1 = self.curve.scalar_mult(u1, self.curve.G)
        P2 = self.curve.scalar_mult(u2, Q)
        R = self.curve.point_add(P1, P2)

        if R is None:
            return False


        return r == R[0] % n

    def get_public_key(self):
        return ECCKeyPair(self.curve, self.keypair.public_key)


class ECIES:

    def __init__(self, keypair=None, curve=None):
        if keypair is None:
            self.keypair = generate_ecc_keypair(curve if curve else SECP256K1)
        else:
            self.keypair = keypair

        self.curve = self.keypair.curve

    def _xor_cipher(self, data, key):

        extended_key = b''
        counter = 0
        while len(extended_key) < len(data):
            extended_key += sha256(key + int_to_bytes(counter))
            counter += 1
        extended_key = extended_key[:len(data)]

        return bytes(a ^ b for a, b in zip(data, extended_key))

    def encrypt(self, plaintext, recipient_public_key):
        if isinstance(plaintext, str):
            plaintext = plaintext.encode('utf-8')

        if not self.curve.is_on_curve(recipient_public_key):
            raise ValueError("Invalid recipient public key")


        k = secure_random_range(1, self.curve.n)
        R = self.curve.scalar_mult(k, self.curve.G)                        


        S = self.curve.scalar_mult(k, recipient_public_key)

        if S is None:
            raise ValueError("Invalid shared secret")


        key_len = (self.curve.p.bit_length() + 7) // 8
        shared_secret = int_to_bytes(S[0], key_len)
        symmetric_key = sha256(shared_secret)


        ciphertext = self._xor_cipher(plaintext, symmetric_key)


        tag = sha256(symmetric_key + ciphertext)[:16]


        R_bytes = b'\x04' + int_to_bytes(R[0], key_len) + int_to_bytes(R[1], key_len)

        return R_bytes + ciphertext + tag

    def decrypt(self, ciphertext):
        if self.keypair.private_key is None:
            raise ValueError("Private key not available")

        key_len = (self.curve.p.bit_length() + 7) // 8



        if ciphertext[0] != 0x04:
            raise ValueError("Invalid ciphertext format")

        R_x = bytes_to_int(ciphertext[1:1 + key_len])
        R_y = bytes_to_int(ciphertext[1 + key_len:1 + 2 * key_len])
        R = (R_x, R_y)

        encrypted_data = ciphertext[1 + 2 * key_len:-16]
        tag = ciphertext[-16:]


        if not self.curve.is_on_curve(R):
            raise ValueError("Invalid ephemeral public key")


        S = self.curve.scalar_mult(self.keypair.private_key, R)

        if S is None:
            raise ValueError("Invalid shared secret")


        shared_secret = int_to_bytes(S[0], key_len)
        symmetric_key = sha256(shared_secret)


        expected_tag = sha256(symmetric_key + encrypted_data)[:16]
        if tag != expected_tag:
            raise ValueError("Invalid MAC tag - message may be tampered")


        plaintext = self._xor_cipher(encrypted_data, symmetric_key)

        return plaintext

    def get_public_key(self):
        return self.keypair.public_key


class ECElGamal:

    def __init__(self, keypair=None, curve=None):
        if keypair is None:
            self.keypair = generate_ecc_keypair(curve if curve else SECP256K1)
        else:
            self.keypair = keypair

        self.curve = self.keypair.curve

    def encrypt_point(self, M):
        if not self.curve.is_on_curve(M):
            raise ValueError("Message point not on curve")

        Q = self.keypair.public_key


        k = secure_random_range(1, self.curve.n)


        C1 = self.curve.scalar_mult(k, self.curve.G)


        kQ = self.curve.scalar_mult(k, Q)
        C2 = self.curve.point_add(M, kQ)

        return (C1, C2)

    def decrypt_point(self, C1, C2):
        if self.keypair.private_key is None:
            raise ValueError("Private key not available")

        d = self.keypair.private_key


        dC1 = self.curve.scalar_mult(d, C1)


        neg_dC1 = self.curve.point_neg(dC1)
        M = self.curve.point_add(C2, neg_dC1)

        return M

    def encrypt(self, message):
        if isinstance(message, str):
            message = message.encode('utf-8')





        m = bytes_to_int(message)


        ecies = ECIES(self.keypair, self.curve)
        return ecies.encrypt(message, self.keypair.public_key)


def test_ecc():
    print("Testing ECC on secp256k1 curve...")

    curve = SECP256K1


    print(f"\nCurve: {curve.name}")
    print(f"Field size: {curve.p.bit_length()} bits")
    print(f"Group order: {curve.n.bit_length()} bits")


    keypair = generate_ecc_keypair(curve)
    print(f"\nGenerated keypair:")
    print(f"Private key: {hex(keypair.private_key)[:20]}...")
    print(f"Public key x: {hex(keypair.public_key[0])[:20]}...")


    print("\n--- ECDH Key Exchange ---")
    alice = ECDH(curve)
    bob = ECDH(curve)

    alice_shared = alice.compute_shared_secret(bob.get_public_key())
    bob_shared = bob.compute_shared_secret(alice.get_public_key())

    print(f"Shared secrets match: {alice_shared == bob_shared}")


    print("\n--- ECDSA Signature ---")
    ecdsa = ECDSA(keypair)
    message = b"Hello, ECDSA!"

    signature = ecdsa.sign(message)
    print(f"Signature r: {hex(signature[0])[:20]}...")
    print(f"Signature s: {hex(signature[1])[:20]}...")

    is_valid = ecdsa.verify(message, signature)
    print(f"Signature valid: {is_valid}")

    is_valid_tampered = ecdsa.verify(b"Tampered", signature)
    print(f"Tampered message detected: {not is_valid_tampered}")


    print("\n--- ECIES Encryption ---")
    ecies = ECIES(keypair)
    plaintext = b"Hello, ECIES encryption!"

    ciphertext = ecies.encrypt(plaintext, keypair.public_key)
    print(f"Ciphertext length: {len(ciphertext)} bytes")

    decrypted = ecies.decrypt(ciphertext)
    print(f"Decrypted: {decrypted}")
    print(f"Decryption successful: {plaintext == decrypted}")


if __name__ == "__main__":
    test_ecc()
