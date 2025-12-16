
import os
import struct
import time


def bytes_to_int(b):
    return int.from_bytes(b, byteorder='big')


def int_to_bytes(n, length=None):
    if n == 0:
        if length:
            return b'\x00' * length
        return b'\x00'

    byte_length = (n.bit_length() + 7) // 8
    if length:
        byte_length = max(byte_length, length)
    return n.to_bytes(byte_length, byteorder='big')


def secure_random_bits(bits):
    byte_length = (bits + 7) // 8
    random_bytes = os.urandom(byte_length)
    n = bytes_to_int(random_bytes)

    n |= (1 << (bits - 1))

    n &= (1 << bits) - 1
    return n


def secure_random_range(low, high):
    if low >= high:
        raise ValueError("low must be less than high")

    range_size = high - low
    bits_needed = range_size.bit_length()

    while True:
        candidate = secure_random_bits(bits_needed)
        if candidate < range_size:
            return low + candidate


def gcd(a, b):
    while b:
        a, b = b, a % b
    return a


def lcm(a, b):
    return abs(a * b) // gcd(a, b)


def extended_gcd(a, b):
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1

    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
        old_t, t = t, old_t - quotient * t

    return old_r, old_s, old_t


def mod_inverse(a, m):
    g, x, _ = extended_gcd(a % m, m)
    if g != 1:
        raise ValueError(f"Modular inverse doesn't exist for {a} mod {m}")
    return x % m


def mod_pow(base, exp, mod):
    if mod == 1:
        return 0

    result = 1
    base = base % mod

    while exp > 0:
        if exp & 1:
            result = (result * base) % mod
        exp >>= 1
        base = (base * base) % mod

    return result


def jacobi_symbol(a, n):
    if n <= 0 or n % 2 == 0:
        raise ValueError("n must be positive odd integer")

    a = a % n
    result = 1

    while a != 0:
        while a % 2 == 0:
            a //= 2
            if n % 8 in [3, 5]:
                result = -result

        a, n = n, a
        if a % 4 == 3 and n % 4 == 3:
            result = -result
        a = a % n

    return result if n == 1 else 0


def is_perfect_power(n):
    if n <= 1:
        return True

    for b in range(2, n.bit_length() + 1):

        low, high = 2, n
        while low <= high:
            mid = (low + high) // 2
            power = mid ** b
            if power == n:
                return True
            elif power < n:
                low = mid + 1
            else:
                high = mid - 1

    return False


def integer_sqrt(n):
    if n < 0:
        raise ValueError("Square root of negative number")
    if n == 0:
        return 0

    x = n
    y = (x + 1) // 2
    while y < x:
        x = y
        y = (x + n // x) // 2
    return x


def integer_nth_root(n, k):
    if k < 1:
        raise ValueError("k must be positive")
    if n < 0 and k % 2 == 0:
        raise ValueError("Even root of negative number")

    if n == 0:
        return 0

    sign = 1
    if n < 0:
        sign = -1
        n = -n

    x = n
    while True:
        x_new = ((k - 1) * x + n // (x ** (k - 1))) // k
        if x_new >= x:
            return sign * x
        x = x_new



class SimpleHash:

    def __init__(self):

        self.h = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
        ]


        self.k = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
        ]

    def _rotr(self, x, n):
        return ((x >> n) | (x << (32 - n))) & 0xffffffff

    def _ch(self, x, y, z):
        return (x & y) ^ (~x & z)

    def _maj(self, x, y, z):
        return (x & y) ^ (x & z) ^ (y & z)

    def _sigma0(self, x):
        return self._rotr(x, 2) ^ self._rotr(x, 13) ^ self._rotr(x, 22)

    def _sigma1(self, x):
        return self._rotr(x, 6) ^ self._rotr(x, 11) ^ self._rotr(x, 25)

    def _gamma0(self, x):
        return self._rotr(x, 7) ^ self._rotr(x, 18) ^ (x >> 3)

    def _gamma1(self, x):
        return self._rotr(x, 17) ^ self._rotr(x, 19) ^ (x >> 10)

    def hash(self, message):
        if isinstance(message, str):
            message = message.encode('utf-8')


        msg_len = len(message)
        message += b'\x80'
        message += b'\x00' * ((56 - (msg_len + 1) % 64) % 64)
        message += struct.pack('>Q', msg_len * 8)


        h = list(self.h)

        for i in range(0, len(message), 64):
            block = message[i:i + 64]
            w = list(struct.unpack('>16I', block))


            for j in range(16, 64):
                w.append((self._gamma1(w[j-2]) + w[j-7] + self._gamma0(w[j-15]) + w[j-16]) & 0xffffffff)


            a, b, c, d, e, f, g, hh = h


            for j in range(64):
                t1 = (hh + self._sigma1(e) + self._ch(e, f, g) + self.k[j] + w[j]) & 0xffffffff
                t2 = (self._sigma0(a) + self._maj(a, b, c)) & 0xffffffff
                hh = g
                g = f
                f = e
                e = (d + t1) & 0xffffffff
                d = c
                c = b
                b = a
                a = (t1 + t2) & 0xffffffff


            h = [(h[i] + x) & 0xffffffff for i, x in enumerate([a, b, c, d, e, f, g, hh])]

        return struct.pack('>8I', *h)

    def hash_int(self, message):
        return bytes_to_int(self.hash(message))


def sha256(message):
    return SimpleHash().hash(message)


def sha256_int(message):
    return SimpleHash().hash_int(message)


def sha512(message):
    return SHA512().hash(message)


class SHA512:

    def __init__(self):
        self.h = [
            0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
            0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179
        ]

        self.k = [
            0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
            0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
            0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
            0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
            0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
            0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
            0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
            0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
            0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
            0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
            0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
            0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
            0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
            0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
            0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
            0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
            0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
            0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
            0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
            0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817
        ]

    def _rotr(self, x, n):
        return ((x >> n) | (x << (64 - n))) & 0xffffffffffffffff

    def _ch(self, x, y, z):
        return (x & y) ^ (~x & z)

    def _maj(self, x, y, z):
        return (x & y) ^ (x & z) ^ (y & z)

    def _sigma0(self, x):
        return self._rotr(x, 28) ^ self._rotr(x, 34) ^ self._rotr(x, 39)

    def _sigma1(self, x):
        return self._rotr(x, 14) ^ self._rotr(x, 18) ^ self._rotr(x, 41)

    def _gamma0(self, x):
        return self._rotr(x, 1) ^ self._rotr(x, 8) ^ (x >> 7)

    def _gamma1(self, x):
        return self._rotr(x, 19) ^ self._rotr(x, 61) ^ (x >> 6)

    def hash(self, message):
        if isinstance(message, str):
            message = message.encode('utf-8')

        msg_len = len(message)
        message += b'\x80'
        message += b'\x00' * ((112 - (msg_len + 1) % 128) % 128)
        message += struct.pack('>QQ', 0, msg_len * 8)

        h = list(self.h)

        for i in range(0, len(message), 128):
            block = message[i:i + 128]
            w = list(struct.unpack('>16Q', block))

            for j in range(16, 80):
                w.append((self._gamma1(w[j-2]) + w[j-7] + self._gamma0(w[j-15]) + w[j-16]) & 0xffffffffffffffff)

            a, b, c, d, e, f, g, hh = h

            for j in range(80):
                t1 = (hh + self._sigma1(e) + self._ch(e, f, g) + self.k[j] + w[j]) & 0xffffffffffffffff
                t2 = (self._sigma0(a) + self._maj(a, b, c)) & 0xffffffffffffffff
                hh = g
                g = f
                f = e
                e = (d + t1) & 0xffffffffffffffff
                d = c
                c = b
                b = a
                a = (t1 + t2) & 0xffffffffffffffff

            h = [(h[i] + x) & 0xffffffffffffffff for i, x in enumerate([a, b, c, d, e, f, g, hh])]

        return struct.pack('>8Q', *h)


def miller_rabin(n, k=20):
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False


    small_primes = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53]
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
        a = secure_random_range(2, n - 2)
        x = mod_pow(a, d, n)

        if x == 1 or x == n - 1:
            continue

        for _ in range(r - 1):
            x = mod_pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False

    return True



SMALL_PRIMES = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97]


def generate_prime(bits, primality_test=miller_rabin):
    while True:
        candidate = secure_random_bits(bits)

        candidate |= 1
        candidate |= (1 << (bits - 1))                         


        is_composite = False
        for sp in SMALL_PRIMES:
            if candidate != sp and candidate % sp == 0:
                is_composite = True
                break

        if is_composite:
            continue

        if primality_test(candidate):
            return candidate


def is_prime(n, test='miller_rabin'):
    if test == 'miller_rabin':
        return miller_rabin(n)
    elif test == 'aks':
        from .aks import aks_primality_test
        return aks_primality_test(n)
    else:
        return miller_rabin(n)


def chinese_remainder_theorem(remainders, moduli):
    if len(remainders) != len(moduli):
        raise ValueError("Length mismatch")

    M = 1
    for m in moduli:
        M *= m

    x = 0
    for r, m in zip(remainders, moduli):
        Mi = M // m
        yi = mod_inverse(Mi, m)
        x += r * Mi * yi

    return x % M


def legendre_symbol(a, p):
    return mod_pow(a, (p - 1) // 2, p)


def tonelli_shanks(n, p):
    if legendre_symbol(n, p) != 1:
        raise ValueError("n is not a quadratic residue mod p")


    q = p - 1
    s = 0
    while q % 2 == 0:
        q //= 2
        s += 1


    z = 2
    while legendre_symbol(z, p) != p - 1:
        z += 1

    m = s
    c = mod_pow(z, q, p)
    t = mod_pow(n, q, p)
    r = mod_pow(n, (q + 1) // 2, p)

    while True:
        if t == 0:
            return 0
        if t == 1:
            return r


        i = 1
        temp = mod_pow(t, 2, p)
        while temp != 1:
            temp = mod_pow(temp, 2, p)
            i += 1

        b = mod_pow(c, 1 << (m - i - 1), p)
        m = i
        c = mod_pow(b, 2, p)
        t = (t * c) % p
        r = (r * b) % p



def pkcs1_v15_pad(message, key_size_bytes):
    if isinstance(message, str):
        message = message.encode('utf-8')

    max_msg_len = key_size_bytes - 11
    if len(message) > max_msg_len:
        raise ValueError(f"Message too long: {len(message)} > {max_msg_len}")

    padding_len = key_size_bytes - len(message) - 3
    padding = b''
    while len(padding) < padding_len:
        rand_byte = os.urandom(1)
        if rand_byte != b'\x00':
            padding += rand_byte

    return b'\x00\x02' + padding + b'\x00' + message


def pkcs1_v15_unpad(padded):
    if padded[0:2] != b'\x00\x02':
        raise ValueError("Invalid padding")


    separator_index = padded.find(b'\x00', 2)
    if separator_index == -1:
        raise ValueError("Invalid padding")

    return padded[separator_index + 1:]



def mgf1(seed, length, hash_func=sha256):
    result = b''
    counter = 0
    while len(result) < length:
        c = struct.pack('>I', counter)
        result += hash_func(seed + c)
        counter += 1
    return result[:length]
