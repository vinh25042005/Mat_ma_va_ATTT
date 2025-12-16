
from .utils import SHA512, bytes_to_int, int_to_bytes


class Ed25519:


    p = 2**255 - 19


    q = 2**252 + 27742317777372353535851937790883648493


    d = -121665 * pow(121666, -1, p) % p



    Bx = 15112221349535400772501151409588531511454012693041857206046113283949847762202
    By = 46316835694926478169428394003475163141307993866256225615783033603165251855960


    I = (0, 1, 1, 0)                        

    def __init__(self):
        self.B = self._to_extended((self.Bx, self.By))



    def _mod_inv(self, x):
        return pow(x, self.p - 2, self.p)

    def _recover_x(self, y, sign):

        y2 = y * y % self.p
        x2 = (y2 - 1) * self._mod_inv(self.d * y2 + 1) % self.p

        if x2 == 0:
            if sign:
                raise ValueError("Invalid point")
            return 0


        x = pow(x2, (self.p + 3) // 8, self.p)

        if (x * x - x2) % self.p != 0:
            x = x * pow(2, (self.p - 1) // 4, self.p) % self.p

        if (x * x - x2) % self.p != 0:
            raise ValueError("Invalid point - no square root")

        if (x & 1) != sign:
            x = self.p - x

        return x



    def _to_extended(self, point):
        x, y = point
        return (x % self.p, y % self.p, 1, (x * y) % self.p)

    def _to_affine(self, point):
        X, Y, Z, T = point
        z_inv = self._mod_inv(Z)
        return ((X * z_inv) % self.p, (Y * z_inv) % self.p)

    def _point_add(self, P, Q):
        X1, Y1, Z1, T1 = P
        X2, Y2, Z2, T2 = Q



        A = ((Y1 - X1) * (Y2 - X2)) % self.p
        B = ((Y1 + X1) * (Y2 + X2)) % self.p
        C = (T1 * (2 * self.d % self.p) * T2) % self.p
        D = (2 * Z1 * Z2) % self.p
        E = (B - A) % self.p
        F = (D - C) % self.p
        G = (D + C) % self.p
        H = (B + A) % self.p

        X3 = (E * F) % self.p
        Y3 = (G * H) % self.p
        Z3 = (F * G) % self.p
        T3 = (E * H) % self.p

        return (X3, Y3, Z3, T3)

    def _point_double(self, P):
        X1, Y1, Z1, T1 = P

        A = (X1 * X1) % self.p
        B = (Y1 * Y1) % self.p
        C = (2 * Z1 * Z1) % self.p
        D = (-A) % self.p                     
        E = ((X1 + Y1) * (X1 + Y1) - A - B) % self.p
        G = (D + B) % self.p
        F = (G - C) % self.p
        H = (D - B) % self.p

        X3 = (E * F) % self.p
        Y3 = (G * H) % self.p
        T3 = (E * H) % self.p
        Z3 = (F * G) % self.p

        return (X3, Y3, Z3, T3)

    def _scalar_mult(self, k, P):
        if k == 0:
            return self.I

        if k < 0:
            k = -k
            P = self._point_neg(P)

        result = self.I
        addend = P

        while k:
            if k & 1:
                result = self._point_add(result, addend)
            addend = self._point_double(addend)
            k >>= 1

        return result

    def _point_neg(self, P):
        X, Y, Z, T = P
        return ((-X) % self.p, Y, Z, (-T) % self.p)

    def _is_on_curve(self, point):
        x, y = self._to_affine(point) if len(point) == 4 else point


        x2 = x * x % self.p
        y2 = y * y % self.p

        lhs = (-x2 + y2) % self.p
        rhs = (1 + self.d * x2 * y2) % self.p

        return lhs == rhs

    def _is_identity(self, point):
        x, y = self._to_affine(point)
        return x == 0 and y == 1

    def _is_small_order(self, point):

        return self._is_identity(self._scalar_mult(8, point))



    def _encode_point(self, point):
        x, y = self._to_affine(point) if len(point) == 4 else point


        y_bytes = y.to_bytes(32, 'little')


        if x & 1:
            y_bytes = bytes(list(y_bytes[:-1]) + [y_bytes[-1] | 0x80])

        return y_bytes

    def _decode_point(self, encoded):
        if len(encoded) != 32:
            raise ValueError("Invalid point encoding")


        y_bytes = bytearray(encoded)
        sign = (y_bytes[-1] >> 7) & 1
        y_bytes[-1] &= 0x7F                  

        y = int.from_bytes(bytes(y_bytes), 'little')

        if y >= self.p:
            raise ValueError("Invalid point encoding")


        x = self._recover_x(y, sign)

        point = self._to_extended((x, y))

        if not self._is_on_curve(point):
            raise ValueError("Point not on curve")

        return point

    def _clamp_private_key(self, seed):
        h = SHA512().hash(seed)
        a = bytearray(h[:32])


        a[0] &= 0xF8                        
        a[31] &= 0x7F                     
        a[31] |= 0x40                          

        return bytes(a)



    def generate_keypair(self, seed=None):
        import os

        if seed is None:
            seed = os.urandom(32)

        if len(seed) != 32:
            raise ValueError("Seed must be 32 bytes")


        h = SHA512().hash(seed)


        a = bytearray(h[:32])
        a[0] &= 0xF8
        a[31] &= 0x7F
        a[31] |= 0x40


        scalar = int.from_bytes(bytes(a), 'little')


        A = self._scalar_mult(scalar, self.B)


        public_key = self._encode_point(A)

        return (seed, public_key)

    def get_public_key(self, private_key):
        if len(private_key) != 32:
            raise ValueError("Private key must be 32 bytes")

        _, public_key = self.generate_keypair(private_key)
        return public_key



    def sign(self, message, private_key):
        if isinstance(message, str):
            message = message.encode('utf-8')

        if len(private_key) != 32:
            raise ValueError("Private key must be 32 bytes")


        h = SHA512().hash(private_key)


        a = bytearray(h[:32])
        a[0] &= 0xF8
        a[31] &= 0x7F
        a[31] |= 0x40
        scalar = int.from_bytes(bytes(a), 'little')


        prefix = h[32:]


        A = self._scalar_mult(scalar, self.B)
        public_key = self._encode_point(A)


        r_hash = SHA512().hash(prefix + message)
        r = int.from_bytes(r_hash, 'little') % self.q


        R = self._scalar_mult(r, self.B)
        R_bytes = self._encode_point(R)


        k_hash = SHA512().hash(R_bytes + public_key + message)
        k = int.from_bytes(k_hash, 'little') % self.q


        S = (r + k * scalar) % self.q
        S_bytes = S.to_bytes(32, 'little')

        return R_bytes + S_bytes



    def verify(self, message, signature, public_key):
        if isinstance(message, str):
            message = message.encode('utf-8')

        if len(signature) != 64:
            raise ValueError("Signature must be 64 bytes")

        if len(public_key) != 32:
            raise ValueError("Public key must be 32 bytes")

        try:

            R_bytes = signature[:32]
            S_bytes = signature[32:]

            R = self._decode_point(R_bytes)
            S = int.from_bytes(S_bytes, 'little')

            if S >= self.q:
                return False


            A = self._decode_point(public_key)


            if self._is_small_order(A) or self._is_small_order(R):
                return False


            k_hash = SHA512().hash(R_bytes + public_key + message)
            k = int.from_bytes(k_hash, 'little') % self.q


            lhs = self._scalar_mult(S, self.B)
            kA = self._scalar_mult(k, A)
            rhs = self._point_add(R, kA)

            return self._to_affine(lhs) == self._to_affine(rhs)

        except Exception:
            return False


class Ed25519SignatureSystem:

    def __init__(self):
        self.ed25519 = Ed25519()
        self.private_key = None
        self.public_key = None

    def generate_keys(self, seed=None):
        self.private_key, self.public_key = self.ed25519.generate_keypair(seed)
        return (self.private_key, self.public_key)

    def load_private_key(self, private_key):
        if len(private_key) != 32:
            raise ValueError("Private key must be 32 bytes")

        self.private_key = private_key
        self.public_key = self.ed25519.get_public_key(private_key)

    def load_public_key(self, public_key):
        if len(public_key) != 32:
            raise ValueError("Public key must be 32 bytes")

        self.public_key = public_key

    def sign(self, message):
        if self.private_key is None:
            raise ValueError("No private key loaded")

        return self.ed25519.sign(message, self.private_key)

    def verify(self, message, signature, public_key=None):
        if public_key is None:
            public_key = self.public_key

        if public_key is None:
            raise ValueError("No public key available")

        return self.ed25519.verify(message, signature, public_key)

    def export_keys(self):
        result = {}

        if self.private_key:
            result['private_key'] = self.private_key.hex()

        if self.public_key:
            result['public_key'] = self.public_key.hex()

        return result

    def import_keys(self, private_key_hex=None, public_key_hex=None):
        if private_key_hex:
            self.load_private_key(bytes.fromhex(private_key_hex))
        elif public_key_hex:
            self.load_public_key(bytes.fromhex(public_key_hex))

    def sign_file(self, filepath):
        with open(filepath, 'rb') as f:
            content = f.read()

        return self.sign(content)

    def verify_file(self, filepath, signature, public_key=None):
        with open(filepath, 'rb') as f:
            content = f.read()

        return self.verify(content, signature, public_key)


def test_ed25519():
    print("=" * 60)
    print("Testing Ed25519 Digital Signature System")
    print("=" * 60)


    system = Ed25519SignatureSystem()


    print("\n--- Key Generation ---")
    private_key, public_key = system.generate_keys()
    print(f"Private key: {private_key.hex()[:32]}...")
    print(f"Public key:  {public_key.hex()}")


    print("\n--- Signing ---")
    message = b"Hello, Ed25519! This is a test message."
    signature = system.sign(message)
    print(f"Message: {message}")
    print(f"Signature: {signature.hex()[:64]}...")
    print(f"Signature length: {len(signature)} bytes")


    print("\n--- Verification ---")
    is_valid = system.verify(message, signature)
    print(f"Signature valid: {is_valid}")


    tampered_message = b"Hello, Ed25519! This is a TAMPERED message."
    is_valid_tampered = system.verify(tampered_message, signature)
    print(f"Tampered message rejected: {not is_valid_tampered}")


    tampered_sig = bytearray(signature)
    tampered_sig[0] ^= 0xFF
    is_valid_bad_sig = system.verify(message, bytes(tampered_sig))
    print(f"Tampered signature rejected: {not is_valid_bad_sig}")


    print("\n--- Key Export/Import ---")
    exported = system.export_keys()
    print(f"Exported private key: {exported['private_key'][:32]}...")
    print(f"Exported public key:  {exported['public_key']}")


    new_system = Ed25519SignatureSystem()
    new_system.import_keys(private_key_hex=exported['private_key'])


    new_signature = new_system.sign(message)
    is_valid_new = new_system.verify(message, new_signature)
    print(f"Signature with imported key valid: {is_valid_new}")


    print("\n--- Public Key Only Verification ---")
    verifier = Ed25519SignatureSystem()
    verifier.import_keys(public_key_hex=exported['public_key'])

    is_valid_pub_only = verifier.verify(message, signature)
    print(f"Verification with public key only: {is_valid_pub_only}")


    print("\n--- Deterministic Key Generation ---")
    seed = b"this is a 32 byte seed for key!"

    system1 = Ed25519SignatureSystem()
    priv1, pub1 = system1.generate_keys(seed)

    system2 = Ed25519SignatureSystem()
    priv2, pub2 = system2.generate_keys(seed)

    print(f"Same seed produces same keys: {priv1 == priv2 and pub1 == pub2}")


    print("\n--- Performance Test ---")
    import time

    iterations = 100


    start = time.time()
    for _ in range(iterations):
        system.sign(message)
    sign_time = (time.time() - start) / iterations * 1000
    print(f"Average signing time: {sign_time:.3f} ms")


    start = time.time()
    for _ in range(iterations):
        system.verify(message, signature)
    verify_time = (time.time() - start) / iterations * 1000
    print(f"Average verification time: {verify_time:.3f} ms")

    print("\n" + "=" * 60)
    print("Ed25519 tests completed!")
    print("=" * 60)



TEST_VECTORS = [
    {
        'secret_key': bytes.fromhex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60'),
        'public_key': bytes.fromhex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'),
        'message': b'',
        'signature': bytes.fromhex('e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b')
    },
    {
        'secret_key': bytes.fromhex('4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb'),
        'public_key': bytes.fromhex('3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c'),
        'message': bytes.fromhex('72'),
        'signature': bytes.fromhex('92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00')
    }
]


def test_vectors():
    print("\n--- RFC 8032 Test Vectors ---")

    ed = Ed25519()

    for i, vector in enumerate(TEST_VECTORS):

        pub = ed.get_public_key(vector['secret_key'])
        key_ok = pub == vector['public_key']


        sig = ed.sign(vector['message'], vector['secret_key'])
        sig_ok = sig == vector['signature']


        verify_ok = ed.verify(vector['message'], vector['signature'], vector['public_key'])

        print(f"Vector {i+1}: key={'[OK]' if key_ok else '[X]'}, sig={'[OK]' if sig_ok else '[X]'}, verify={'[OK]' if verify_ok else '[X]'}")


if __name__ == "__main__":
    test_ed25519()
    test_vectors()
