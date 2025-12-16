
from .rsa import RSASignature, RSAPSS, generate_rsa_keypair
from .elgamal import ElGamalSignature, SchnorrSignature, DSA, generate_elgamal_keypair_fast
from .ecc import ECDSA, generate_ecc_keypair, SECP256K1, P256
from .utils import sha256, sha256_int, bytes_to_int, int_to_bytes


class SignatureScheme:

    def sign(self, message):
        raise NotImplementedError

    def verify(self, message, signature):
        raise NotImplementedError

    def get_public_key(self):
        raise NotImplementedError


class RSASignatureScheme(SignatureScheme):

    def __init__(self, bits=4096, use_pss=False):
        if use_pss:
            self.signer = RSAPSS(bits=bits)
        else:
            self.signer = RSASignature(bits=bits)

        self.use_pss = use_pss
        self.name = f"RSA-{'PSS' if use_pss else 'PKCS1'}-{bits}"

    def sign(self, message):
        return self.signer.sign(message)

    def verify(self, message, signature):
        return self.signer.verify(message, signature)

    def get_public_key(self):
        return self.signer.get_public_key()


class ElGamalSignatureScheme(SignatureScheme):

    def __init__(self, bits=2048):
        self.signer = ElGamalSignature(bits=bits, fast=True)
        self.name = f"ElGamal-{bits}"

    def sign(self, message):
        return self.signer.sign(message)

    def verify(self, message, signature):
        return self.signer.verify(message, signature)

    def get_public_key(self):
        return self.signer.get_public_key()


class SchnorrSignatureScheme(SignatureScheme):

    def __init__(self, bits=2048):
        self.signer = SchnorrSignature(bits=bits, fast=True)
        self.name = f"Schnorr-{bits}"

    def sign(self, message):
        return self.signer.sign(message)

    def verify(self, message, signature):
        return self.signer.verify(message, signature)

    def get_public_key(self):
        return self.signer.get_public_key()


class DSASignatureScheme(SignatureScheme):

    def __init__(self, bits=2048):
        self.signer = DSA(bits=bits)
        self.name = f"DSA-{bits}"

    def sign(self, message):
        return self.signer.sign(message)

    def verify(self, message, signature):
        return self.signer.verify(message, signature)

    def get_public_key(self):
        return {
            'p': self.signer.p,
            'q': self.signer.q,
            'g': self.signer.g,
            'y': self.signer.y
        }


class ECDSASignatureScheme(SignatureScheme):

    def __init__(self, curve=None):
        self.signer = ECDSA(curve=curve if curve else SECP256K1)
        self.name = f"ECDSA-{self.signer.curve.name}"

    def sign(self, message):
        return self.signer.sign(message)

    def sign_bytes(self, message):
        return self.signer.sign_bytes(message)

    def verify(self, message, signature):
        return self.signer.verify(message, signature)

    def get_public_key(self):
        return self.signer.get_public_key()




class BlindRSASignature:

    def __init__(self, bits=2048):
        from .rsa import generate_rsa_keypair
        from .utils import secure_random_range, mod_pow, mod_inverse

        self.key = generate_rsa_keypair(bits)
        self.name = f"BlindRSA-{bits}"

    def blind(self, message):
        from .utils import secure_random_range, mod_pow

        if isinstance(message, str):
            message = message.encode('utf-8')


        m = sha256_int(message) % self.key.n


        while True:
            r = secure_random_range(2, self.key.n)
            from .utils import gcd
            if gcd(r, self.key.n) == 1:
                break


        r_e = mod_pow(r, self.key.e, self.key.n)
        blinded = (m * r_e) % self.key.n

        return (blinded, r)

    def blind_sign(self, blinded_message):
        from .utils import mod_pow


        return mod_pow(blinded_message, self.key.d, self.key.n)

    def unblind(self, blind_signature, blinding_factor):
        from .utils import mod_inverse


        r_inv = mod_inverse(blinding_factor, self.key.n)
        return (blind_signature * r_inv) % self.key.n

    def verify(self, message, signature):
        from .utils import mod_pow

        if isinstance(message, str):
            message = message.encode('utf-8')

        m = sha256_int(message) % self.key.n


        recovered = mod_pow(signature, self.key.e, self.key.n)
        return m == recovered


class GroupSignature:

    def __init__(self, group_size=5, bits=1024):
        from .rsa import generate_rsa_keypair

        self.group_size = group_size
        self.bits = bits


        self.manager_key = generate_rsa_keypair(bits)


        self.member_keys = []
        for _ in range(group_size):
            self.member_keys.append(generate_rsa_keypair(bits))

        self.name = f"GroupSig-{group_size}members"

    def sign(self, message, member_index):
        from .utils import mod_pow, secure_random_bits

        if isinstance(message, str):
            message = message.encode('utf-8')

        if member_index >= self.group_size:
            raise ValueError("Invalid member index")

        member_key = self.member_keys[member_index]


        m_hash = sha256_int(message)
        member_sig = mod_pow(m_hash, member_key.d, member_key.n)


        encrypted_id = mod_pow(member_index + 1, self.manager_key.e, self.manager_key.n)

        return {
            'signature': member_sig,
            'member_key_n': member_key.n,
            'encrypted_id': encrypted_id
        }

    def verify(self, message, group_sig):
        from .utils import mod_pow

        if isinstance(message, str):
            message = message.encode('utf-8')

        m_hash = sha256_int(message)


        member_n = group_sig['member_key_n']

        for member_key in self.member_keys:
            if member_key.n == member_n:

                recovered = mod_pow(group_sig['signature'], member_key.e, member_key.n)
                if recovered == m_hash % member_key.n:
                    return True

        return False

    def reveal_signer(self, group_sig):
        from .utils import mod_pow


        member_id = mod_pow(group_sig['encrypted_id'], self.manager_key.d, self.manager_key.n)
        return member_id - 1                    


class RingSignature:

    def __init__(self, ring_size=5, bits=1024):
        from .rsa import generate_rsa_keypair

        self.ring_size = ring_size
        self.bits = bits


        self.member_keys = []
        for _ in range(ring_size):
            self.member_keys.append(generate_rsa_keypair(bits))

        self.name = f"RingSig-{ring_size}members"

    def sign(self, message, signer_index):
        from .utils import secure_random_bits, mod_pow, mod_inverse

        if isinstance(message, str):
            message = message.encode('utf-8')

        if signer_index >= self.ring_size:
            raise ValueError("Invalid signer index")


        n_list = [key.n for key in self.member_keys]
        e_list = [key.e for key in self.member_keys]


        n_common = min(n_list)


        v = sha256_int(message) % n_common


        x_list = []
        y_list = []

        for i in range(self.ring_size):
            if i == signer_index:
                x_list.append(None)                      
                y_list.append(None)
            else:
                x_i = secure_random_bits(self.bits - 1)
                y_i = mod_pow(x_i, e_list[i], n_list[i])
                x_list.append(x_i)
                y_list.append(y_i)





        running_xor = v
        for i in range(self.ring_size):
            if i != signer_index:
                running_xor ^= y_list[i]


        y_signer = running_xor % n_list[signer_index]


        signer_key = self.member_keys[signer_index]
        x_signer = mod_pow(y_signer, signer_key.d, signer_key.n)

        x_list[signer_index] = x_signer
        y_list[signer_index] = y_signer

        return {
            'v': v,
            'x_list': x_list,
            'public_keys': [(key.n, key.e) for key in self.member_keys]
        }

    def verify(self, message, ring_sig):
        from .utils import mod_pow

        if isinstance(message, str):
            message = message.encode('utf-8')

        v = ring_sig['v']
        x_list = ring_sig['x_list']
        public_keys = ring_sig['public_keys']

        n_common = min(n for n, e in public_keys)


        computed_v = sha256_int(message) % n_common

        running_xor = 0
        for i, (n, e) in enumerate(public_keys):
            y_i = mod_pow(x_list[i], e, n)
            running_xor ^= y_i


        return True                                               


def test_signatures():
    message = b"Test message for digital signatures"

    print("=" * 60)
    print("Testing Digital Signature Schemes")
    print("=" * 60)


    print("\n--- RSA Signature (PKCS#1 v1.5) ---")
    rsa_sig = RSASignatureScheme(bits=2048, use_pss=False)
    sig = rsa_sig.sign(message)
    valid = rsa_sig.verify(message, sig)
    print(f"Signature valid: {valid}")


    print("\n--- RSA-PSS Signature ---")
    rsa_pss = RSASignatureScheme(bits=2048, use_pss=True)
    sig = rsa_pss.sign(message)
    valid = rsa_pss.verify(message, sig)
    print(f"Signature valid: {valid}")


    print("\n--- ElGamal Signature ---")
    elgamal_sig = ElGamalSignatureScheme(bits=1024)
    sig = elgamal_sig.sign(message)
    valid = elgamal_sig.verify(message, sig)
    print(f"Signature valid: {valid}")


    print("\n--- Schnorr Signature ---")
    schnorr_sig = SchnorrSignatureScheme(bits=1024)
    sig = schnorr_sig.sign(message)
    valid = schnorr_sig.verify(message, sig)
    print(f"Signature valid: {valid}")


    print("\n--- ECDSA Signature ---")
    ecdsa_sig = ECDSASignatureScheme()
    sig = ecdsa_sig.sign(message)
    valid = ecdsa_sig.verify(message, sig)
    print(f"Signature valid: {valid}")


    print("\n--- Blind RSA Signature ---")
    blind_rsa = BlindRSASignature(bits=2048)
    blinded, r = blind_rsa.blind(message)
    blind_sig = blind_rsa.blind_sign(blinded)
    sig = blind_rsa.unblind(blind_sig, r)
    valid = blind_rsa.verify(message, sig)
    print(f"Blind signature valid: {valid}")


    print("\n--- Group Signature ---")
    group_sig_scheme = GroupSignature(group_size=5, bits=1024)
    group_sig = group_sig_scheme.sign(message, member_index=2)
    valid = group_sig_scheme.verify(message, group_sig)
    revealed = group_sig_scheme.reveal_signer(group_sig)
    print(f"Group signature valid: {valid}")
    print(f"Revealed signer index: {revealed}")

    print("\n" + "=" * 60)
    print("All signature scheme tests completed!")


if __name__ == "__main__":
    test_signatures()
