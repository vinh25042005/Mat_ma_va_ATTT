
import time
import os
import sys
import builtins
import contextlib
from datetime import datetime
import unicodedata


sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from crypto.utils import secure_random_range


def print_header(title):
    print("\n" + "=" * 70)
    print(f"  {title}")
    print("=" * 70)


def print_subheader(title):
    print(f"\n--- {title} ---")


def print_menu():
    print("\n" + "=" * 70)
    print("  ĐỒ ÁN CUỐI KỲ MẬT MÃ HỌC - MENU")
    print("  Tất cả thuật toán được triển khai từ đầu không dùng thư viện ngoài")
    print("=" * 70)
    print("""
    [1] Kiểm tra nguyên tố AKS (THUẦN TÚY - tất định)
    [2] Mã hóa + Chữ ký RSA
    [3] Mã hóa + Chữ ký ElGamal/Schnorr
    [4] ECC - Mật mã đường cong Elliptic + ECDSA
    [5] Giao thức trao đổi khóa
    [6] Xác thực / Chứng minh không tiết lộ thông tin
    [7] Giấu tin (Steganography)
    [8] Hệ thống chữ ký số Ed25519

    [0] Chạy TẤT CẢ demos (với cài đặt mặc định)
    [9] Chạy TẤT CẢ demos (BÁO CÁO: RSA 4096, ElGamal 2048, xuất log)
    [q] Thoát
    """)


class _Tee:
    def __init__(self, *streams):
        self._streams = streams

    def write(self, data):
        for s in self._streams:
            s.write(data)
            try:
                s.flush()
            except Exception:
                pass

    def flush(self):
        for s in self._streams:
            try:
                s.flush()
            except Exception:
                pass

    def isatty(self):
        for s in self._streams:
            if getattr(s, 'isatty', lambda: False)():
                return True
        return False


def get_bit_input(prompt, default, min_bits=8, max_bits=8192):
    try:
        user_input = input(f"  {prompt} (mặc định={default}, Enter để bỏ qua): ").strip()
        if not user_input:
            return default
        bits = int(user_input)
        if bits < min_bits:
            print(f"  [!] Toi thieu la {min_bits} bits, dung {min_bits}")
            return min_bits
        if bits > max_bits:
            print(f"  [!] Toi da la {max_bits} bits, dung {max_bits}")
            return max_bits
        return bits
    except ValueError:
        print(f"  [!] Nhap khong hop le, dung mac dinh: {default}")
        return default


def demo_aks():
    print_header("1. KIỂM TRA TÍNH NGUYÊN TỐ AKS (THUẦN TÚY TẤT ĐỌNH)")

    from crypto.aks import aks_primality_test, generate_prime_aks

    print("""
    [!] LUU Y QUAN TRONG:
    - Day la AKS CHUAN LY THUYET (khong dung Miller-Rabin)
    - KHONG gioi han so vong polynomial check
    - AKS rat CHAM cho so lon (> 40-50 bits co the mat hang gio)
    - Khuyen nghi: <= 16 bits cho demo nhanh, <= 32 bits cho demo cham
    """)


    print_subheader("Chọn số bit để sinh số nguyên tố")
    gen_bits = get_bit_input("Số bit cho sinh số nguyên tố", default=16, min_bits=8, max_bits=40)


    print_subheader("Kiểm tra các số nguyên tố nhỏ (tất định)")
    small_primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31]
    for p in small_primes:
        start = time.time()
        result = aks_primality_test(p)
        elapsed = time.time() - start
        status = "[PRIME] Nguyen to" if result else "[X] Khong nguyen to"
        print(f"  {p}: {status} [{elapsed*1000:.2f}ms]")


    print_subheader("Kiểm tra các hợp số nhỏ")
    composites = [4, 6, 8, 9, 10, 12, 15, 21, 25]
    for n in composites:
        result = aks_primality_test(n)
        status = "[X] SAI!" if result else "[OK] Xac dinh dung la hop so"
        print(f"  {n}: {status}")


    print_subheader("Kiểm tra số Carmichael (phải là hợp số)")
    carmichaels = [561, 1105, 1729]
    for n in carmichaels:
        start = time.time()
        result = aks_primality_test(n)
        elapsed = time.time() - start
        status = "[X] SAI!" if result else "[OK] Xac dinh dung"
        print(f"  {n}: {status} [{elapsed:.2f}s]")


    print_subheader("Kiểm tra chi tiết - hiển thị các bước thuật toán")
    print("\nKiểm tra 31 (nguyên tố):")
    aks_primality_test(31, verbose=True)


    print_subheader("Kiểm tra số nguyên tố cỡ trung bình (sẽ chậm)")
    test_prime = 1009                        
    print(f"\nKiểm tra {test_prime}:")
    start = time.time()
    result = aks_primality_test(test_prime, verbose=True)
    elapsed = time.time() - start
    print(f"\nKết quả: {'NGUYÊN TỐ' if result else 'HỢP SỐ'}")
    print(f"Thời gian: {elapsed:.2f} giây")


    print_subheader(f"Sinh so nguyen to {gen_bits}-bit voi AKS THUAN TUY")
    print(f"  Bat dau qua trinh sinh so nguyen to...")
    print()
    start = time.time()
    prime_gen = generate_prime_aks(bits=gen_bits, verbose=False, show_progress=True)
    gen_time = time.time() - start
    print()
    print(f"  KET QUA:")
    print(f"    So nguyen to duoc sinh: {prime_gen}")
    print(f"    Do dai bit: {prime_gen.bit_length()}")
    print(f"    Tong thoi gian: {gen_time:.2f} giay")


    print(f"\n  XAC MINH LAI KET QUA:")
    verify_start = time.time()
    verified = aks_primality_test(prime_gen)
    verify_time = time.time() - verify_start
    print(f"    Ket qua xac minh: {'[PRIME] NGUYEN TO' if verified else '[X] KHONG PHAI'}")
    print(f"    Thoi gian xac minh: {verify_time:.2f} giay")


def demo_rsa():
    print_header("2. MÃ HÓA + CHỮ KÝ RSA")

    from crypto.rsa import RSA, RSASignature, generate_rsa_keypair

    print("""
    Chọn số bit cho khóa RSA:
    - 512 bits: Nhanh nhưng không an toàn (chỉ demo)
    - 1024 bits: Nhanh, an toàn tối thiểu
    - 2048 bits: Tiêu chuẩn hiện tại
    - 4096 bits: An toàn cao (chậm hơn)
    """)

    bits = get_bit_input("Kích thước khóa RSA (bits)", default=2048, min_bits=512, max_bits=4096)

    print_subheader(f"Sinh cap khoa RSA {bits}-bit")

    start = time.time()
    key = generate_rsa_keypair(bits)
    gen_time = time.time() - start

    print(f"  Thoi gian sinh khoa: {gen_time:.2f} giay")
    print(f"\n  === CAC THAM SO KHOA RSA ===")
    print(f"  p (so nguyen to thu nhat):")
    print(f"    {key.p}")
    print(f"    Hex: {hex(key.p)}")
    print(f"    Do dai: {key.p.bit_length()} bits")
    print(f"\n  q (so nguyen to thu hai):")
    print(f"    {key.q}")
    print(f"    Hex: {hex(key.q)}")
    print(f"    Do dai: {key.q.bit_length()} bits")
    print(f"\n  n = p * q (modulus):")
    print(f"    {key.n}")
    print(f"    Hex: {hex(key.n)}")
    print(f"    Do dai: {key.n.bit_length()} bits")
    print(f"\n  e (so mu cong khai): {key.e}")
    print(f"\n  d (so mu bi mat):")
    print(f"    {key.d}")
    print(f"    Hex: {hex(key.d)}")
    print(f"    Do dai: {key.d.bit_length()} bits")
    print(f"\n  phi(n) = (p-1)*(q-1):")
    phi_n = (key.p - 1) * (key.q - 1)
    print(f"    {phi_n}")
    print(f"\n  Kiem tra: e * d mod phi(n) = {(key.e * key.d) % phi_n} (phai = 1)")


    print_subheader("Mã hóa/Giải mã")

    rsa = RSA(key)
    plaintext = b"Hello, RSA! This is a secret message for testing encryption."

    start = time.time()
    ciphertext = rsa.encrypt(plaintext)
    enc_time = time.time() - start

    start = time.time()
    decrypted = rsa.decrypt(ciphertext)
    dec_time = time.time() - start

    print(f"  Bản rõ: {plaintext[:50]}...")
    print(f"  Độ dài bản mã: {len(ciphertext)} bytes")
    print(f"  Giải mã: {decrypted[:50]}...")
    print(f"  Thoi gian ma hoa: {enc_time*1000:.2f} ms")
    print(f"  Thoi gian giai ma: {dec_time*1000:.2f} ms")
    print(f"  Khop: {'[OK]' if plaintext == decrypted else '[X]'}")


    print_subheader("Chu ky so RSA")

    sig_scheme = RSASignature(key)
    message = b"This message needs to be signed for authentication."

    print(f"\n  === QUA TRINH KY RSA ===")
    print(f"  Tin nhan: {message}")


    from crypto.utils import sha256
    msg_hash = sha256(message)
    print(f"  Hash(m) = SHA256(m):")
    print(f"    {msg_hash.hex()}")

    start = time.time()
    signature = sig_scheme.sign(message)
    sign_time = time.time() - start

    sig_int = int.from_bytes(signature, 'big')
    print(f"\n  Ky: s = Hash(m)^d mod n")
    print(f"    d (khoa bi mat): {key.d}")
    print(f"    n (modulus): {key.n}")
    print(f"  Chu ky s:")
    print(f"    {sig_int}")
    print(f"    Hex: {signature.hex()[:64]}...")
    print(f"    Do dai: {len(signature)} bytes")
    print(f"  Thoi gian ky: {sign_time*1000:.2f} ms")

    print(f"\n  === QUA TRINH XAC MINH RSA ===")
    print(f"  Xac minh: s^e mod n == Hash(m)?")
    print(f"    e (khoa cong khai): {key.e}")
    print(f"    n (modulus): {key.n}")

    start = time.time()
    is_valid = sig_scheme.verify(message, signature)
    verify_time = time.time() - start


    recovered = pow(sig_int, key.e, key.n)
    print(f"  s^e mod n:")
    print(f"    {recovered}")
    print(f"  Thoi gian xac minh: {verify_time*1000:.2f} ms")
    print(f"  Ket qua: {'[OK] HOP LE' if is_valid else '[X] KHONG HOP LE'}")


def demo_elgamal():
    print_header("3. MÃ HÓA + CHỮ KÝ ELGAMAL/SCHNORR")

    from crypto.elgamal import ElGamal, ElGamalSignature, SchnorrSignature

    print("""
    Chọn số bit cho ElGamal:
    - 512 bits: Nhanh (chỉ demo)
    - 1024 bits: Tiêu chuẩn tối thiểu
    - 2048 bits: An toàn cao
    """)

    bits = get_bit_input("Kích thước khóa ElGamal (bits)", default=1024, min_bits=512, max_bits=2048)

    print_subheader(f"Sinh cap khoa ElGamal {bits}-bit")

    start = time.time()
    elgamal = ElGamal(bits=bits, fast=True)
    gen_time = time.time() - start

    print(f"  Thoi gian sinh khoa: {gen_time:.2f} giay")
    print(f"\n  === CAC THAM SO KHOA ELGAMAL ===")
    print(f"  p (so nguyen to):")
    print(f"    {elgamal.key.p}")
    print(f"    Hex: {hex(elgamal.key.p)}")
    print(f"    Do dai: {elgamal.key.p.bit_length()} bits")
    print(f"\n  g (phan tu sinh): {elgamal.key.g}")
    print(f"\n  x (khoa bi mat):")
    print(f"    {elgamal.key.x}")
    print(f"    Hex: {hex(elgamal.key.x)}")
    print(f"    Do dai: {elgamal.key.x.bit_length()} bits")
    print(f"\n  y = g^x mod p (khoa cong khai):")
    print(f"    {elgamal.key.y}")
    print(f"    Hex: {hex(elgamal.key.y)}")
    print(f"    Do dai: {elgamal.key.y.bit_length()} bits")
    print(f"\n  Kiem tra: g^x mod p = y? {pow(elgamal.key.g, elgamal.key.x, elgamal.key.p) == elgamal.key.y}")


    print_subheader("Mã hóa/Giải mã")

    plaintext = b"Hello, ElGamal!"

    start = time.time()
    ciphertext = elgamal.encrypt(plaintext)
    enc_time = time.time() - start

    start = time.time()
    decrypted = elgamal.decrypt(ciphertext)
    dec_time = time.time() - start

    print(f"  Bản rõ: {plaintext}")
    print(f"  Độ dài C1: {len(ciphertext[0])} bytes")
    print(f"  Độ dài C2: {len(ciphertext[1])} bytes")
    print(f"  Giải mã: {decrypted}")
    print(f"  Thoi gian ma hoa: {enc_time*1000:.2f} ms")
    print(f"  Thoi gian giai ma: {dec_time*1000:.2f} ms")
    print(f"  Khop: {'[OK]' if plaintext == decrypted else '[X]'}")


    print_subheader("Chu ky ElGamal (Subgroup order q - CHUẨN HIỆN ĐẠI)")

    sig_scheme = ElGamalSignature(elgamal.key)
    message = b"Message to sign with ElGamal"

    print(f"\n  === THAM SO CHU KY ELGAMAL ===")
    print(f"  p (so nguyen to): {sig_scheme.key.p}")
    print(f"  p bits: {sig_scheme.key.p.bit_length()}")
    print(f"  q (bac cua subgroup): {sig_scheme.key.q}")
    print(f"  q bits: {sig_scheme.key.q.bit_length()}")
    print(f"  g (phan tu sinh): {sig_scheme.key.g}")
    print(f"  x (khoa bi mat): {sig_scheme.key.x}")
    print(f"  y = g^x mod p: {sig_scheme.key.y}")
    print(f"  Deterministic k (RFC 6979): {sig_scheme.deterministic}")

    print(f"\n  === QUA TRINH KY ELGAMAL ===")
    print(f"  Tin nhan: {message}")

    from crypto.utils import sha256_int
    h = sha256_int(message) % sig_scheme.key.q
    print(f"  H(m) mod q = {h}")

    start = time.time()
    signature = sig_scheme.sign(message)
    sign_time = time.time() - start

    r, s = signature
    print(f"\n  Tinh toan:")
    print(f"    k: (sinh boi RFC 6979)")
    print(f"    r = g^k mod p = {r}")
    print(f"    s = (H(m) - x*r) * k^(-1) mod q = {s}")
    print(f"\n  Chu ky (r, s):")
    print(f"    r: {r}")
    print(f"    s: {s}")
    print(f"    0 < r < p: {0 < r < sig_scheme.key.p}")
    print(f"    0 < s < q: {0 < s < sig_scheme.key.q}")
    print(f"  Thoi gian ky: {sign_time*1000:.2f} ms")

    print(f"\n  === QUA TRINH XAC MINH ELGAMAL ===")
    print(f"  Xac minh: g^H(m) ≡ y^r * r^s (mod p)?")

    start = time.time()
    is_valid = sig_scheme.verify(message, signature)
    verify_time = time.time() - start


    from crypto.utils import mod_pow
    lhs = mod_pow(sig_scheme.key.g, h, sig_scheme.key.p)
    rhs = (mod_pow(sig_scheme.key.y, r % sig_scheme.key.q, sig_scheme.key.p) * 
           mod_pow(r, s, sig_scheme.key.p)) % sig_scheme.key.p
    print(f"  Ve trai: g^H(m) mod p = {lhs}")
    print(f"  Ve phai: y^r * r^s mod p = {rhs}")
    print(f"  Thoi gian xac minh: {verify_time*1000:.2f} ms")
    print(f"  Ket qua: {'[OK] HOP LE' if is_valid else '[X] KHONG HOP LE'}")


    print_subheader("Chu ky Schnorr (mod q - CHUẨN HIỆN ĐẠI)")

    schnorr = SchnorrSignature(elgamal.key)

    print(f"\n  === THAM SO CHU KY SCHNORR ===")
    print(f"  p (so nguyen to): {schnorr.key.p}")
    print(f"  p bits: {schnorr.key.p.bit_length()}")
    print(f"  q (bac subgroup): {schnorr.key.q}")
    print(f"  q bits: {schnorr.key.q.bit_length()}")
    print(f"  g (phan tu sinh): {schnorr.key.g}")
    print(f"  x (khoa bi mat): {schnorr.key.x}")
    print(f"  y = g^x mod p: {schnorr.key.y}")
    print(f"  Deterministic k (RFC 6979): {schnorr.deterministic}")

    print(f"\n  === QUA TRINH KY SCHNORR ===")
    print(f"  Tin nhan: {message}")

    start = time.time()
    schnorr_sig = schnorr.sign(message)
    sign_time = time.time() - start

    e, s = schnorr_sig
    print(f"\n  Tinh toan:")
    print(f"    k: (sinh boi RFC 6979)")
    print(f"    r = g^k mod p")
    print(f"    e = H(r || m) mod q = {e}")
    print(f"    s = k + x*e mod q = {s}")
    print(f"\n  Chu ky (e, s):")
    print(f"    e: {e}")
    print(f"    s: {s}")
    print(f"    0 < e < q: {0 < e < schnorr.key.q}")
    print(f"    0 < s < q: {0 < s < schnorr.key.q}")
    print(f"  Thoi gian ky: {sign_time*1000:.2f} ms")

    print(f"\n  === QUA TRINH XAC MINH SCHNORR ===")
    print(f"  Xac minh: e == H(g^s * y^(-e) mod p || m)?")

    start = time.time()
    is_valid_schnorr = schnorr.verify(message, schnorr_sig)
    verify_time = time.time() - start


    r_v = (mod_pow(schnorr.key.g, s, schnorr.key.p) * 
           mod_pow(schnorr.key.y, schnorr.key.q - e, schnorr.key.p)) % schnorr.key.p
    print(f"  r' = g^s * y^(-e) mod p = {r_v}")
    print(f"  e' = H(r' || m) mod q")
    print(f"  Kiem tra: e == e'?")
    print(f"  Thoi gian xac minh: {verify_time*1000:.2f} ms")
    print(f"  Ket qua: {'[OK] HOP LE' if is_valid_schnorr else '[X] KHONG HOP LE'}")


def demo_ecc():
    print_header("4. ECC - MẬT MÃ ĐƯỜNG CONG ELLIPTIC + ECDSA")

    from crypto.ecc import (ECDH, ECDSA, ECIES, SECP256K1, P256, 
                            generate_ecc_keypair, generate_secure_curve)

    print("""
    Chọn đường cong elliptic:
    [1] secp256k1: Dùng trong Bitcoin (256 bits, ~128-bit bảo mật)
    [2] P-256: Tiêu chuẩn NIST (256 bits, ~128-bit bảo mật)
    [3] TỰ TÌM ĐƯỜNG CONG (thuật toán tìm curve an toàn)

    Lưu ý: Option 3 sẽ tự tìm đường cong mới với số bit tùy chọn.
    """)

    curve_choice = input("  Chọn curve [1/2/3] (mặc định=1): ").strip()

    if curve_choice == '2':
        curve = P256
        curve_name = "P-256 (NIST)"
    elif curve_choice == '3':

        print("\n  === CHẾ ĐỘ TỰ TÌM ĐƯỜNG CONG ===")
        print("  Chọn số bit cho prime p:")
        print("    - 24-32 bits: Rất nhanh (chỉ demo, không an toàn)")
        print("    - 48-64 bits: Nhanh (demo)")
        print("    - 128+ bits: Chậm hơn (an toàn hơn)")

        bits_input = input("  Số bit (mặc định=32): ").strip()
        bits = int(bits_input) if bits_input.isdigit() else 32
        bits = max(16, min(bits, 128))                        

        print(f"\n  Đang tìm đường cong {bits}-bit an toàn...")
        curve = generate_secure_curve(bits=bits, verbose=True)
        curve_name = f"Custom {bits}-bit (TỰ TÌM)"


        print(f"\n  Đường cong đã sẵn sàng!")
        print(f"\n  === DEMO VỚI CUSTOM CURVE ===")


        print_subheader("Test Scalar Multiplication")
        k = secure_random_range(1, curve.n)
        P = curve.scalar_mult(k, curve.G)
        print(f"  k = {k}")
        print(f"  k*G = {P}")
        print(f"  k*G trên curve: {curve.is_on_curve(P)}")


        print_subheader("ECDH Key Exchange")

        a = secure_random_range(1, curve.n)
        A = curve.scalar_mult(a, curve.G)

        b = secure_random_range(1, curve.n)
        B = curve.scalar_mult(b, curve.G)


        S_alice = curve.scalar_mult(a, B)
        S_bob = curve.scalar_mult(b, A)

        print(f"  Alice private: {a}")
        print(f"  Alice public:  {A}")
        print(f"  Bob private:   {b}")
        print(f"  Bob public:    {B}")
        print(f"  Shared (Alice): {S_alice}")
        print(f"  Shared (Bob):   {S_bob}")
        print(f"  Match: {'[OK]' if S_alice == S_bob else '[X]'}")

        return                                  
    else:
        curve = SECP256K1
        curve_name = "secp256k1"

    print(f"\n  Duong cong: {curve_name}")
    print(f"\n  === THAM SO DUONG CONG ELLIPTIC ===")
    print(f"  p (modulus truong):")
    print(f"    {curve.p}")
    print(f"    Hex: {hex(curve.p)}")
    print(f"    Do dai: {curve.p.bit_length()} bits")
    print(f"\n  a (he so a): {curve.a}")
    print(f"  b (he so b): {curve.b}")
    print(f"\n  G (diem co so):")
    print(f"    Gx: {curve.G[0]}")
    print(f"    Gy: {curve.G[1]}")
    print(f"\n  n (bac cua diem G):")
    print(f"    {curve.n}")
    print(f"    Hex: {hex(curve.n)}")
    print(f"\n  Phuong trinh: y^2 = x^3 + {curve.a}*x + {curve.b} (mod p)")


    print_subheader("Trao doi khoa ECDH")

    alice = ECDH(curve)
    bob = ECDH(curve)

    print(f"\n  === KHOA ALICE ===")
    print(f"  Khoa bi mat (d): {alice.keypair.private_key}")
    print(f"  Khoa cong khai (Q = d*G):")
    alice_pub = alice.get_public_key()
    print(f"    Qx: {alice_pub[0]}")
    print(f"    Qy: {alice_pub[1]}")

    print(f"\n  === KHOA BOB ===")
    print(f"  Khoa bi mat (d): {bob.keypair.private_key}")
    print(f"  Khoa cong khai (Q = d*G):")
    bob_pub = bob.get_public_key()
    print(f"    Qx: {bob_pub[0]}")
    print(f"    Qy: {bob_pub[1]}")

    start = time.time()
    alice_shared = alice.compute_shared_secret(bob.get_public_key())
    bob_shared = bob.compute_shared_secret(alice.get_public_key())
    elapsed = time.time() - start

    print(f"\n  Bi mat chung Alice: {alice_shared.hex()}")
    print(f"  Bi mat chung Bob:   {bob_shared.hex()}")
    print(f"  Thoi gian: {elapsed*1000:.2f} ms")
    print(f"  Khop: {'[OK]' if alice_shared == bob_shared else '[X]'}")


    print_subheader("Chu ky so ECDSA")

    ecdsa = ECDSA(curve=curve)
    message = b"Message for ECDSA signing"

    print(f"\n  === THAM SO ECDSA ===")
    print(f"  Curve: {curve.name}")
    print(f"  p (modulus truong): {curve.p}")
    print(f"  a: {curve.a}")
    print(f"  b: {curve.b}")
    print(f"  n (bac cua G): {curve.n}")
    print(f"  G (diem co so): ({curve.G[0]}, {curve.G[1]})")
    print(f"\n  === KHOA ECDSA ===")
    print(f"  Khoa bi mat (d): {ecdsa.keypair.private_key}")
    print(f"  Khoa cong khai Q = d*G:")
    print(f"    Qx: {ecdsa.keypair.public_key[0]}")
    print(f"    Qy: {ecdsa.keypair.public_key[1]}")

    print(f"\n  === QUA TRINH KY ECDSA ===")
    print(f"  Tin nhan: {message}")

    from crypto.utils import sha256_int
    z = sha256_int(message) % curve.n
    print(f"  z = H(m) mod n = {z}")

    start = time.time()
    signature = ecdsa.sign(message)
    sign_time = time.time() - start

    r, s = signature
    print(f"\n  Tinh toan:")
    print(f"    k: (sinh ngau nhien, 1 <= k < n)")
    print(f"    R = k*G, r = R.x mod n = {r}")
    print(f"    s = k^(-1) * (z + r*d) mod n = {s}")
    print(f"\n  Chu ky (r, s):")
    print(f"    r: {r}")
    print(f"    s: {s}")
    print(f"    0 < r < n: {0 < r < curve.n}")
    print(f"    0 < s < n: {0 < s < curve.n}")
    print(f"  Thoi gian ky: {sign_time*1000:.2f} ms")

    print(f"\n  === QUA TRINH XAC MINH ECDSA ===")
    print(f"  Xac minh:")
    print(f"    w = s^(-1) mod n")
    print(f"    u1 = z*w mod n, u2 = r*w mod n")
    print(f"    R' = u1*G + u2*Q")
    print(f"    Kiem tra: R'.x mod n == r?")

    start = time.time()
    is_valid = ecdsa.verify(message, signature)
    verify_time = time.time() - start


    from crypto.utils import mod_inverse
    w = mod_inverse(s, curve.n)
    u1 = (z * w) % curve.n
    u2 = (r * w) % curve.n
    print(f"\n  Gia tri tinh toan:")
    print(f"    w = s^(-1) mod n = {w}")
    print(f"    u1 = z*w mod n = {u1}")
    print(f"    u2 = r*w mod n = {u2}")
    print(f"  Thoi gian xac minh: {verify_time*1000:.2f} ms")
    print(f"  Ket qua: {'[OK] HOP LE' if is_valid else '[X] KHONG HOP LE'}")


    print_subheader("Ma hoa ECIES")

    ecies = ECIES(curve=curve)
    plaintext = b"Secret message encrypted with ECIES"

    print(f"\n  === KHOA ECIES ===")
    print(f"  Khoa bi mat (d): {ecies.keypair.private_key}")
    print(f"  Khoa cong khai (Q):")
    print(f"    Qx: {ecies.keypair.public_key[0]}")
    print(f"    Qy: {ecies.keypair.public_key[1]}")

    start = time.time()
    ciphertext = ecies.encrypt(plaintext, ecies.keypair.public_key)
    enc_time = time.time() - start

    start = time.time()
    decrypted = ecies.decrypt(ciphertext)
    dec_time = time.time() - start

    print(f"\n  Ban ro: {plaintext}")
    print(f"  Do dai ban ma: {len(ciphertext)} bytes")
    print(f"  Giai ma: {decrypted}")
    print(f"  Thoi gian ma hoa: {enc_time*1000:.2f} ms")
    print(f"  Thoi gian giai ma: {dec_time*1000:.2f} ms")
    print(f"  Khop: {'[OK]' if plaintext == decrypted else '[X]'}")


def demo_key_exchange():
    print_header("5. KEY EXCHANGE PROTOCOLS")

    from crypto.key_exchange import DiffieHellman, DiffieHellmanWithParameters, generate_safe_prime_fast

    print("""
    Chọn chế độ sinh tham số Diffie-Hellman:
    [1] Tự sinh Safe Prime (chậm hơn, nhưng sinh mới hoàn toàn)
    [2] Dùng tham số chuẩn RFC 3526 (nhanh, an toàn, có sẵn)
    """)

    mode = input("  Chọn chế độ (1=Tự sinh, 2=RFC 3526, mặc định=1): ").strip()
    use_rfc = (mode == '2')

    if use_rfc:
        print("""
    Số bit cho RFC 3526:
    - 1024 bits: Nhanh (chỉ demo, không an toàn)
    - 2048 bits: Tiêu chuẩn
    - 3072 bits: An toàn cao
    - 4096 bits: An toàn rất cao
        """)
        bits = get_bit_input("DH key size (bits)", default=2048, min_bits=1024, max_bits=4096)

        if bits <= 1024:
            bits = 1024
        elif bits <= 2048:
            bits = 2048
        elif bits <= 3072:
            bits = 3072
        else:
            bits = 4096
    else:
        print("""
    Số bit cho tự sinh Safe Prime:
    - 512 bits: Demo (nhanh ~1-3s)
    - 768 bits: Demo (5-15s)
    - 1024 bits: Tối thiểu (10-60s)

    Lưu ý: Thời gian sinh phụ thuộc vào may rủi khi tìm số nguyên tố!
        """)
        bits = get_bit_input("DH key size (bits)", default=512, min_bits=256, max_bits=1024)


    print_subheader(f"Diffie-Hellman Key Exchange ({bits} bits)")

    if use_rfc:

        from crypto.key_exchange import DH_MODP_GROUPS
        print(f"  Dang khoi tao DH {bits}-bit (RFC 3526 params)...")
        start = time.time()
        p = DH_MODP_GROUPS[bits]['p']
        g = DH_MODP_GROUPS[bits]['g']
        q = (p - 1) // 2                        
        alice = DiffieHellmanWithParameters(p, g)
        bob = DiffieHellmanWithParameters(p, g)
        gen_time = time.time() - start
        gen_note = "(RFC 3526 pre-computed)"
    else:
        print(f"  Dang sinh Safe Prime {bits}-bit (tu sinh)...")
        print(f"  Vui long cho, dang tim so nguyen to an toan...")

        def progress_cb(attempts):
            print(f"\r  Da thu {attempts} ung vien...", end='', flush=True)

        start = time.time()
        p, q = generate_safe_prime_fast(bits, progress_callback=progress_cb)
        prime_time = time.time() - start
        print(f"\n  Tim thay Safe Prime sau {prime_time:.2f}s!")

        from crypto.key_exchange import find_generator_for_safe_prime
        g = find_generator_for_safe_prime(p, q)

        alice = DiffieHellmanWithParameters(p, g)
        bob = DiffieHellmanWithParameters(p, g)
        gen_time = time.time() - start
        gen_note = "(tự sinh - newly generated)"

    alice_pub = alice.get_public_key()
    bob_pub = bob.get_public_key()

    start = time.time()
    alice_secret = alice.compute_shared_secret(bob_pub)
    bob_secret = bob.compute_shared_secret(alice_pub)
    exchange_time = time.time() - start

    print(f"  Thoi gian khoi tao: {gen_time*1000:.2f} ms {gen_note}")
    print(f"\n  === THAM SO DIFFIE-HELLMAN ===")
    if use_rfc:
        print(f"  Nguon: RFC 3526 MODP Group {bits}-bit")
    else:
        print(f"  Nguon: Tu sinh (Safe Prime p = 2q + 1)")
        print(f"  q (Sophie Germain prime):")
        print(f"    {str(q)}")
        print(f"    Do dai: {q.bit_length()} bits")
    print(f"  p (so nguyen to an toan):")
    print(f"    {str(p)}")
    print(f"    Do dai: {p.bit_length()} bits")
    print(f"  Kiem tra p = 2q + 1: {p == 2*q + 1}")
    print(f"\n  g (phan tu sinh): {g}")

    print(f"\n  === KHOA ALICE ===")
    print(f"  Khoa bi mat (a): {alice.private_key}")
    print(f"  Do dai: {alice.private_key.bit_length()} bits")
    print(f"  Khoa cong khai (A = g^a mod p):")
    print(f"    {str(alice_pub)[:80]}...")

    print(f"\n  === KHOA BOB ===")
    print(f"  Khoa bi mat (b): {bob.private_key}")
    print(f"  Do dai: {bob.private_key.bit_length()} bits")
    print(f"  Khoa cong khai (B = g^b mod p):")
    print(f"    {str(bob_pub)[:80]}...")

    print(f"\n  === BI MAT CHUNG ===")
    print(f"  Cong thuc:")
    print(f"    Alice: K = B^a mod p")
    print(f"    Bob:   K = A^b mod p")
    print(f"  Ket qua: {str(alice_secret)[:60]}...")
    print(f"  Thoi gian trao doi: {exchange_time*1000:.2f} ms")
    print(f"  Bi mat khop: {'[OK]' if alice_secret == bob_secret else '[X]'}")


    alice_key = alice.derive_key(bob_pub)
    bob_key = bob.derive_key(alice_pub, 32)
    print(f"\n  === DAN XUAT KHOA DOI XUNG ===")
    print(f"  KDF: SHA256(shared_secret)[:32]")
    print(f"  Khoa dan xuat (32 bytes): {alice_key.hex()}")
    print(f"  Khoa khop: {'[OK]' if alice_key == bob_key else '[X]'}")

    print(f"\n  === UNG DUNG ===")
    print(f"  Khoa doi xung nay co the dung de ma hoa thong tin cho:")
    print(f"    - RSA: Ma hoa khoa phien (session key)")
    print(f"    - ElGamal: Ma hoa du lieu")
    print(f"    - ECC: Ma hoa tin nhan")
    print(f"  Diffie-Hellman la giao thuc trao doi khoa doc lap voi so do chu ky!")


def demo_authentication():
    print_header("6. SƠ ĐỒ XÁC THỰC (ZKP)")

    from crypto.authentication import (
        ChallengeResponseAuth, PasswordAuth,
        SchnorrIdentification, FiatShamirIdentification
    )

    print("""
    Chọn số bit cho các giao thức ZKP:
    - 512 bits: Nhanh (chỉ demo)
    - 1024 bits: Tiêu chuẩn
    - 2048 bits: An toàn cao
    """)

    bits = get_bit_input("Kích thước khóa ZKP (bits)", default=1024, min_bits=512, max_bits=2048)


    print_subheader("Xác thực Challenge-Response")

    from crypto.utils import secure_random_bits
    shared_secret = secure_random_bits(256)
    server = ChallengeResponseAuth(shared_secret)
    client = ChallengeResponseAuth(shared_secret)

    challenge = server.generate_challenge()
    response = client.create_response(challenge)
    is_valid = server.verify_response(challenge, response)

    print(f"  Bi mat chung: 256 bits")
    print(f"  Thu thach duoc phat va phan hoi duoc xac minh: {'[OK]' if is_valid else '[X]'}")


    print_subheader("Chung minh khong tiet lo Schnorr - THAM SO SINH SAN (1024/160)")


    from crypto.authentication import SCHNORR_PARAMS_RFC5114_1024_160
    print("  [NOTE] Tham số được sinh sẵn để tránh chi phí khởi tạo lớn")
    print("  Nguon tham so: RFC 5114 - 1024-bit MODP group (q 160-bit)")
    print(f"  Dang nap tham so Schnorr...")
    start = time.time()
    schnorr = SchnorrIdentification(
        p=SCHNORR_PARAMS_RFC5114_1024_160['p'],
        q=SCHNORR_PARAMS_RFC5114_1024_160['q'],
        g=SCHNORR_PARAMS_RFC5114_1024_160['g'],
    )
    pub, priv = schnorr.generate_keys()
    gen_time = time.time() - start

    print(f"  Thoi gian tao khoa: {gen_time:.2f} giay")
    print(f"\n  === THAM SO SCHNORR ===")
    print(f"  p (so nguyen to):")
    print(f"    {str(schnorr.p)[:80]}...")
    print(f"    Do dai: {schnorr.p.bit_length()} bits")
    print(f"\n  q (bac cua nhom con):")
    print(f"    {schnorr.q}")
    print(f"    Do dai: {schnorr.q.bit_length()} bits")
    print(f"\n  g (phan tu sinh): {str(schnorr.g)[:80]}...")
    print(f"\n  Kiem tra q | (p-1): {(schnorr.p - 1) % schnorr.q == 0}")
    print(f"  Kiem tra g^q mod p = 1: {pow(schnorr.g, schnorr.q, schnorr.p) == 1}")
    print(f"\n  === KHOA SCHNORR ===")
    print(f"  Khoa bi mat (x): {priv}")
    print(f"  Khoa cong khai (y = g^x mod p): {pub}")


    start = time.time()
    success = schnorr.interactive_protocol(priv, pub)
    protocol_time = time.time() - start

    print(f"\n  Thoi gian thuc hien giao thuc: {protocol_time*1000:.2f} ms")
    print(f"  Nguoi chung minh da chung minh biet bi mat ma khong tiet lo: {'[OK]' if success else '[X]'}")


    print_subheader(f"Chung minh khong tiet lo Fiat-Shamir - {bits} bits")

    rounds = 10
    rounds_input = input(f"  So vong (mac dinh={rounds}): ").strip()
    if rounds_input.isdigit():
        rounds = int(rounds_input)

    print(f"  Dang tao tham so Fiat-Shamir...")
    start = time.time()
    fs = FiatShamirIdentification(bits=bits)
    v, s = fs.generate_keys()
    gen_time = time.time() - start

    print(f"  Thoi gian tao khoa: {gen_time:.2f} giay")
    print(f"\n  === THAM SO FIAT-SHAMIR ===")
    print(f"  n = p * q (modulus):")
    print(f"    {fs.n}")
    print(f"    Do dai: {fs.n.bit_length()} bits")
    print(f"\n  === KHOA FIAT-SHAMIR ===")
    print(f"  Khoa bi mat (s): {s}")
    print(f"  Khoa cong khai (v = s^2 mod n): {v}")
    print(f"  Kiem tra: s^2 mod n = {pow(s, 2, fs.n)} = v? {pow(s, 2, fs.n) == v}")

    start = time.time()
    success = fs.interactive_protocol(s, v, rounds=rounds)
    protocol_time = time.time() - start

    print(f"\n  Thoi gian thuc hien giao thuc: {protocol_time*1000:.2f} ms")
    print(f"  {rounds} vong xac minh ZKP: {'[OK]' if success else '[X]'}")
    print(f"  Do chac chan: xac suat gian lan = 2^(-{rounds}) ~ {2**(-rounds):.6f}")


def demo_steganography():
    print_header("7. GIẤU TIN (STEGANOGRAPHY)")

    from crypto.steganography import LSBSteganography, create_test_bmp
    import tempfile

    print("""
    Giấu tin - Demo 1 phương pháp duy nhất:
    - Ảnh: LSB (Bit ít quan trọng nhất) trong ảnh BMP
    """)


    secret_input = input("  Nhập tin nhắn bí mật (mặc định='Tin nhan bi mat!'): ").strip()
    secret = secret_input.encode() if secret_input else b"Tin nhan bi mat!"

    print_subheader("Giau tin trong anh (LSB)")


    print("  Chọn kích thước ảnh test:")
    img_size = get_bit_input("Kích thước ảnh (pixels, vd: 100 cho 100x100)", default=100, min_bits=10, max_bits=1000)

    test_dir = tempfile.gettempdir()
    cover_path = os.path.join(test_dir, "cover_demo.bmp")
    stego_path = os.path.join(test_dir, "stego_demo.bmp")

    create_test_bmp(cover_path, img_size, img_size)

    img_stego = LSBSteganography()
    capacity = img_stego.calculate_capacity(cover_path)


    if len(secret) > capacity:
        print(f"  [!] Tin nhan qua lon ({len(secret)} bytes > {capacity} bytes dung luong)")
        print(f"  Cat tin nhan cho vua...")
        secret_img = secret[:capacity]
    else:
        secret_img = secret

    img_stego.hide(cover_path, secret_img, stego_path)
    extracted_img = img_stego.extract(stego_path)

    print(f"  Kích thước ảnh: {img_size}x{img_size} pixels")
    print(f"  Dung lượng ảnh: {capacity} bytes")
    print(f"  Da giau: {secret_img}")
    print(f"  Trich xuat: {extracted_img}")
    print(f"  Khop: {'[OK]' if extracted_img == secret_img else '[X]'}")


    try:
        os.remove(cover_path)
        os.remove(stego_path)
    except:
        pass


def demo_ed25519():
    print_header("8. HỆ THỐNG CHỮ KÝ SỐ ED25519")

    from crypto.ed25519 import Ed25519SignatureSystem

    print("""
    Ed25519 là hệ thống chữ ký số cố định:
    - Khóa bí mật: 256 bits (32 bytes)
    - Khóa công khai: 256 bits (32 bytes)
    - Chữ ký: 512 bits (64 bytes)
    - Mức bảo mật: ~128 bits

    Lưu ý: Ed25519 không có tùy chọn kích thước bit như RSA.
    Đây là thiết kế cố định theo RFC 8032.
    """)


    system = Ed25519SignatureSystem()


    print_subheader("Sinh khóa")


    seed_input = input("  Nhập seed (32 bytes, Enter để ngẫu nhiên): ").strip()
    if seed_input and len(seed_input) >= 32:
        seed = seed_input[:32].encode()
    else:
        seed = None

    start = time.time()
    private_key, public_key = system.generate_keys(seed)
    gen_time = time.time() - start

    print(f"\n  === CAC THAM SO KHOA ED25519 ===")
    print(f"  Khoa bi mat (32 bytes):")
    print(f"    Hex: {private_key.hex()}")
    print(f"    Bytes: {list(private_key)}")
    print(f"    Do dai: {len(private_key) * 8} bits")
    print(f"\n  Khoa cong khai (32 bytes):")
    print(f"    Hex: {public_key.hex()}")
    print(f"    Bytes: {list(public_key)}")
    print(f"    Do dai: {len(public_key) * 8} bits")
    print(f"\n  Thoi gian sinh khoa: {gen_time*1000:.2f} ms")


    print_subheader("Ký Ed25519")

    msg_input = input("  Nhập tin nhắn để ký (Enter cho mặc định): ").strip()
    message = msg_input.encode() if msg_input else b"Ed25519 la he thong chu ky so toc do cao, bao mat cao."

    print(f"\n  === QUA TRINH KY ED25519 ===")
    print(f"  Tin nhan: {message}")
    print(f"  Do dai tin nhan: {len(message)} bytes")


    from crypto.utils import sha512
    prefix_hash = sha512(private_key)
    print(f"\n  Tinh toan noi bo:")
    print(f"    h = SHA512(private_key)")
    print(f"    h[:32] -> scalar s (sau khi clamp)")
    print(f"    h[32:] -> prefix r_seed")
    print(f"    r = SHA512(prefix || message) mod L")
    print(f"    R = r * B (diem tren duong cong)")
    print(f"    k = SHA512(R || public_key || message) mod L")
    print(f"    S = r + k * s mod L")

    start = time.time()
    signature = system.sign(message)
    sign_time = time.time() - start

    print(f"\n  Chu ky (R, S) - 64 bytes:")
    r_bytes = signature[:32]
    s_bytes = signature[32:]
    print(f"    R (32 bytes): {r_bytes.hex()}")
    print(f"    S (32 bytes): {s_bytes.hex()}")
    print(f"    Full signature: {signature.hex()}")
    print(f"  Thoi gian ky: {sign_time*1000:.2f} ms")


    print_subheader("Xác minh Ed25519")

    print(f"\n  === QUA TRINH XAC MINH ED25519 ===")
    print(f"  Giai ma R tu signature[:32]")
    print(f"  Giai ma S tu signature[32:]")
    print(f"  k = SHA512(R || public_key || message) mod L")
    print(f"  Kiem tra: S * B == R + k * A?")
    print(f"    (voi A = public_key, B = base point)")

    start = time.time()
    is_valid = system.verify(message, signature)
    verify_time = time.time() - start

    print(f"\n  Ket qua xac minh: {'[OK] HOP LE' if is_valid else '[X] KHONG HOP LE'}")
    print(f"  Thoi gian xac minh: {verify_time*1000:.2f} ms")


    print_subheader("Kiem tra bao mat")


    is_valid_tampered = system.verify(b"Tin nhan bi chinh sua", signature)
    print(f"  Tin nhan gia mao bi tu choi: {'[OK]' if not is_valid_tampered else '[X]'}")


    bad_sig = bytearray(signature)
    bad_sig[0] ^= 0xFF
    is_valid_bad = system.verify(message, bytes(bad_sig))
    print(f"  Chu ky gia mao bi tu choi: {'[OK]' if not is_valid_bad else '[X]'}")


    seed = b"this is a 32 byte seed for key!"
    seed = seed[:32].ljust(32, b'\x00')
    sys1 = Ed25519SignatureSystem()
    sys2 = Ed25519SignatureSystem()
    _, pub1 = sys1.generate_keys(seed)
    _, pub2 = sys2.generate_keys(seed)
    print(f"  Sinh khoa tat dinh: {'[OK]' if pub1 == pub2 else '[X]'}")


    print_subheader("Đánh giá hiệu năng")

    iter_input = input("  Số lần lặp cho đánh giá (mặc định=100): ").strip()
    iterations = int(iter_input) if iter_input.isdigit() else 100

    print(f"  Đang chạy {iterations} lần lặp...")


    start = time.time()
    for _ in range(iterations):
        system.sign(message)
    avg_sign = (time.time() - start) / iterations * 1000


    start = time.time()
    for _ in range(iterations):
        system.verify(message, signature)
    avg_verify = (time.time() - start) / iterations * 1000

    print(f"  Thời gian ký trung bình:   {avg_sign:.3f} ms")
    print(f"  Thời gian xác minh trung bình: {avg_verify:.3f} ms")
    print(f"  Số lần ký mỗi giây:    {1000/avg_sign:.0f}")
    print(f"  Số lần xác minh mỗi giây: {1000/avg_verify:.0f}")


def run_all_demos():
    total_start = time.time()

    try:
        demo_aks()
        demo_rsa()
        demo_elgamal()
        demo_ecc()
        demo_key_exchange()
        demo_authentication()
        demo_steganography()
        demo_ed25519()

    except Exception as e:
        print(f"\nLỗi trong quá trình demo: {e}")
        import traceback
        traceback.print_exc()

    total_time = time.time() - total_start

    print("\n" + "=" * 70)
    print("  TẤT CẢ DEMO ĐÃ HOÀN THÀNH")
    print(f"  Tổng thời gian thực hiện: {total_time:.2f} giây")
    print("=" * 70)


def run_all_demos_report(log_path=None):
    RSA_BITS = 4096
    ELGAMAL_BITS = 2048

    if log_path is None:
        ts = datetime.now().strftime('%Y%m%d_%H%M%S')
        log_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), f"demo_report_{ts}.txt")

    print_header("CHẠY TẤT CẢ DEMO - CHẾ ĐỘ BÁO CÁO")
    print(f"  RSA bits: {RSA_BITS}")
    print(f"  ElGamal bits: {ELGAMAL_BITS}")
    print(f"  Log file: {log_path}")
    print("  (Gợi ý: chạy non-interactive, tự chọn mặc định cho các mục còn lại)")

    real_input = builtins.input

    def _norm(text: str) -> str:
        text = text or ''
        text = unicodedata.normalize('NFKD', text)
        text = ''.join(ch for ch in text if not unicodedata.combining(ch))
        return text.lower()

    def report_input(prompt=''):
        p = _norm(prompt)
        if 'kich thuoc khoa rsa' in p or ('rsa' in p and 'bits' in p):
            return str(RSA_BITS)
        if 'kich thuoc khoa elgamal' in p or ('elgamal' in p and 'bits' in p):
            return str(ELGAMAL_BITS)
        return ''

    total_start = time.time()
    with open(log_path, 'w', encoding='utf-8') as f:
        f.write(f"Demo report generated at: {datetime.now().isoformat()}\n")
        f.write(f"RSA bits = {RSA_BITS}, ElGamal bits = {ELGAMAL_BITS}\n")
        f.write("=" * 70 + "\n\n")

        tee_out = _Tee(sys.stdout, f)
        tee_err = _Tee(sys.stderr, f)

        try:
            builtins.input = report_input
            with contextlib.redirect_stdout(tee_out), contextlib.redirect_stderr(tee_err):
                run_all_demos()
                print_summary()
        finally:
            builtins.input = real_input

    total_time = time.time() - total_start
    print(f"\n  [OK] Da ghi log vao: {log_path}")
    print(f"  Tong thoi gian (bao cao): {total_time:.2f} giay")


def print_summary():
    print("\n  Tom tat cac thuat toan da trien khai:")
    print("  " + "-" * 50)
    print("  [+] Kiem tra nguyen to AKS (THUAN TUY tat dinh)")
    print("  [+] Ma hoa & Chu ky RSA (4096-bit)")
    print("  [+] Ma hoa & Chu ky ElGamal (2048-bit)")
    print("  [+] ECC: ECDH, ECDSA, ECIES (bao mat 128-bit)")
    print("  [+] Chu ky so: RSA, ElGamal, Schnorr, ECDSA, Chu ky mu")
    print("  [+] Trao doi khoa: Diffie-Hellman, ECDH")
    print("  [+] Xac thuc: Challenge-Response, ZKP (Schnorr, Fiat-Shamir)")
    print("  [+] Giau tin: Anh BMP - LSB")
    print("  [+] He thong chu ky Ed25519 hoan chinh")
    print()


def main():
    demos = {
        '1': ('Kiểm tra nguyên tố AKS', demo_aks),
        '2': ('Mã hóa + Chữ ký RSA', demo_rsa),
        '3': ('Mã hóa + Chữ ký ElGamal/Schnorr', demo_elgamal),
        '4': ('Mật mã ECC + ECDSA', demo_ecc),
        '5': ('Trao đổi khóa', demo_key_exchange),
        '6': ('Xác thực/ZKP', demo_authentication),
        '7': ('Giấu tin', demo_steganography),
        '8': ('Hệ thống Ed25519', demo_ed25519),
        '0': ('Chạy TẤT CẢ demos', run_all_demos),
        '9': ('Chạy TẤT CẢ demos (BÁO CÁO + xuất log)', run_all_demos_report),
    }

    while True:
        print_menu()
        choice = input("  Nhập lựa chọn của bạn: ").strip().lower()

        if choice == 'q':
            print("\n  Tạm biệt!")
            break
        elif choice in demos:
            name, func = demos[choice]
            print(f"\n  Đang chạy: {name}...")
            start = time.time()
            try:
                func()
            except Exception as e:
                print(f"\n  Lỗi: {e}")
                import traceback
                traceback.print_exc()
            elapsed = time.time() - start
            print(f"\n  Hoàn thành trong {elapsed:.2f} giây")

            if choice != '0':
                input("\n  Nhấn Enter để tiếp tục...")
        else:
            print("\n  Lựa chọn không hợp lệ. Vui lòng thử lại.")

    print_summary()


if __name__ == "__main__":

    if len(sys.argv) > 1:
        arg = sys.argv[1].lower()
        if arg == '--all' or arg == '-a':
            print("\n  Đang chạy tất cả demos...")
            run_all_demos()
            print_summary()
        elif arg == '--report' or arg == '--all-report':
            run_all_demos_report()
        elif arg == '--help' or arg == '-h':
            print("""
Cách sử dụng: python main.py [tùy chọn]

Tùy chọn:
    (không có)     Menu tương tác
    --all, -a      Chạy tất cả demos tự động
    --report       Chạy tất cả demos chế độ báo cáo (RSA 4096, ElGamal 2048, xuất log)
    --help, -h     Hiển thị trợ giúp này

    --aks          Chỉ chạy demo AKS
    --rsa          Chỉ chạy demo RSA (có chữ ký)
    --elgamal      Chỉ chạy demo ElGamal (có chữ ký)
    --ecc          Chỉ chạy demo ECC (có ECDSA)
    --keyexchange  Chỉ chạy demo trao đổi khóa
    --auth         Chỉ chạy demo xác thực
    --stego        Chỉ chạy demo giấu tin
    --ed25519      Chỉ chạy demo Ed25519
""")
        elif arg == '--aks':
            demo_aks()
        elif arg == '--rsa':
            demo_rsa()
        elif arg == '--elgamal':
            demo_elgamal()
        elif arg == '--ecc':
            demo_ecc()
        elif arg == '--keyexchange':
            demo_key_exchange()
        elif arg == '--auth':
            demo_authentication()
        elif arg == '--stego':
            demo_steganography()
        elif arg == '--ed25519':
            demo_ed25519()
        else:
            print(f"  Tùy chọn không xác định: {arg}")
            print("  Dùng --help để xem các tùy chọn")
    else:

        main()
