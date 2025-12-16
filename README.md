# Cryptography Final Project
# Đề tài Cuối kỳ môn Mật mã học

## Giới thiệu

Project này triển khai đầy đủ các thuật toán mật mã học từ đầu (không sử dụng thư viện ngoài) theo yêu cầu cuối kỳ:

1. **Kiểm tra số nguyên tố AKS** - CHUẨN LÝ THUYẾT (deterministic, không dùng Miller-Rabin)
2. **RSA** - 4096 bit
3. **ElGamal** - 2048 bit
4. **ECC (Elliptic Curve Cryptography)** - 128 bit security
5. **Các sơ đồ mã hóa** - RSA, ElGamal, ECIES
6. **Các sơ đồ chữ ký số** - RSA, ElGamal, Schnorr, ECDSA, DSA
7. **Sơ đồ phân phối và thỏa thuận khóa** - Diffie-Hellman, ECDH
8. **Sơ đồ xưng danh (Zero-Knowledge Proof)** - Schnorr, Fiat-Shamir
9. **Ẩn tin và Giấu tin (Steganography)** - Text, Image LSB, DNA
10. **Hệ thống chữ ký số Ed25519** - Hoàn chỉnh

## Cấu trúc Project

```
CuoiKy/
├── crypto/                    # Thư viện mật mã
│   ├── __init__.py           # Package initialization
│   ├── utils.py              # Các hàm tiện ích (hash, random, modular arithmetic)
│   ├── aks.py                # AKS Primality Test (PURE - theo chuẩn lý thuyết)
│   ├── rsa.py                # RSA Encryption & Signature
│   ├── elgamal.py            # ElGamal Encryption & Signature
│   ├── ecc.py                # Elliptic Curve Cryptography
│   ├── signatures.py         # Unified signature schemes
│   ├── key_exchange.py       # Key exchange protocols
│   ├── authentication.py     # Authentication & ZKP
│   ├── steganography.py      # Steganography implementations
│   └── ed25519.py            # Ed25519 signature system
├── main.py                   # Demo với MENU CHỌN TÍNH NĂNG
└── README.md                 # File này
```

## Cách sử dụng

### Chạy với Menu tương tác

```bash
python main.py
```

Sẽ hiện menu cho phép chọn tính năng cần test:
```
[1] AKS Primality Test (PURE - deterministic)
[2] RSA Encryption (4096-bit)
[3] ElGamal Encryption (2048-bit)
[4] ECC - Elliptic Curve Cryptography (128-bit security)
[5] Digital Signatures (All schemes)
[6] Key Exchange Protocols
[7] Authentication / Zero-Knowledge Proofs
[8] Steganography
[9] Ed25519 Digital Signature System
[0] Run ALL demos
[q] Quit
```

### Chạy từ dòng lệnh

```bash
# Xem help
python main.py --help

# Chạy tất cả
python main.py --all

# Chạy từng tính năng riêng
python main.py --aks
python main.py --rsa
python main.py --elgamal
python main.py --ecc
python main.py --signatures
python main.py --keyexchange
python main.py --auth
python main.py --stego
python main.py --ed25519
```

#### 1. AKS Primality Test (CHUẨN LÝ THUYẾT)

```python
from crypto.aks import aks_primality_test, generate_prime_aks

# Kiểm tra số nguyên tố - PURE AKS (deterministic)
result = aks_primality_test(17)  # True
result = aks_primality_test(561)  # False (Carmichael number)

# Chạy với verbose để xem các bước thuật toán
aks_primality_test(31, verbose=True)

# Sinh số nguyên tố nhỏ với AKS (khuyến nghị <= 32 bits)
# LƯU Ý: AKS rất chậm cho số lớn!
prime = generate_prime_aks(bits=16)
```

**⚠️ LƯU Ý VỀ AKS:**
- Đây là AKS **CHUẨN LÝ THUYẾT** theo paper gốc "PRIMES is in P"
- **KHÔNG** dùng Miller-Rabin làm pre-filter
- **KHÔNG** giới hạn số vòng polynomial check
- AKS rất CHẬM cho số lớn (> 40-50 bits có thể mất hàng giờ/ngày)
- Phù hợp cho mục đích học tập và minh họa thuật toán

#### 2. RSA

```python
from crypto.rsa import RSA, RSASignature, generate_rsa_keypair

# Sinh khóa 4096-bit
key = generate_rsa_keypair(4096)

# Mã hóa/Giải mã
rsa = RSA(key)
ciphertext = rsa.encrypt(b"Hello, RSA!")
plaintext = rsa.decrypt(ciphertext)

# Chữ ký số
signer = RSASignature(key)
signature = signer.sign(b"Message")
is_valid = signer.verify(b"Message", signature)
```

#### 3. ElGamal

```python
from crypto.elgamal import ElGamal, ElGamalSignature

# Sinh khóa 2048-bit
elgamal = ElGamal(bits=2048)

# Mã hóa/Giải mã
c1, c2 = elgamal.encrypt(b"Hello!")
plaintext = elgamal.decrypt((c1, c2))

# Chữ ký
signer = ElGamalSignature(elgamal.key)
sig = signer.sign(b"Message")
valid = signer.verify(b"Message", sig)
```

#### 4. ECC

```python
from crypto.ecc import ECDH, ECDSA, ECIES, SECP256K1

# ECDH Key Exchange
alice = ECDH()
bob = ECDH()
shared_alice = alice.compute_shared_secret(bob.get_public_key())
shared_bob = bob.compute_shared_secret(alice.get_public_key())
# shared_alice == shared_bob

# ECDSA
ecdsa = ECDSA()
signature = ecdsa.sign(b"Message")
valid = ecdsa.verify(b"Message", signature)

# ECIES Encryption
ecies = ECIES()
ciphertext = ecies.encrypt(b"Secret", ecies.keypair.public_key)
plaintext = ecies.decrypt(ciphertext)
```

#### 5. Key Exchange

```python
from crypto.key_exchange import DiffieHellman, ECDH

# Diffie-Hellman
alice = DiffieHellman(bits=2048)
bob = DiffieHellman(bits=2048)  # Dùng cùng params
shared = alice.compute_shared_secret(bob.get_public_key())
```

#### 6. Authentication (ZKP)

```python
from crypto.authentication import SchnorrIdentification, FiatShamirIdentification

# Schnorr ZKP
schnorr = SchnorrIdentification(bits=2048)
pub, priv = schnorr.generate_keys()
success = schnorr.interactive_protocol(priv, pub)

# Fiat-Shamir ZKP
fs = FiatShamirIdentification(bits=1024)
v, s = fs.generate_keys()
success = fs.interactive_protocol(s, v, rounds=20)
```

#### 7. Steganography

```python
from crypto.steganography import TextSteganography, LSBSteganography

# Text Steganography
stego = TextSteganography()
hidden_text = stego.hide("Cover text", b"Secret")
secret = stego.extract(hidden_text)

# Image LSB Steganography
img_stego = LSBSteganography()
img_stego.hide("cover.bmp", b"Secret", "stego.bmp")
secret = img_stego.extract("stego.bmp")
```

#### 8. Ed25519

```python
from crypto.ed25519 import Ed25519SignatureSystem

system = Ed25519SignatureSystem()

# Sinh khóa
private_key, public_key = system.generate_keys()

# Ký
signature = system.sign(b"Message")

# Xác minh
valid = system.verify(b"Message", signature)

# Export/Import keys
keys = system.export_keys()
system.import_keys(private_key_hex=keys['private_key'])
```

## Chi tiết triển khai

### Utils (`utils.py`)
- **SHA-256/SHA-512**: Triển khai đầy đủ theo chuẩn
- **Modular Arithmetic**: `mod_pow`, `mod_inverse`, `gcd`, `extended_gcd`
- **Miller-Rabin**: Kiểm tra số nguyên tố xác suất
- **Tonelli-Shanks**: Tính căn bậc 2 modular
- **PKCS#1 Padding**: Padding cho RSA

### AKS (`aks.py`)
- Triển khai thuật toán AKS đầy đủ
- Tối ưu cho số nhỏ, kết hợp Miller-Rabin cho số lớn
- Hỗ trợ đến 128-bit

### RSA (`rsa.py`)
- Key generation với safe primes
- PKCS#1 v1.5 và OAEP padding
- CRT optimization cho decryption
- RSA-PSS signature scheme

### ElGamal (`elgamal.py`)
- Encryption/Decryption
- ElGamal Signature
- Schnorr Signature
- DSA implementation

### ECC (`ecc.py`)
- Curve operations (point addition, doubling, scalar multiplication)
- secp256k1 và P-256 curves
- ECDH, ECDSA, ECIES protocols
- EC-ElGamal variant

### Signatures (`signatures.py`)
- Unified interface cho tất cả signature schemes
- Blind RSA Signature
- Group Signature
- Ring Signature

### Key Exchange (`key_exchange.py`)
- Diffie-Hellman
- ECDH
- Station-to-Station Protocol
- MQV Protocol
- Needham-Schroeder (KDC)

### Authentication (`authentication.py`)
- Challenge-Response
- Password Authentication
- Schnorr Identification (ZKP)
- Fiat-Shamir Identification (ZKP)
- Guillou-Quisquater Protocol
- Okamoto Protocol

### Steganography (`steganography.py`)
- Text Steganography (Zero-Width Characters)
- Whitespace Steganography
- BMP Image LSB Steganography
- DNA Steganography
- Audio Steganography (simulation)

### Ed25519 (`ed25519.py`)
- Complete implementation theo RFC 8032
- Edwards curve operations
- High-performance signing/verification
- Key import/export
- File signing support

## Yêu cầu hệ thống

- Python 3.7+
- Không cần cài đặt thêm thư viện (chỉ dùng standard library)

## Test

Chạy test cho từng module:

```bash
# Test AKS
python -c "from crypto.aks import test_aks_small; test_aks_small()"

# Test RSA
python -c "from crypto.rsa import test_rsa; test_rsa()"

# Test ElGamal
python -c "from crypto.elgamal import test_elgamal; test_elgamal()"

# Test ECC
python -c "from crypto.ecc import test_ecc; test_ecc()"

# Test Signatures
python -c "from crypto.signatures import test_signatures; test_signatures()"

# Test Key Exchange
python -c "from crypto.key_exchange import test_key_exchange; test_key_exchange()"

# Test Authentication
python -c "from crypto.authentication import test_authentication; test_authentication()"

# Test Steganography
python -c "from crypto.steganography import test_steganography; test_steganography()"

# Test Ed25519
python -c "from crypto.ed25519 import test_ed25519; test_ed25519()"
```

## Lưu ý

1. **Performance**: Các thuật toán được triển khai từ đầu nên chậm hơn thư viện chuyên dụng. Trong demo, một số bit size được giảm để chạy nhanh hơn.

2. **Security**: Đây là project học tập, không nên sử dụng trong production. Các triển khai thực tế cần:
   - Constant-time operations
   - Side-channel attack protection
   - Proper entropy sources
   - Memory protection

3. **AKS - CHUẨN LÝ THUYẾT**: 
   - Đây là triển khai AKS **100% deterministic** theo paper gốc "PRIMES is in P"
   - **KHÔNG** sử dụng Miller-Rabin làm pre-filter
   - **KHÔNG** giới hạn số vòng kiểm tra polynomial
   - Tìm r đảm bảo tồn tại theo chứng minh trong paper (r ≤ (log n)⁵)
   - Perfect power check sử dụng binary search với logarithmic bounds
   - Thuật toán chạy rất CHẬM cho số lớn (> 40-50 bits)
   - Khuyến nghị sử dụng cho số ≤ 32 bits để demo trong thời gian hợp lý

## So sánh AKS Implementation

| Đặc điểm | AKS Cũ (sai) | AKS Mới (chuẩn) |
|----------|--------------|-----------------|
| Miller-Rabin pre-filter | ✗ Có | ✓ Không |
| Giới hạn polynomial checks | ✗ Có (max 100) | ✓ Không |
| Tìm r | ✗ Heuristic | ✓ Theo công thức lý thuyết |
| Perfect power check | ✗ Brute-force | ✓ Binary search + log bounds |
| Deterministic | ✗ Không (do M-R) | ✓ 100% |
| Thực tế cho 128-bit | ✗ Không chính xác | ✓ Quá chậm (đúng lý thuyết) |

## Tác giả

Đề tài Cuối kỳ môn Mật mã học
