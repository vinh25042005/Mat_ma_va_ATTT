from .utils import gcd, mod_pow, integer_sqrt
import math


def log2(n):
    if n <= 0:
        return 0
    return n.bit_length() - 1


def log2_float(n):
    if n <= 0:
        return 0.0
    return math.log2(float(n))


def euler_totient(n):
    result = n
    p = 2
    temp = n

    while p * p <= temp:
        if temp % p == 0:
            while temp % p == 0:
                temp //= p
            result -= result // p
        p += 1

    if temp > 1:
        result -= result // temp

    return result


def multiplicative_order(a, r):
    if gcd(a, r) != 1:
        return None

    k = 1
    current = a % r

    while current != 1:
        current = (current * a) % r
        k += 1
        if k > r:
            return None

    return k


def integer_nth_root_binary(n, k):
    if n == 0:
        return 0
    if k == 1:
        return n

    lo = 1
    hi = n

    bits = n.bit_length()
    hi = 1 << ((bits + k - 1) // k)

    while lo < hi:
        mid = (lo + hi + 1) // 2
        if pow(mid, k) <= n:
            lo = mid
        else:
            hi = mid - 1

    return lo


def is_perfect_power_aks(n):
    if n <= 1:
        return n == 1

    max_b = n.bit_length()

    for b in range(2, max_b + 1):
        a = integer_nth_root_binary(n, b)
        if pow(a, b) == n:
            return True

    return False


class PolynomialModRing:
    def __init__(self, coeffs, n, r):
        self.n = n
        self.r = r

        self.coeffs = [0] * r

        for i, c in enumerate(coeffs):
            idx = i % r
            self.coeffs[idx] = (self.coeffs[idx] + c) % n

    def __mul__(self, other):
        if isinstance(other, int):
            return PolynomialModRing(
                [(c * other) % self.n for c in self.coeffs], 
                self.n, 
                self.r
            )

        result = [0] * self.r

        for i, ci in enumerate(self.coeffs):
            if ci == 0:
                continue
            for j, cj in enumerate(other.coeffs):
                if cj == 0:
                    continue
                idx = (i + j) % self.r
                result[idx] = (result[idx] + ci * cj) % self.n

        return PolynomialModRing(result, self.n, self.r)

    def pow_mod(self, exp):
        result = PolynomialModRing([1], self.n, self.r)
        base = PolynomialModRing(list(self.coeffs), self.n, self.r)

        while exp > 0:
            if exp & 1:
                result = result * base
            exp >>= 1
            if exp > 0:
                base = base * base

        return result

    def __eq__(self, other):
        if isinstance(other, int):
            if other == 0:
                return all(c == 0 for c in self.coeffs)
            expected = [0] * self.r
            expected[0] = other % self.n
            return self.coeffs == expected

        return self.coeffs == other.coeffs

    def __repr__(self):
        terms = []
        for i, c in enumerate(self.coeffs):
            if c != 0:
                if i == 0:
                    terms.append(str(c))
                elif i == 1:
                    terms.append(f"{c}x")
                else:
                    terms.append(f"{c}x^{i}")
        return " + ".join(terms) if terms else "0"


def find_smallest_r_aks(n):
    log_n = log2_float(n)

    threshold = log_n * log_n
    max_r = max(3, int(math.ceil(log_n ** 5)) + 1)

    r = 2
    while r <= max_r:
        if gcd(n, r) == 1:
            order = multiplicative_order(n, r)
            if order is not None and order > threshold:
                return r
        r += 1

    return r


def aks_primality_test(n, verbose=False):
    if n <= 1:
        return False
    if n == 2:
        return True
    if n == 3:
        return True
    if n % 2 == 0:
        return False

    if verbose:
        print(f"AKS testing n = {n} ({n.bit_length()} bits)")

    if verbose:
        print("  Step 1: Checking perfect power...")

    if is_perfect_power_aks(n):
        if verbose:
            print("  -> n is a perfect power, COMPOSITE")
        return False

    if verbose:
        print("  Step 2: Finding suitable r...")

    r = find_smallest_r_aks(n)

    if verbose:
        log_n = log2_float(n)
        order = multiplicative_order(n, r)
        print(f"  -> r = {r}, ord_r(n) = {order}, threshold = {log_n * log_n:.2f}")

    if verbose:
        print("  Step 3: Checking GCD conditions...")

    for a in range(2, min(r + 1, n)):
        g = gcd(a, n)
        if 1 < g < n:
            if verbose:
                print(f"  -> gcd({a}, {n}) = {g}, COMPOSITE")
            return False

    if n <= r:
        if verbose:
            print(f"  -> n ≤ r, PRIME")
        return True

    log_n = log2_float(n)
    phi_r = euler_totient(r)
    sqrt_phi_r = math.sqrt(phi_r)
    limit = int(math.floor(sqrt_phi_r * log_n))

    if verbose:
        print(f"  Step 5: Polynomial checks (a = 1 to {limit})...")
        print(f"    φ(r) = {phi_r}, √φ(r) = {sqrt_phi_r:.2f}")

    for a in range(1, limit + 1):
        if verbose and a % max(1, limit // 10) == 0:
            print(f"    Checking a = {a}/{limit}...")

        poly_xa = PolynomialModRing([a, 1], n, r)
        lhs = poly_xa.pow_mod(n)

        n_mod_r = n % r
        rhs_coeffs = [0] * r

        rhs_coeffs[0] = a % n
        rhs_coeffs[n_mod_r] = (rhs_coeffs[n_mod_r] + 1) % n
        rhs = PolynomialModRing(rhs_coeffs, n, r)

        if lhs != rhs:
            if verbose:
                print(f"  -> Polynomial check failed at a = {a}, COMPOSITE")
            return False

    if verbose:
        print("  -> All checks passed, PRIME")

    return True


def generate_prime_aks(bits=32, verbose=False, show_progress=True):
    from .utils import secure_random_bits
    import time

    if bits > 40:
        print(f"    CANH BAO: Sinh so nguyen to {bits}-bit voi AKS co the mat hang gio!")
        print("    Khuyen nghi dung bits <= 32 de hieu nang hop ly.")

    attempt = 0
    total_time_start = time.time()

    if show_progress:
        print(f"    Đang tìm số nguyên tố {bits}-bit...")
        print(f"    Phạm vi: [{2**(bits-1)}, {2**bits - 1}]")
        print()

    while True:
        attempt += 1

        candidate = secure_random_bits(bits)

        candidate |= 1

        if show_progress:
            print(f"    Lần thử {attempt}: Kiểm tra {candidate} ({candidate.bit_length()} bits)")

        test_start = time.time()
        is_prime = aks_primality_test(candidate, verbose=verbose)
        test_time = time.time() - test_start

        if show_progress:
            if is_prime:
                print(f"      [PRIME] LA SO NGUYEN TO! (kiem tra mat {test_time:.2f}s)")
            else:
                print(f"      [X] Hop so (kiem tra mat {test_time:.2f}s)")

        if is_prime:
            total_time = time.time() - total_time_start
            if show_progress:
                print()
                print(f"    => Tim thay so nguyen to sau {attempt} lan thu!")
                print(f"    Tong thoi gian tim kiem: {total_time:.2f} giay")
            return candidate
def is_prime_aks(n, verbose=False):
    return aks_primality_test(n, verbose)


def aks_test_small(n):
    return aks_primality_test(n, verbose=False)


def test_aks_small():
    print("=" * 60)
    print("AKS Primality Test - PURE DETERMINISTIC VERSION")
    print("(No Miller-Rabin, no iteration limits)")
    print("=" * 60)

    small_primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47]
    non_primes = [4, 6, 8, 9, 10, 12, 14, 15, 16, 18, 20, 21, 22, 24, 25]

    print("\nTesting small primes:")
    all_pass = True
    for p in small_primes:
        result = aks_primality_test(p)
        status = "[OK]" if result else "[X] WRONG"
        if not result:
            all_pass = False
        print(f"  {p}: {status}")

    print("\nTesting small composites:")
    for n in non_primes:
        result = aks_primality_test(n)
        status = "[OK]" if not result else "[X]"
        print(f"  {n}: {status}")


if __name__ == "__main__":
    test_aks_small()

    print("\nTesting larger numbers:")
    test_numbers = [
        (561, False),
        (1009, True),
        (10007, True),
        (10009, True),
        (100003, True),
    ]

    for n, expected in test_numbers:
        result = aks_primality_test(n)
        status = "[OK]" if result == expected else "[X]"
        print(f"  {n}: {result} (expected {expected}) {status}")
