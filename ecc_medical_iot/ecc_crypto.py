"""
ECC Operations Module
Implements Elliptic Curve Cryptography operations for the protocol
Curve: y² = x³ - x + 188 (mod 751)
"""

import secrets
import hashlib

# Elliptic Curve Parameters
PRIME = 751
A = -1
B = 188
GENERATOR = (0, 376)  # Point P

class ECCPoint:
    """Represents a point on the elliptic curve"""
    def __init__(self, x, y):
        self.x = x
        self.y = y
        if not self.is_on_curve():
            raise ValueError(f"Point ({x}, {y}) is not on the curve")
    
    def is_on_curve(self):
        """Verify point is on curve: y² = x³ - x + 188 (mod 751)"""
        if self.x is None and self.y is None:  # Point at infinity
            return True
        left = (self.y ** 2) % PRIME
        right = (self.x ** 3 + A * self.x + B) % PRIME
        return left == right
    
    def __eq__(self, other):
        return self.x == other.x and self.y == other.y
    
    def __repr__(self):
        return f"({self.x}, {self.y})"
    
    def to_tuple(self):
        return (self.x, self.y)

def mod_inverse(a, m):
    """Calculate modular multiplicative inverse using Extended Euclidean Algorithm"""
    if a < 0:
        a = (a % m + m) % m
    g, x, _ = extended_gcd(a, m)
    if g != 1:
        raise Exception('Modular inverse does not exist')
    return x % m

def extended_gcd(a, b):
    """Extended Euclidean Algorithm"""
    if a == 0:
        return b, 0, 1
    gcd, x1, y1 = extended_gcd(b % a, a)
    x = y1 - (b // a) * x1
    y = x1
    return gcd, x, y

def point_addition(P1, P2):
    """Add two points on the elliptic curve"""
    if P1.x is None:  # P1 is point at infinity
        return P2
    if P2.x is None:  # P2 is point at infinity
        return P1
    
    if P1.x == P2.x and P1.y == P2.y:
        # Point doubling
        s = (3 * P1.x ** 2 + A) * mod_inverse(2 * P1.y, PRIME) % PRIME
    elif P1.x == P2.x:
        # Points are inverses, result is point at infinity
        return ECCPoint(None, None)
    else:
        # Regular addition
        s = (P2.y - P1.y) * mod_inverse(P2.x - P1.x, PRIME) % PRIME
    
    x3 = (s ** 2 - P1.x - P2.x) % PRIME
    y3 = (s * (P1.x - x3) - P1.y) % PRIME
    
    return ECCPoint(x3, y3)

def scalar_multiplication(k, P):
    """Multiply point P by scalar k using double-and-add algorithm"""
    if k == 0:
        return ECCPoint(None, None)  # Point at infinity
    
    if k < 0:
        raise ValueError("Scalar must be non-negative")
    
    result = ECCPoint(None, None)  # Point at infinity
    addend = P
    
    while k:
        if k & 1:
            result = point_addition(result, addend)
        addend = point_addition(addend, addend)
        k >>= 1
    
    return result

def generate_private_key():
    """Generate a random private key"""
    return secrets.randbelow(PRIME - 1) + 1

def generate_public_key(private_key):
    """Generate public key from private key: PK = private_key × P"""
    P = ECCPoint(*GENERATOR)
    return scalar_multiplication(private_key, P)

def generate_key_pair():
    """Generate ECC key pair"""
    private_key = generate_private_key()
    public_key = generate_public_key(private_key)
    return private_key, public_key

def compute_shared_secret(private_key, public_key_point):
    """Compute shared secret: private_key × public_key_point"""
    return scalar_multiplication(private_key, public_key_point)

def generate_nonce():
    """Generate a random nonce"""
    return secrets.randbelow(PRIME - 1) + 1

def hash_password(password):
    """Hash password using SHA-256"""
    return hashlib.sha256(password.encode()).hexdigest()

def derive_session_key(shared_secret_point, ru, rs):
    """Derive final session key: SK = SHA256(shared_secret || ru || rs)"""
    data = f"{shared_secret_point.x}{shared_secret_point.y}{ru}{rs}"
    return hashlib.sha256(data.encode()).hexdigest()

def print_curve_parameters():
    """Print elliptic curve parameters"""
    print("\n" + "="*70)
    print("ELLIPTIC CURVE PARAMETERS")
    print("="*70)
    print(f"Curve Equation: y² = x³ + ({A})x + {B} (mod {PRIME})")
    print(f"Prime (p): {PRIME}")
    print(f"Generator Point (P): {GENERATOR}")
    print(f"Coefficient a: {A}")
    print(f"Coefficient b: {B}")
    print("="*70 + "\n")

if __name__ == "__main__":
    # Test ECC operations
    print_curve_parameters()
    
    # Test key generation
    print("Testing Key Generation:")
    priv, pub = generate_key_pair()
    print(f"Private Key: {priv}")
    print(f"Public Key: {pub}")
    
    # Test shared secret computation
    priv1, pub1 = generate_key_pair()
    priv2, pub2 = generate_key_pair()
    
    shared1 = compute_shared_secret(priv1, pub2)
    shared2 = compute_shared_secret(priv2, pub1)
    
    print(f"\nShared Secret 1: {shared1}")
    print(f"Shared Secret 2: {shared2}")
    print(f"Shared Secrets Match: {shared1 == shared2}")
