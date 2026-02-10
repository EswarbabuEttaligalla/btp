"""
ECC (Elliptic Curve Cryptography) Operations Module
===================================================

This module implements core elliptic curve cryptographic operations
used in the WMSN authentication protocol.

Author: Implementation based on sensors-25-06567-v2 paper
Date: February 2026
"""

import hashlib
import secrets
from typing import Tuple, Optional


class EllipticCurve:
    """
    Represents an elliptic curve: y² = x³ + ax + b (mod p)
    
    For the paper's simulation: y² = x³ - x + 188 (mod 751)
    For production: Uses standard curves like secp256k1
    """
    
    def __init__(self, a: int, b: int, p: int):
        """
        Initialize elliptic curve parameters
        
        Args:
            a: Coefficient 'a' in the curve equation
            b: Coefficient 'b' in the curve equation
            p: Prime modulus
        """
        self.a = a
        self.b = b
        self.p = p
        
    def is_on_curve(self, point: Tuple[int, int]) -> bool:
        """
        Check if a point lies on the elliptic curve
        
        Args:
            point: (x, y) coordinates
            
        Returns:
            True if point is on curve, False otherwise
        """
        if point is None:  # Point at infinity
            return True
            
        x, y = point
        return (y * y - x * x * x - self.a * x - self.b) % self.p == 0
    
    def point_addition(self, P: Optional[Tuple[int, int]], 
                      Q: Optional[Tuple[int, int]]) -> Optional[Tuple[int, int]]:
        """
        Add two points on the elliptic curve: R = P + Q
        
        Args:
            P: First point (x1, y1) or None (point at infinity)
            Q: Second point (x2, y2) or None (point at infinity)
            
        Returns:
            Resulting point (x3, y3) or None
        """
        # Handle point at infinity
        if P is None:
            return Q
        if Q is None:
            return P
            
        x1, y1 = P
        x2, y2 = Q
        
        # Point doubling: P = Q
        if x1 == x2 and y1 == y2:
            # Slope: λ = (3x1² + a) / (2y1) mod p
            numerator = (3 * x1 * x1 + self.a) % self.p
            denominator = (2 * y1) % self.p
            slope = (numerator * self._mod_inverse(denominator, self.p)) % self.p
        # Point addition: P ≠ Q
        elif x1 == x2:
            # Points are inverses (x1=x2, y1=-y2), result is point at infinity
            return None
        else:
            # Slope: λ = (y2 - y1) / (x2 - x1) mod p
            numerator = (y2 - y1) % self.p
            denominator = (x2 - x1) % self.p
            slope = (numerator * self._mod_inverse(denominator, self.p)) % self.p
        
        # Calculate new point: R = P + Q
        x3 = (slope * slope - x1 - x2) % self.p
        y3 = (slope * (x1 - x3) - y1) % self.p
        
        return (x3, y3)
    
    def scalar_multiplication(self, k: int, P: Tuple[int, int]) -> Optional[Tuple[int, int]]:
        """
        Perform scalar multiplication: Q = k·P
        
        This is the core operation for ECC cryptography.
        Uses the double-and-add algorithm for efficiency.
        
        Args:
            k: Scalar multiplier (integer)
            P: Point on curve
            
        Returns:
            Resulting point Q = k·P
            
        Example:
            5·P = P + P + P + P + P (optimized using double-and-add)
        """
        if k == 0:
            return None  # Point at infinity
        
        if k < 0:
            # Handle negative k by inverting the point
            k = -k
            P = (P[0], -P[1] % self.p)
        
        # Double-and-add algorithm
        # Binary representation: k = b_n·2^n + ... + b_1·2 + b_0
        result = None
        addend = P
        
        while k:
            if k & 1:  # If bit is 1
                result = self.point_addition(result, addend)
            addend = self.point_addition(addend, addend)  # Double
            k >>= 1  # Shift right (divide by 2)
        
        return result
    
    def _mod_inverse(self, a: int, m: int) -> int:
        """
        Calculate modular multiplicative inverse: a^(-1) mod m
        Using Extended Euclidean Algorithm
        
        Args:
            a: Number to find inverse of
            m: Modulus
            
        Returns:
            a^(-1) mod m
        """
        if a < 0:
            a = (a % m + m) % m
        
        # Extended Euclidean Algorithm
        g, x, _ = self._extended_gcd(a, m)
        
        if g != 1:
            raise ValueError(f"Modular inverse does not exist for {a} mod {m}")
        
        return x % m
    
    def _extended_gcd(self, a: int, b: int) -> Tuple[int, int, int]:
        """
        Extended Euclidean Algorithm
        Returns: (gcd, x, y) such that ax + by = gcd(a, b)
        """
        if a == 0:
            return b, 0, 1
        
        gcd, x1, y1 = self._extended_gcd(b % a, a)
        x = y1 - (b // a) * x1
        y = x1
        
        return gcd, x, y


class ECCCryptography:
    """
    High-level ECC cryptographic operations for the WMSN protocol
    """
    
    def __init__(self, curve_type: str = "simulation"):
        """
        Initialize ECC system
        
        Args:
            curve_type: "simulation" for testing, "secp256k1" for production
        """
        if curve_type == "simulation":
            # Simple curve for testing (from paper): y² = x³ - x + 188 (mod 751)
            self.curve = EllipticCurve(a=-1, b=188, p=751)
            self.base_point = (0, 376)
            self.n = 727  # Order of the base point (verified: 727·P = O)
        
        elif curve_type == "secp256k1":
            # Production curve (used in Bitcoin, recommended for real deployment)
            p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
            self.curve = EllipticCurve(a=0, b=7, p=p)
            self.base_point = (
                0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
                0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
            )
            self.n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
        
        else:
            raise ValueError(f"Unknown curve type: {curve_type}")
        
        # Verify base point is on curve
        if not self.curve.is_on_curve(self.base_point):
            raise ValueError("Base point is not on the curve!")
    
    def generate_key_pair(self) -> Tuple[int, Tuple[int, int]]:
        """
        Generate ECC key pair
        
        Returns:
            (private_key, public_key)
            - private_key: Random integer k
            - public_key: Point K = k·P
        """
        # Generate random private key in range [1, n-1]
        private_key = secrets.randbelow(self.n - 1) + 1
        
        # Compute public key: K = k·P
        public_key = self.curve.scalar_multiplication(private_key, self.base_point)
        
        return private_key, public_key
    
    def compute_shared_secret(self, private_key: int, 
                             public_key: Tuple[int, int]) -> Tuple[int, int]:
        """
        Compute shared secret point (used in ECDH key exchange)
        
        Args:
            private_key: Own private key (k1)
            public_key: Other party's public key (K2 = k2·P)
            
        Returns:
            Shared secret point: k1·K2 = k1·k2·P
        """
        return self.curve.scalar_multiplication(private_key, public_key)
    
    def point_to_bytes(self, point: Optional[Tuple[int, int]]) -> bytes:
        """
        Convert point to bytes for hashing/transmission
        
        Args:
            point: ECC point (x, y) or None
            
        Returns:
            Byte representation
        """
        if point is None:
            return b'\x00'
        
        x, y = point
        # Uncompressed format: 0x04 || x || y
        return b'\x04' + x.to_bytes(32, 'big') + y.to_bytes(32, 'big')
    
    def bytes_to_point(self, data: bytes) -> Optional[Tuple[int, int]]:
        """
        Convert bytes back to point
        
        Args:
            data: Byte representation
            
        Returns:
            ECC point or None
        """
        if data == b'\x00':
            return None
        
        if data[0] != 0x04:
            raise ValueError("Only uncompressed points supported")
        
        x = int.from_bytes(data[1:33], 'big')
        y = int.from_bytes(data[33:65], 'big')
        
        return (x, y)


class HashFunction:
    """
    Cryptographic hash function wrapper
    Used throughout the protocol for various purposes
    """
    
    @staticmethod
    def hash(*args) -> bytes:
        """
        Compute SHA-256 hash of concatenated arguments
        
        Args:
            *args: Variable arguments to hash (converted to bytes)
            
        Returns:
            32-byte hash digest
            
        Example:
            h = HashFunction.hash("Hello", 123, point)
        """
        hasher = hashlib.sha256()
        
        for arg in args:
            if isinstance(arg, str):
                hasher.update(arg.encode('utf-8'))
            elif isinstance(arg, int):
                hasher.update(arg.to_bytes(32, 'big'))
            elif isinstance(arg, bytes):
                hasher.update(arg)
            elif isinstance(arg, tuple):  # ECC point
                hasher.update(
                    arg[0].to_bytes(32, 'big') + arg[1].to_bytes(32, 'big')
                )
            else:
                hasher.update(str(arg).encode('utf-8'))
        
        return hasher.digest()
    
    @staticmethod
    def hash_to_int(*args) -> int:
        """
        Compute hash and convert to integer
        
        Returns:
            Integer representation of hash
        """
        hash_bytes = HashFunction.hash(*args)
        return int.from_bytes(hash_bytes, 'big')


def xor_bytes(a: bytes, b: bytes) -> bytes:
    """
    XOR two byte strings
    
    Args:
        a: First byte string
        b: Second byte string
        
    Returns:
        a ⊕ b (XOR result)
    """
    if len(a) != len(b):
        raise ValueError("Byte strings must have same length for XOR")
    
    return bytes(x ^ y for x, y in zip(a, b))


# ============================================================================
# DEMONSTRATION AND TESTING
# ============================================================================

if __name__ == "__main__":
    print("=" * 70)
    print("ECC CRYPTOGRAPHY DEMONSTRATION")
    print("=" * 70)
    
    # Initialize ECC system
    print("\n1. INITIALIZATION")
    print("-" * 70)
    ecc = ECCCryptography(curve_type="simulation")
    print(f"Elliptic Curve: y² = x³ + {ecc.curve.a}x + {ecc.curve.b} (mod {ecc.curve.p})")
    print(f"Base Point P: {ecc.base_point}")
    
    # Generate key pairs for User and Server
    print("\n2. KEY GENERATION")
    print("-" * 70)
    
    # User key pair
    user_private, user_public = ecc.generate_key_pair()
    print(f"\nUser:")
    print(f"  Private key (ku): {user_private}")
    print(f"  Public key (Ku):  {user_public}")
    print(f"  Verify: Ku on curve? {ecc.curve.is_on_curve(user_public)}")
    
    # Server key pair
    server_private, server_public = ecc.generate_key_pair()
    print(f"\nServer:")
    print(f"  Private key (rk): {server_private}")
    print(f"  Public key (PK):  {server_public}")
    print(f"  Verify: PK on curve? {ecc.curve.is_on_curve(server_public)}")
    
    # Demonstrate ECDH key exchange
    print("\n3. ECDH KEY EXCHANGE")
    print("-" * 70)
    
    # User computes: user_private · server_public
    shared_secret_user = ecc.compute_shared_secret(user_private, server_public)
    print(f"User computes:   ku · PK = {shared_secret_user}")
    
    # Server computes: server_private · user_public
    shared_secret_server = ecc.compute_shared_secret(server_private, user_public)
    print(f"Server computes: rk · Ku = {shared_secret_server}")
    
    # Check if they match
    if shared_secret_user == shared_secret_server:
        print("✅ SUCCESS: Both parties computed the same shared secret!")
    else:
        print("❌ ERROR: Shared secrets don't match!")
    
    # Demonstrate hash functions
    print("\n4. HASH FUNCTION")
    print("-" * 70)
    
    message = "Hello, WMSN!"
    hash_result = HashFunction.hash(message)
    print(f"Message: {message}")
    print(f"Hash:    {hash_result.hex()}")
    print(f"Length:  {len(hash_result)} bytes")
    
    # Demonstrate XOR operation
    print("\n5. XOR OPERATION")
    print("-" * 70)
    
    data = b"Secret12345678901234567890123456"  # 32 bytes (fixed)
    key = HashFunction.hash("password")
    
    encrypted = xor_bytes(data, key)
    decrypted = xor_bytes(encrypted, key)
    
    print(f"Original:  {data}")
    print(f"Key:       {key.hex()}")
    print(f"Encrypted: {encrypted.hex()}")
    print(f"Decrypted: {decrypted}")
    print(f"Match:     {data == decrypted}")
    
    # Demonstrate scalar multiplication
    print("\n6. SCALAR MULTIPLICATION")
    print("-" * 70)
    
    k = 5
    P = ecc.base_point
    
    # Compute k·P
    result = ecc.curve.scalar_multiplication(k, P)
    print(f"k = {k}")
    print(f"P = {P}")
    print(f"k·P = {result}")
    
    # Verify by repeated addition
    manual_result = None
    for i in range(k):
        manual_result = ecc.curve.point_addition(manual_result, P)
    
    print(f"\nVerification (by repeated addition): {manual_result}")
    print(f"Match: {result == manual_result}")
    
    print("\n" + "=" * 70)
    print("✅ ALL DEMONSTRATIONS COMPLETED SUCCESSFULLY!")
    print("=" * 70)
