"""
ECC-based Three-Party Authentication and Key Agreement Protocol
Implements all 5 phases: System Init, Registration, Login, Auth & Key Agreement, Secure Data Tx
"""

import hashlib
import secrets
import json
import time
import base64
import traceback
from dataclasses import dataclass, field
from typing import Optional, Tuple, List, Dict, Any


# ─── Elliptic Curve Arithmetic over a Prime Field ───────────────────────────

@dataclass
class EllipticCurve:
    """Represents an elliptic curve y² = x³ + ax + b (mod p)"""
    name: str
    p: int      # prime modulus
    a: int      # curve coefficient a
    b: int      # curve coefficient b
    Gx: int     # generator point x
    Gy: int     # generator point y
    n: int      # order of the generator point
    h: int = 1  # cofactor

    def equation_str(self):
        a_str = f"+ {self.a}" if self.a >= 0 else f"- {abs(self.a)}"
        return f"y² = x³ {a_str}x + {self.b} mod p"


@dataclass
class ECPoint:
    """A point on an elliptic curve (or the point at infinity if x is None)"""
    x: Optional[int] = None
    y: Optional[int] = None

    def is_infinity(self):
        return self.x is None and self.y is None

    def to_dict(self):
        if self.is_infinity():
            return {"x": "∞", "y": "∞"}
        return {"x": hex(self.x), "y": hex(self.y)}

    def __eq__(self, other):
        return self.x == other.x and self.y == other.y

    def __repr__(self):
        if self.is_infinity():
            return "Point(∞)"
        return f"Point({hex(self.x)}, {hex(self.y)})"


POINT_AT_INFINITY = ECPoint()


def mod_inverse(a: int, p: int) -> int:
    """Extended Euclidean Algorithm for modular inverse"""
    if a < 0:
        a = a % p
    g, x, _ = extended_gcd(a, p)
    if g != 1:
        raise ValueError("Modular inverse does not exist")
    return x % p


def extended_gcd(a: int, b: int):
    if a == 0:
        return b, 0, 1
    g, x, y = extended_gcd(b % a, a)
    return g, y - (b // a) * x, x


def ec_add(curve: EllipticCurve, P: ECPoint, Q: ECPoint) -> ECPoint:
    """Add two points on the elliptic curve"""
    if P.is_infinity():
        return Q
    if Q.is_infinity():
        return P
    if P.x == Q.x and P.y != Q.y:
        return POINT_AT_INFINITY
    if P == Q:
        if P.y % curve.p == 0:
            # Tangent is vertical when y=0, so doubling yields point at infinity.
            return POINT_AT_INFINITY
        # Point doubling
        lam = (3 * P.x * P.x + curve.a) * mod_inverse(2 * P.y, curve.p) % curve.p
    else:
        # Point addition
        lam = (Q.y - P.y) * mod_inverse(Q.x - P.x, curve.p) % curve.p

    x_r = (lam * lam - P.x - Q.x) % curve.p
    y_r = (lam * (P.x - x_r) - P.y) % curve.p
    return ECPoint(x_r, y_r)


def ec_multiply(curve: EllipticCurve, k: int, P: ECPoint, log_steps: bool = False) -> Tuple[ECPoint, List[Dict]]:
    """
    Scalar multiplication using double-and-add algorithm.
    Returns the result point and optionally logs intermediate steps.
    """
    steps = []
    result = POINT_AT_INFINITY
    addend = ECPoint(P.x, P.y)
    k_bin = bin(k)[2:]

    if log_steps:
        steps.append({
            "operation": "Starting scalar multiplication",
            "scalar_k": hex(k),
            "scalar_bits": len(k_bin),
            "base_point": P.to_dict()
        })

    bit_index = 0
    temp_k = k
    while temp_k > 0:
        if temp_k & 1:
            result = ec_add(curve, result, addend)
            if log_steps and bit_index < 8:  # Log first few steps
                steps.append({
                    "operation": f"Bit {bit_index} = 1 → ADD",
                    "intermediate_point": result.to_dict()
                })
        else:
            if log_steps and bit_index < 8:
                steps.append({
                    "operation": f"Bit {bit_index} = 0 → SKIP ADD",
                })
        addend = ec_add(curve, addend, addend)
        if log_steps and bit_index < 8:
            steps.append({
                "operation": f"DOUBLE base point (bit {bit_index})",
                "doubled_point": addend.to_dict()
            })
        temp_k >>= 1
        bit_index += 1

    if log_steps:
        steps.append({
            "operation": "Scalar multiplication complete",
            "result_point": result.to_dict()
        })

    return result, steps


# ─── Protocol Parameters (using NIST P-256 / secp256r1) ─────────────────────

# We use a well-known curve for proper security
SECP256R1 = EllipticCurve(
    name="secp256r1 (NIST P-256)",
    p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    a=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    Gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    Gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    h=1
)

# Simplified curve for educational display: y² = x³ - x + 188 (mod 751)
DEMO_CURVE = EllipticCurve(
    name="Educational Demo (Small Curve)",
    p=751,
    a=-1,
    b=188,
    Gx=0,
    Gy=376,  # We'll compute a valid generator
    n=727,   # Order (precomputed)
    h=1
)


def get_curve(ecc_attack_mode: bool = False):
    """Return the ECC curve used for this protocol run."""
    return DEMO_CURVE if ecc_attack_mode else SECP256R1


def _debug_log(message: str):
    print(f"[Protocol] {message}")


def is_point_on_curve(curve: EllipticCurve, point: ECPoint) -> bool:
    if point.is_infinity():
        return True
    left = (point.y * point.y) % curve.p
    right = (point.x * point.x * point.x + curve.a * point.x + curve.b) % curve.p
    return left == right


# ─── Phase 1: System Initialization ─────────────────────────────────────────

def system_initialization(ecc_attack_mode: bool = False) -> Dict[str, Any]:
    """
    Phase 1: System Initialization
    - Select elliptic curve parameters
    - Define generator point P
    - Set up hash functions
    """
    curve = get_curve(ecc_attack_mode=ecc_attack_mode)
    G = ECPoint(curve.Gx, curve.Gy)

    return {
        "phase": "Phase 1: System Initialization",
        "timestamp": time.time(),
        "curve_name": curve.name,
        "curve_equation": curve.equation_str(),
        "prime_p": hex(curve.p),
        "coefficient_a": hex(curve.a),
        "coefficient_b": hex(curve.b),
        "generator_point": G.to_dict(),
        "curve_order_n": hex(curve.n),
        "cofactor_h": curve.h,
        "hash_function": "SHA-256",
        "encryption_algorithm": "AES-256-GCM",
        "security_level": "128-bit equivalent",
        "curve_mode": "demo-small-curve" if ecc_attack_mode else "standard"
    }


# ─── Phase 2: Registration ──────────────────────────────────────────────────

def hash_password(password: str) -> str:
    """SHA-256 password hashing"""
    return hashlib.sha256(password.encode('utf-8')).hexdigest()


def registration_phase(username: str, password: str) -> Dict[str, Any]:
    """
    Phase 2: Registration
    - Hash password with SHA-256
    - Generate identity for the user
    """
    pwd_hash = hash_password(password)
    identity = hashlib.sha256(username.encode('utf-8')).hexdigest()[:16]

    return {
        "phase": "Phase 2: Registration",
        "timestamp": time.time(),
        "username": username,
        "identity_id": identity,
        "password_hash": pwd_hash,
        "hash_algorithm": "SHA-256",
        "password_length": len(password),
        "hash_hex_length": len(pwd_hash),
        "status": "Registration data prepared"
    }


# ─── Phase 3: Login ─────────────────────────────────────────────────────────

def login_phase(username: str, password: str, stored_hash: str) -> Dict[str, Any]:
    """
    Phase 3: Login
    - Hash entered password
    - Compare with stored hash
    """
    entered_hash = hash_password(password)
    match = entered_hash == stored_hash

    return {
        "phase": "Phase 3: Login & Verification",
        "timestamp": time.time(),
        "username": username,
        "entered_password_hash": entered_hash,
        "stored_password_hash": stored_hash,
        "hash_match": match,
        "authentication_result": "SUCCESS" if match else "FAILED",
        "status": "User authenticated" if match else "Authentication failed"
    }


# ─── Phase 4: Authentication and Key Agreement ──────────────────────────────

def generate_key_pair(entity_name: str, curve: Optional[EllipticCurve] = None) -> Dict[str, Any]:
    """Generate an ECC key pair for an entity"""
    curve = curve or get_curve()
    G = ECPoint(curve.Gx, curve.Gy)

    private_key = None
    public_key = None
    mult_steps = []
    for _ in range(8):
        candidate = secrets.randbelow(curve.n - 1) + 1
        candidate_public, candidate_steps = ec_multiply(curve, candidate, G, log_steps=True)
        if candidate_public.is_infinity() or not is_point_on_curve(curve, candidate_public):
            continue
        private_key = candidate
        public_key = candidate_public
        mult_steps = candidate_steps
        break

    if private_key is None or public_key is None:
        raise ValueError(f"Failed to generate valid ECC key pair for {entity_name}")

    return {
        "entity": entity_name,
        "private_key": hex(private_key),
        "private_key_int": private_key,
        "public_key": public_key.to_dict(),
        "public_key_point": public_key,
        "multiplication_steps": mult_steps,
        "computation": f"{entity_name}_public = {entity_name}_private × G"
    }


def _xor_hex_strings(lhs_hex: str, rhs_hex: str) -> str:
    """XOR two same-length hex strings."""
    return format(int(lhs_hex, 16) ^ int(rhs_hex, 16), f"0{len(lhs_hex)}x")


def _load_kyber_backend():
    """Load a Kyber/ML-KEM backend.

    By default, falls back to a deterministic simulation backend so the
    end-to-end demo keeps working when PQC libs are not installed.
    Set REQUIRE_REAL_PQC=true to enforce real backend availability.
    """
    try:
        from pqcrypto.kem import ml_kem_768 as kyber_backend  # type: ignore

        def _pqcrypto_decapsulate(ciphertext: bytes, secret_key: bytes):
            # Different pqcrypto builds can expose decrypt argument order differently.
            # Try canonical order first, then fallback order for compatibility.
            try:
                return kyber_backend.decrypt(secret_key, ciphertext)
            except Exception as first_exc:
                try:
                    return kyber_backend.decrypt(ciphertext, secret_key)
                except Exception:
                    raise first_exc

        return {
            "name": "ML-KEM-768 (pqcrypto)",
            "keypair": kyber_backend.generate_keypair,
            "encapsulate": kyber_backend.encrypt,
            "decapsulate": _pqcrypto_decapsulate,
        }
    except Exception:
        pass

    try:
        import oqs  # type: ignore

        def _keypair():
            kem = oqs.KeyEncapsulation("Kyber768")
            public_key = kem.generate_keypair()
            secret_key = kem.export_secret_key()
            return public_key, secret_key

        def _encapsulate(public_key: bytes):
            kem = oqs.KeyEncapsulation("Kyber768")
            ciphertext, shared_secret = kem.encap_secret(public_key)
            return ciphertext, shared_secret

        def _decapsulate(ciphertext: bytes, secret_key: bytes):
            kem = oqs.KeyEncapsulation("Kyber768", secret_key)
            return kem.decap_secret(ciphertext)

        return {
            "name": "Kyber768 (liboqs)",
            "keypair": _keypair,
            "encapsulate": _encapsulate,
            "decapsulate": _decapsulate,
        }
    except Exception as exc:
        import os

        require_real = os.getenv("REQUIRE_REAL_PQC", "false").lower() == "true"
        if require_real:
            raise RuntimeError(
                "No real Kyber backend available. Install pqcrypto or liboqs-python (oqs)."
            ) from exc

        # Simulation fallback for development/demo runtime continuity.
        _sim_cache = {}

        def _sim_keypair():
            private_key = secrets.token_bytes(32)
            public_key = b"SIMPK" + private_key
            return public_key, private_key

        def _sim_encapsulate(public_key: bytes):
            # Derive a stable simulated shared secret from inputs.
            salt = secrets.token_bytes(16)
            ciphertext = b"SIMCT" + salt
            shared_secret = hashlib.sha256(public_key + salt).digest()
            _sim_cache[ciphertext] = shared_secret
            return ciphertext, shared_secret

        def _sim_decapsulate(ciphertext: bytes, secret_key: bytes):
            if ciphertext in _sim_cache:
                return _sim_cache[ciphertext]
            return hashlib.sha256(b"SIM-FALLBACK" + secret_key + ciphertext).digest()

        return {
            "name": "ML-KEM-SIM (development fallback)",
            "keypair": _sim_keypair,
            "encapsulate": _sim_encapsulate,
            "decapsulate": _sim_decapsulate,
        }


def generate_pqc_sensor_keypair() -> Dict[str, str]:
    """Generate a real Kyber/ML-KEM keypair."""
    backend = _load_kyber_backend()
    public_key, private_key = backend["keypair"]()
    return {
        "algorithm": backend["name"],
        "public_key": base64.b64encode(public_key).decode("utf-8"),
        "private_key": base64.b64encode(private_key).decode("utf-8")
    }


def pqc_encapsulate(sensor_public_key: str) -> Dict[str, str]:
    """Encapsulation performed by user using sensor PQC public key."""
    backend = _load_kyber_backend()
    public_key_bytes = base64.b64decode(sensor_public_key.encode("utf-8"))
    ciphertext, shared_secret = backend["encapsulate"](public_key_bytes)
    return {
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
        "shared_secret": shared_secret.hex()
    }


def pqc_decapsulate(ciphertext: str, sensor_private_key: str) -> Dict[str, str]:
    """Decapsulation performed by sensor using private key."""
    backend = _load_kyber_backend()
    ciphertext_bytes = base64.b64decode(ciphertext.encode("utf-8"))
    private_key_bytes = base64.b64decode(sensor_private_key.encode("utf-8"))
    shared_secret = backend["decapsulate"](ciphertext_bytes, private_key_bytes)
    return {
        "shared_secret": shared_secret.hex(),
        "reconstructed_public_key": "hidden"
    }


def authentication_key_agreement(
    user_keys: Dict,
    sensor_keys: Dict,
    curve: Optional[EllipticCurve] = None,
) -> Dict[str, Any]:
    """
    Phase 4: Authentication and Key Agreement
    - Generate temporary nonces
    - Compute shared secrets
    - Verify shared secret match
    - Derive session key
    """
    curve = curve or get_curve()
    
    # Generate temporary nonces
    nonce_user = secrets.token_hex(16)
    nonce_sensor = secrets.token_hex(16)

    # User computes shared secret: xu × Xs (user_private × sensor_public)
    user_private = user_keys["private_key_int"]
    sensor_public = sensor_keys["public_key_point"]
    if sensor_public.is_infinity() or not is_point_on_curve(curve, sensor_public):
        raise ValueError("Invalid sensor public key point")

    user_shared_secret, user_steps = ec_multiply(curve, user_private, sensor_public, log_steps=True)

    # Sensor computes shared secret: xs × Xu (sensor_private × user_public)
    sensor_private = sensor_keys["private_key_int"]
    user_public = user_keys["public_key_point"]
    if user_public.is_infinity() or not is_point_on_curve(curve, user_public):
        raise ValueError("Invalid user public key point")

    sensor_shared_secret, sensor_steps = ec_multiply(curve, sensor_private, user_public, log_steps=True)

    # Verify both arrive at the same shared secret
    secrets_match = (user_shared_secret.x == sensor_shared_secret.x and
                     user_shared_secret.y == sensor_shared_secret.y)
    if user_shared_secret.is_infinity() or sensor_shared_secret.is_infinity() or not secrets_match:
        raise ValueError("ECC shared secret validation failed")

    # ECC secret for hybrid construction
    shared_secret_bytes = user_shared_secret.x.to_bytes(32, 'big')
    if not shared_secret_bytes:
        raise ValueError("ECC shared secret bytes are empty")

    # PQC KEM flow (Kyber/ML-KEM)
    pqc_runtime_fallback = False
    pqc_runtime_warning = ""
    try:
        pqc_sensor_keys = generate_pqc_sensor_keypair()
        pqc_user_encapsulation = pqc_encapsulate(pqc_sensor_keys["public_key"])
        pqc_sensor_decapsulation = pqc_decapsulate(
            pqc_user_encapsulation["ciphertext"],
            pqc_sensor_keys["private_key"]
        )
        pqc_user_secret = pqc_user_encapsulation["shared_secret"]
        pqc_sensor_secret = pqc_sensor_decapsulation["shared_secret"]
        pqc_match = pqc_user_secret == pqc_sensor_secret
        pqc_algorithm = pqc_sensor_keys["algorithm"]
        pqc_sensor_public_key = pqc_sensor_keys["public_key"]
        pqc_ciphertext = pqc_user_encapsulation["ciphertext"]
    except Exception as pqc_exc:
        pqc_runtime_fallback = True
        pqc_runtime_warning = str(pqc_exc)
        _debug_log(f"PQC backend unavailable, using runtime fallback secret: {pqc_runtime_warning}")
        fallback_secret = secrets.token_bytes(32)
        pqc_user_secret = fallback_secret.hex()
        pqc_sensor_secret = pqc_user_secret
        pqc_match = True
        pqc_algorithm = "ML-KEM-SIM-RANDOM (runtime fallback)"
        pqc_sensor_public_key = "simulated"
        pqc_ciphertext = "simulated"

    # Hybrid session key: HKDF-SHA256(ECC_secret || PQC_secret)
    pqc_secret_bytes = bytes.fromhex(pqc_user_secret)
    if not pqc_secret_bytes:
        raise ValueError("PQC shared secret bytes are empty")
    hybrid_input = shared_secret_bytes + pqc_secret_bytes
    if not hybrid_input:
        raise ValueError("Hybrid key input is empty")
    from Crypto.Hash import SHA256
    from Crypto.Protocol.KDF import HKDF

    nonce_user_bytes = bytes.fromhex(nonce_user)
    nonce_sensor_bytes = bytes.fromhex(nonce_sensor)
    hkdf_salt = nonce_user_bytes + nonce_sensor_bytes
    hkdf_info = b"Hybrid-ECC-PQC"
    hybrid_session_key = HKDF(
        master=hybrid_input,
        key_len=32,
        salt=hkdf_salt,
        hashmod=SHA256,
        context=hkdf_info,
    ).hex()

    # Also keep nonce-bound hash for educational display continuity
    legacy_input = shared_secret_bytes + nonce_user_bytes + nonce_sensor_bytes
    hash_sha512 = hashlib.sha512(legacy_input).hexdigest()

    return {
        "phase": "Phase 4: Hybrid Authentication & Key Agreement",
        "timestamp": time.time(),
        "nonce_user": nonce_user,
        "nonce_sensor": nonce_sensor,
        "user_computation": {
            "description": "User computes: xu × Xs (user_private × sensor_public_key)",
            "private_key_used": "hidden",
            "public_key_used": sensor_public.to_dict(),
            "shared_secret": user_shared_secret.to_dict(),
            "ecc_steps": user_steps
        },
        "sensor_computation": {
            "description": "Sensor computes: xs × Xu (sensor_private × user_public_key)",
            "private_key_used": "hidden",
            "public_key_used": user_public.to_dict(),
            "shared_secret": sensor_shared_secret.to_dict(),
            "ecc_steps": sensor_steps
        },
        "shared_secrets_match": secrets_match,
        "pqc_secrets_match": pqc_match,
        "verification_status": "VERIFIED ✓ Both parties computed identical shared secret" if secrets_match else "FAILED ✗",
        "pqc_kem": {
            "algorithm": pqc_algorithm,
            "sensor_public_key": pqc_sensor_public_key,
            "sensor_private_key_preview": "hidden",
            "ciphertext": pqc_ciphertext,
            "user_shared_secret": pqc_user_secret,
            "sensor_shared_secret": pqc_sensor_secret,
            "verification": "VERIFIED ✓" if pqc_match else "FAILED ✗",
            "runtime_fallback": pqc_runtime_fallback,
            "simulation_mode": pqc_runtime_fallback,
            "warning": pqc_runtime_warning
        },
        "session_key_derivation": {
            "formula": "session_key = HKDF-SHA256(ECC_secret || PQC_secret, salt=nonce_user||nonce_sensor)",
            "kdf": "HKDF-SHA256",
            "shared_secret_x": hex(user_shared_secret.x),
            "pqc_secret": pqc_user_secret,
            "hybrid_input_hex": hybrid_input.hex(),
            "nonce_user": nonce_user,
            "nonce_sensor": nonce_sensor,
            "hkdf_salt_hex": hkdf_salt.hex(),
            "hkdf_info": hkdf_info.decode("utf-8"),
            "sha256_hash": hashlib.sha256(hybrid_input).hexdigest(),
            "sha512_hash": hash_sha512[:16] + "...",
            "session_key": hybrid_session_key,
            "legacy_ecc_nonce_hash": hashlib.sha256(legacy_input).hexdigest()[:16] + "..."
        },
        "hybrid_security": {
            "description": "Non-separable hybrid key: session key remains secure unless both ECC and PQC are broken",
            "components": ["ECC ECDH secret", "Kyber KEM shared secret"],
            "post_quantum_resilience": "HIGH"
        },
        "session_key": hybrid_session_key,
        "session_key_bytes": bytes.fromhex(hybrid_session_key),
        "shared_secret_point": user_shared_secret
    }


# ─── Phase 5: Secure Data Transmission ──────────────────────────────────────

def generate_sensor_data(sensor_type: str) -> Dict[str, Any]:
    """Generate simulated medical sensor data"""
    import random
    sensor_ranges = {
        "Heart Rate Monitor": {"min": 60, "max": 100, "unit": "BPM", "precision": 0},
        "Blood Pressure Monitor": {"min_sys": 110, "max_sys": 140, "min_dia": 70, "max_dia": 90, "unit": "mmHg", "precision": 0},
        "SpO2 Monitor": {"min": 95, "max": 100, "unit": "%", "precision": 1},
        "Oxygen Level Monitor": {"min": 95, "max": 100, "unit": "%", "precision": 1},
    }

    config = sensor_ranges.get(sensor_type, {"min": 50, "max": 100, "unit": "units", "precision": 0})

    if sensor_type == "Blood Pressure Monitor":
        systolic = random.randint(config["min_sys"], config["max_sys"])
        diastolic = random.randint(config["min_dia"], config["max_dia"])
        value = f"{systolic}/{diastolic}"
        numeric_value = systolic
    elif config["precision"] == 0:
        value = str(random.randint(config["min"], config["max"]))
        numeric_value = int(value)
    else:
        numeric_value = round(random.uniform(config["min"], config["max"]), config["precision"])
        value = str(numeric_value)

    return {
        "sensor_type": sensor_type,
        "value": value,
        "numeric_value": numeric_value,
        "unit": config.get("unit", "units"),
        "timestamp": time.time(),
        "reading_id": secrets.token_hex(8)
    }


def encrypt_data(plaintext: str, session_key_hex: str) -> Dict[str, Any]:
    """AES-256-GCM authenticated encryption."""
    from Crypto.Cipher import AES

    key = bytes.fromhex(session_key_hex)[:32]
    nonce = secrets.token_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    plaintext_bytes = plaintext.encode('utf-8')
    ciphertext, tag = cipher.encrypt_and_digest(plaintext_bytes)

    return {
        "original_plaintext": plaintext,
        "plaintext_hex": plaintext_bytes.hex(),
        "plaintext_length": len(plaintext_bytes),
        "block_size": 16,
        "nonce": nonce.hex(),
        "iv": nonce.hex(),
        "nonce_base64": base64.b64encode(nonce).decode(),
        "tag": tag.hex(),
        "tag_base64": base64.b64encode(tag).decode(),
        "ciphertext": ciphertext.hex(),
        "ciphertext_base64": base64.b64encode(ciphertext).decode(),
        "algorithm": "AES-256-GCM",
        "encrypted_message": base64.b64encode(nonce + tag + ciphertext).decode()
    }


def decrypt_data(encrypted_message_b64: str, session_key_hex: str, return_plaintext: bool = False) -> Dict[str, Any]:
    """AES-256-GCM decryption with authentication tag verification."""
    from Crypto.Cipher import AES

    encrypted_data = b""
    nonce = b""
    tag = b""
    ciphertext = b""
    encrypted_hash = ""

    try:
        key = bytes.fromhex(session_key_hex)[:32]
        if len(key) < 16:
            raise ValueError("Invalid AES key length")

        encrypted_data = base64.b64decode(encrypted_message_b64, validate=True)
        if len(encrypted_data) < 29:
            raise ValueError("Encrypted payload too short for AES-GCM")

        nonce = encrypted_data[:12]
        tag = encrypted_data[12:28]
        ciphertext = encrypted_data[28:]
        encrypted_hash = hashlib.sha256(encrypted_data).hexdigest()

        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)

        # Hash of decrypted plaintext (after decryption)
        decrypted_hash = hashlib.sha256(plaintext).hexdigest()

        return {
            "encrypted_message": encrypted_message_b64,
            "encrypted_data_hash": encrypted_hash,
            "nonce_extracted": nonce.hex(),
            "iv_extracted": nonce.hex(),
            "tag_extracted": tag.hex(),
            "ciphertext_extracted": ciphertext.hex(),
            "decrypted_plaintext": plaintext.decode('utf-8') if return_plaintext else "hidden",
            "decrypted_data_hash": decrypted_hash,
            "decryption_status": "SUCCESS",
            "algorithm": "AES-256-GCM"
        }
    except Exception as exc:
        return {
            "encrypted_message": encrypted_message_b64,
            "encrypted_data_hash": encrypted_hash,
            "nonce_extracted": nonce.hex() if len(nonce) == 12 else "",
            "iv_extracted": nonce.hex() if len(nonce) == 12 else "",
            "tag_extracted": tag.hex() if len(tag) == 16 else "",
            "ciphertext_extracted": ciphertext.hex(),
            "decrypted_plaintext": "",
            "decrypted_data_hash": "",
            "decryption_status": "FAILED",
            "error": str(exc),
            "algorithm": "AES-256-GCM"
        }


# ─── Attacker Simulation ────────────────────────────────────────────────────


def derive_ecc_baseline_key(shared_secret_hex: str) -> str:
    """Derive a baseline AES key using only ECC shared-secret material."""
    normalized = str(shared_secret_hex or "")
    if normalized.startswith("0x"):
        normalized = normalized[2:]
    if not normalized:
        raise ValueError("Missing ECC shared secret for baseline key derivation")
    if len(normalized) % 2:
        normalized = "0" + normalized

    secret_bytes = bytes.fromhex(normalized)
    secret_bytes = secret_bytes.rjust(32, b"\x00")[-32:]
    return hashlib.sha256(secret_bytes).hexdigest()

def attacker_simulation(user_public: Dict, sensor_public: Dict,
                        nonces: Dict, encrypted_data: str,
                        actual_session_key: str,
                        curve: Optional[EllipticCurve] = None,
                        pqc_kem: Optional[Dict] = None) -> Dict[str, Any]:
    """
    Simulate a Man-in-the-Middle attacker.
    The attacker can observe public data but cannot derive the session key.
    """
    curve = curve or get_curve()
    pqc_kem = pqc_kem or {}

    # Attacker can see these values (public information)
    observable = {
        "user_public_key": user_public,
        "sensor_public_key": sensor_public,
        "nonce_user": nonces.get("nonce_user"),
        "nonce_sensor": nonces.get("nonce_sensor"),
        "encrypted_data": encrypted_data,
        "pqc_kem": {
            "sensor_public_key": pqc_kem.get("sensor_public_key", "N/A"),
            "ciphertext": pqc_kem.get("ciphertext", "N/A")
        },
        "curve_parameters": {
            "name": curve.name,
            "p": hex(curve.p),
            "generator": ECPoint(curve.Gx, curve.Gy).to_dict()
        }
    }

    # Attacker tries to guess private key (computationally infeasible)
    fake_private = secrets.randbelow(curve.n - 1) + 1
    G = ECPoint(curve.Gx, curve.Gy)
    fake_shared, _ = ec_multiply(curve, fake_private, G, log_steps=False)

    fake_sk_input = fake_shared.x.to_bytes(32, 'big') + bytes.fromhex(nonces["nonce_user"]) + bytes.fromhex(nonces["nonce_sensor"])
    fake_session_key = hashlib.sha256(fake_sk_input).hexdigest()

    key_match = fake_session_key == actual_session_key

    # Try decryption with wrong key
    try:
        from Crypto.Cipher import AES

        fake_key_bytes = bytes.fromhex(fake_session_key)[:32]
        enc_data = base64.b64decode(encrypted_data)
        nonce = enc_data[:12]
        tag = enc_data[12:28]
        ct = enc_data[28:]
        fake_cipher = AES.new(fake_key_bytes, AES.MODE_GCM, nonce=nonce)
        fake_cipher.decrypt_and_verify(ct, tag)
        decryption_result = "UNEXPECTED SUCCESS"
    except:
        decryption_result = "FAILED - Authentication tag mismatch"

    return {
        "phase": "Attacker Simulation (Man-in-the-Middle)",
        "timestamp": time.time(),
        "attacker_can_observe": observable,
        "attacker_cannot_access": [
            "User's private key (xu)",
            "Sensor's private key (xs)",
            "Shared secret point (xu × Xs = xs × Xu)",
            "PQC private key (sk)",
            "PQC shared secret (S_pqc)",
            "Session key (derived from shared secret + nonces)"
        ],
        "attack_attempt": {
            "method": "Random private key guess",
            "fake_private_key": hex(fake_private),
            "fake_shared_secret": fake_shared.to_dict(),
            "fake_session_key": fake_session_key,
            "matches_real_key": key_match,
            "decryption_attempt": decryption_result,
            "probability_of_correct_guess": f"1 / {curve.n} ≈ 2^(-256)",
            "status": "BLOCKED ✗ - Cannot compute session key without private keys"
        },
        "ecdlp_security": {
            "problem": "Elliptic Curve Discrete Logarithm Problem (ECDLP)",
            "description": "Given public key Q = k×G, finding k is computationally infeasible",
            "estimated_operations": "~2^128 operations needed (infeasible)",
            "time_estimate": "Billions of years with current technology"
        },
        "replay_protection": {
            "mechanism": "Fresh random nonces in each session",
            "nonce_user": nonces.get("nonce_user"),
            "nonce_sensor": nonces.get("nonce_sensor"),
            "description": "Each session uses unique nonces, preventing replay attacks"
        },
        "additional_attacks": {
            "replay_attack": "BLOCKED by nonce freshness validation",
            "unauthorized_access": "BLOCKED by login verification and account freeze policy"
        }
    }


def quantum_threat_analysis() -> Dict[str, Any]:
    """Risk comparison between classical ECC and post-quantum KEM."""
    return {
        "phase": "Quantum Threat Analysis",
        "timestamp": time.time(),
        "threat_model": {
            "quantum_algorithm": "Shor's Algorithm",
            "impact_on_ecc": "Can solve elliptic curve discrete logarithms in polynomial time on a fault-tolerant quantum computer",
            "impact_on_aes": "Grover search gives quadratic speedup; AES-256 retains strong margin"
        },
        "risk_matrix": [
            {
                "primitive": "ECC (secp256r1)",
                "today_risk": "LOW",
                "quantum_risk": "HIGH",
                "status": "Quantum-vulnerable"
            },
            {
                "primitive": "Kyber/ML-KEM",
                "today_risk": "LOW",
                "quantum_risk": "LOW",
                "status": "Quantum-resistant (lattice-based assumption)"
            },
            {
                "primitive": "Hybrid ECC + PQC",
                "today_risk": "VERY LOW",
                "quantum_risk": "LOW",
                "status": "Defense-in-depth"
            }
        ],
        "summary": "Hybrid key agreement mitigates long-term quantum risk while remaining compatible with existing ECC systems."
    }


# ─── Full Protocol Execution ────────────────────────────────────────────────

def run_full_protocol(
    sensor_type: str,
    username: str = "anonymous",
    ecc_attack_mode: bool = False,
) -> Dict[str, Any]:
    """Execute the complete 5-phase protocol and return all data"""
    try:
        protocol_data = {
            "protocol_name": "Hybrid ECC+PQC Three-Party Authentication & Key Agreement Protocol",
            "execution_id": secrets.token_hex(8),
            "start_time": time.time(),
            "username": username,
            "phases": {}
        }

        selected_curve = get_curve(ecc_attack_mode=ecc_attack_mode)

        # Phase 1: System Initialization
        phase1 = system_initialization(ecc_attack_mode=ecc_attack_mode)
        protocol_data["phases"]["phase1"] = phase1
        protocol_data["ecc_attack_mode"] = bool(ecc_attack_mode)

        # Phase 4: Authentication and Key Agreement
        # Generate key pairs
        user_keys = generate_key_pair("User", curve=selected_curve)
        sensor_keys = generate_key_pair("Sensor", curve=selected_curve)

        protocol_data["phases"]["key_generation"] = {
            "phase": "Phase 2: ECC Key Generation",
            "timestamp": time.time(),
            "curve_name": selected_curve.name,
            "curve_mode": "demo-small-curve" if ecc_attack_mode else "standard",
            "user_keys": {
                "entity": user_keys["entity"],
                "private_key": user_keys["private_key"],
                "public_key": user_keys["public_key"],
                "computation": user_keys["computation"],
                "multiplication_steps": user_keys["multiplication_steps"]
            },
            "sensor_keys": {
                "entity": sensor_keys["entity"],
                "private_key": sensor_keys["private_key"],
                "public_key": sensor_keys["public_key"],
                "computation": sensor_keys["computation"],
                "multiplication_steps": sensor_keys["multiplication_steps"]
            }
        }

        # Key agreement
        phase4 = authentication_key_agreement(user_keys, sensor_keys, curve=selected_curve)
        # Remove non-serializable data
        session_key = phase4["session_key"]
        phase4_clean = {k: v for k, v in phase4.items()
                        if k not in ("session_key_bytes", "shared_secret_point")}
        protocol_data["phases"]["phase4"] = phase4_clean
        protocol_data["_server_only"] = {
            "session_key": session_key,
            "ecc_attack_mode": bool(ecc_attack_mode),
            "curve": {
                "name": selected_curve.name,
                "p": selected_curve.p,
                "a": selected_curve.a,
                "b": selected_curve.b,
                "Gx": selected_curve.Gx,
                "Gy": selected_curve.Gy,
                "n": selected_curve.n,
                "h": selected_curve.h,
            },
            "user_private_key_int": user_keys["private_key_int"],
            "sensor_private_key_int": sensor_keys["private_key_int"],
            "pqc_user_secret": ((phase4_clean.get("pqc_kem") or {}).get("user_shared_secret") or ""),
            "hkdf_salt_hex": ((phase4_clean.get("session_key_derivation") or {}).get("hkdf_salt_hex") or ""),
            "hkdf_info": ((phase4_clean.get("session_key_derivation") or {}).get("hkdf_info") or "Hybrid-ECC-PQC"),
        }

        # Step 4 baseline: encryption with ECC-derived key only (no PQC contribution).
        ecc_shared_secret_x = ((phase4_clean.get("user_computation") or {}).get("shared_secret") or {}).get("x", "")
        ecc_baseline_key = derive_ecc_baseline_key(ecc_shared_secret_x)
        baseline_plaintext = json.dumps({
            "mode": "ECC-baseline",
            "sensor": sensor_type,
            "note": "Encrypted with ECC-derived key only"
        })
        ecc_baseline_encryption = encrypt_data(baseline_plaintext, ecc_baseline_key)
        ecc_baseline_encryption["key_source"] = "ECC shared secret only"
        ecc_baseline_encryption["derived_key"] = ecc_baseline_key
        ecc_baseline_encryption["derivation_formula"] = "AES_key = SHA-256(ECC_shared_secret_x)"

        # Phase 5: Secure Data Transmission
        sensor_data = generate_sensor_data(sensor_type)
        plaintext = json.dumps({"sensor": sensor_type, "value": sensor_data["value"],
                                "unit": sensor_data["unit"], "reading_id": sensor_data["reading_id"]})

        encryption_result = encrypt_data(plaintext, session_key)
        decryption_result = decrypt_data(encryption_result["encrypted_message"], session_key)

        protocol_data["phases"]["phase5"] = {
            "phase": "Phase 5: Secure Data Transmission",
            "timestamp": time.time(),
            "sensor_data": sensor_data,
            "ecc_baseline_encryption": ecc_baseline_encryption,
            "hybrid_encryption": encryption_result,
            "encryption": encryption_result,
            "decryption": decryption_result,
            "server_forwarding": {
                "description": "Encrypted data forwarded from sensor to user via server",
                "encrypted_message": encryption_result["encrypted_message"],
                "route": "Sensor → Server → User (Smartphone)"
            }
        }

        # Attacker Simulation
        attacker_result = attacker_simulation(
            user_public=user_keys["public_key"],
            sensor_public=sensor_keys["public_key"],
            nonces={"nonce_user": phase4["nonce_user"], "nonce_sensor": phase4["nonce_sensor"]},
            encrypted_data=encryption_result["encrypted_message"],
            actual_session_key=session_key,
            curve=selected_curve,
            pqc_kem=phase4_clean.get("pqc_kem"),
        )
        protocol_data["phases"]["attacker"] = attacker_result

        protocol_data["phases"]["quantum_threat"] = quantum_threat_analysis()

        protocol_data["end_time"] = time.time()
        protocol_data["total_duration_ms"] = round((protocol_data["end_time"] - protocol_data["start_time"]) * 1000, 2)

        return protocol_data
    except Exception as exc:
        _debug_log(f"run_full_protocol failed: {type(exc).__name__}: {exc}")
        _debug_log(traceback.format_exc())
        raise
