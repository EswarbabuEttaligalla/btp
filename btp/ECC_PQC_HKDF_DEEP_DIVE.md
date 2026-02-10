# 🔐 DEEP DIVE: ECC, PQC, and Hybrid HKDF Explained

**A complete technical explanation for your evaluation**

---

## **PART 1: ELLIPTIC CURVE CRYPTOGRAPHY (ECC) - What It Does**

### **The Mathematics Behind ECC**

ECC is based on the **Elliptic Curve Equation**:
```
y² = x³ + ax + b (mod p)
```

**What this means:**
- We have a curve drawn on a grid with very large prime number `p`
- Points on this curve follow special arithmetic rules
- We use the curve to create secrets that are mathematically linked but extremely hard to reverse

### **Your System Uses: NIST P-256 (secp256r1)**

This is the standard curve used in real banking, authentication, etc.

**Parameters:**
- **Prime (p):** A 256-bit number (enormously large)
- **Generator Point (G):** A special starting point on the curve
- **Order (n):** How many unique points can be generated (also enormous)

```
In your code:
p = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
   (115792089210356248762697446949255043945 in decimal)

G = Point (base point for key generation)
n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
   (order - max values before repeating)
```

### **How ECC Key Generation Works**

#### **Step 1: Private Key**
```
Private Key = Random integer from 1 to n-1

Example (scaled down):
private_key = 12345

Your system:
private_key = random_integer_between(1, n)
           = some 256-bit number
```

#### **Step 2: Public Key**
```
Public Key = private_key × G  (scalar multiplication on curve)

In your system:
user_public_key = user_private_key × G
sensor_public_key = sensor_private_key × G
```

**What's happening:**
- Take the generator point G
- Add it to itself `private_key` number of times using special elliptic curve addition
- The result is the public key point

**Example with small numbers:**
```
If private = 5 and G = (x, y):
Public = 5 × G = G + G + G + G + G
               = add G to itself 5 times on the curve
               = some_point_on_curve
```

**In your system's code:**
```python
def generate_key_pair(entity_name: str, curve):
    # Generate random private key
    private_key = secrets.randbelow(curve.n - 1) + 1  # Random from 1 to n-1
    
    # Compute public key = private_key × G using double-and-add algorithm
    public_key, steps = ec_multiply(curve, private_key, G)
    
    # Returns both keys (private key kept secret, public key shared)
```

### **How ECC Key Agreement Works (ECDH)**

Once both parties have key pairs:

#### **User's Perspective:**
```
User has:
  - user_private (secret)
  - user_public = user_private × G

User receives:
  - sensor_public (from sensor)

User computes shared secret:
  shared_secret = user_private × sensor_public
```

#### **Sensor's Perspective:**
```
Sensor has:
  - sensor_private (secret)
  - sensor_public = sensor_private × G

Sensor receives:
  - user_public (from user)

Sensor computes shared secret:
  shared_secret = sensor_private × user_public
```

#### **The Magic: Both Get the Same Secret**
```
Mathematically:
user_private × sensor_public 
  = user_private × (sensor_private × G)
  = (user_private × sensor_private) × G         [distributive property]
  = (sensor_private × user_private) × G         [commutative]
  = sensor_private × (user_private × G)
  = sensor_private × user_public

Therefore:
User's computed secret = Sensor's computed secret ✓
```

**In your code:**
```python
# User computes
user_shared_secret = user_private × sensor_public_point

# Sensor computes
sensor_shared_secret = sensor_private × user_public_point

# Verify they match
secrets_match = (user_shared_secret == sensor_shared_secret)
```

### **Why ECC is Secure (Classically)**

The security depends on the **Elliptic Curve Discrete Logarithm Problem (ECDLP):**

```
Given:  Q = k × P (public key = private × generator)
Find:   k (the private key)

Classically: INFEASIBLE with current computers
- Would need ~2^128 operations (billions of years)
- No known polynomial algorithm

BUT with Quantum Computers:
- Shor's algorithm solves it in polynomial time
- Private key can be extracted in hours!
```

### **What Your Code Shows About ECC**

Your `ecc_protocol.py` implements:

1. **Point Addition** - Add two points on curve
2. **Point Doubling** - Add a point to itself
3. **Scalar Multiplication** - Multiply point by integer (your private key)

```python
def ec_add(curve, P, Q):
    """Add two points on elliptic curve"""
    # Mathematically complex but computable
    # Uses modular arithmetic to stay on curve
    # Result is another point on the curve

def ec_multiply(curve, k, P):
    """Scalar multiply k × P using double-and-add algorithm"""
    # Start with result = point_at_infinity
    # For each bit in k from right to left:
    #   if bit is 1: result = result + P
    #   double P for next bit
    # Returns final result point
```

---

## **PART 2: POST-QUANTUM CRYPTOGRAPHY (PQC) - What It Does**

### **The Problem: Quantum Computers**

**Threat Timeline:**
```
Today (2026):
  - Quantum computers exist but small
  - Can't break ECC yet
  - But: "Harvest Now, Decrypt Later" attack possible
    → Attackers store encrypted data today
    → In 10-15 years, decrypt it with quantum computer
    → Your medical data compromised retroactively!

Your System Solves This:
  - Use PQC NOW
  - Encrypted data secure FOREVER (even against quantum)
  - No "harvest now, decrypt later" risk
```

### **Why Current Quantum Algorithms Are a Threat**

**Shor's Algorithm:**
```
Input:  Public key Q (based on hard discrete log problem)
Time:   Polynomial time on quantum computer
        (classical: 2^256 operations = impossible)
        (quantum: polynomial = minutes)
Output: Private key k

All ECC/RSA breaks in minutes!
```

**Solution:** Use cryptography that Shor's algorithm doesn't solve

### **Your System Uses: ML-KEM (Kyber 768)**

ML-KEM is the **NIST-standardized post-quantum key encapsulation mechanism** based on lattice cryptography.

**How it works:**

#### **Key Generation Phase:**
```python
def generate_pqc_sensor_keypair():
    """Generate ML-KEM keypair"""
    backend = _load_kyber_backend()
    public_key, private_key = backend["keypair"]()
    # public_key: ~1184 bytes (lattice-based)
    # private_key: ~2400 bytes (lattice-based)
```

**What's happening mathematically:**
- Create a random **lattice** (a grid of points in high-dimensional space)
- Generating private/public key is based on **lattice problems** that are hard for both classical AND quantum computers
- Shor's algorithm doesn't work on lattices

#### **Encapsulation Phase (User side):**
```python
def pqc_encapsulate(sensor_public_key):
    """User uses sensor's PQC public key to create shared secret"""
    backend = _load_kyber_backend()
    ciphertext, shared_secret = backend["encapsulate"](sensor_public_key_bytes)
    
    return {
        "ciphertext": ciphertext,           # ~1088 bytes
        "shared_secret": shared_secret      # 32 bytes (256 bits)
    }
```

**What's happening:**
- User creates random data
- Encapsulates it using sensor's public key
- Gets back:
  - **Ciphertext:** Encrypted random data (can be published)
  - **Shared Secret:** Random 32-byte key derived from the random data

#### **Decapsulation Phase (Sensor side):**
```python
def pqc_decapsulate(ciphertext, sensor_private_key):
    """Sensor uses private key to extract same shared secret"""
    backend = _load_kyber_backend()
    shared_secret = backend["decapsulate"](ciphertext, sensor_private_key)
    
    return {
        "shared_secret": shared_secret      # Same as user's! ✓
    }
```

**What's happening:**
- Sensor receives the ciphertext
- Uses private key to decrypt/decapsulate it
- Gets back the EXACT SAME 32-byte shared secret
- No one else can get this secret (only has ciphertext, which is public)

### **Your System's ML-KEM Implementation**

```python
# In authentication_key_agreement():

# Generate sensor's ML-KEM keys
pqc_sensor_keys = generate_pqc_sensor_keypair()
# Returns: public_key (base64), private_key (base64)

# User encapsulates
pqc_user_encapsulation = pqc_encapsulate(pqc_sensor_keys["public_key"])
# Returns: ciphertext, shared_secret (hex)

# Sensor decapsulates
pqc_sensor_decapsulation = pqc_decapsulate(
    pqc_user_encapsulation["ciphertext"],
    pqc_sensor_keys["private_key"]
)
# Returns: shared_secret (should match user's ✓)

# Verify both got same secret
pqc_match = (pqc_user_secret == pqc_sensor_secret)  # ✓ VERIFIED
```

### **Why ML-KEM is Quantum-Resistant**

```
Shor's Algorithm: ❌ Doesn't work on lattice problems
ECDLP (ECC): ✓ Vulnerable - solvable in polynomial time
LWE (Lattice): ✓ Resistant - no known polynomial algorithm

Even with quantum computer, breaking ML-KEM is still hard!
```

**Security Estimate:**
```
Quantum computer solving ML-KEM lattice:
  - Time: Billions of years (even with quantum)
  - Cost: Infeasible even for nation states
  - Status: SECURE ✓
```

### **Why Not Just Use PQC?**

Your system combines BOTH (hybrid) rather than replacing ECC. Why?

```
Arguments for hybrid approach:
✓ ECC is proven and deployed for 30+ years
✓ ML-KEM/Kyber is new (standardized 2024)
✓ Unknown unknowns in new crypto
✓ If ECC breaks → still have ML-KEM ✓
✓ If ML-KEM flaw discovered → still have ECC ✓
✓ Defense in depth > betting on one primitive

This is why NSA/NIST recommend hybrid approach!
```

---

## **PART 3: HYBRID KEY DERIVATION WITH HKDF - How They Combine**

Now the critical part: **How does HKDF combine ECC and PQC into one secure session key?**

### **The Problem: Simple Concatenation Doesn't Work**

❌ **WRONG approach:**
```
session_key = SHA256(ECC_secret || PQC_secret)

Problem:
- If either secret is weak, attacker can brute-force the combination
- Secrets are not "balanced" in the hash
- If one algorithm has a flaw, simple concatenation might still leak info
```

### **The Solution: HKDF (HMAC-based Key Derivation Function)**

**HKDF is specified in RFC 5869** and used by major systems (TLS 1.3, Signal, etc.)

**Why HKDF is better:**
```
1. Extract phase: Compress potentially weak secrets
2. Expand phase: Derive multiple keys with domain separation
3. RFC standard: Proven, audited, production-ready
```

### **How Your System Uses HKDF**

In your code:
```python
from Crypto.Protocol.KDF import HKDF
from Crypto.Hash import SHA256

# Two secrets from different sources
ECC_secret = shared_secret_bytes      # 32 bytes from ECC
PQC_secret = bytes.fromhex(pqc_user_secret)  # 32 bytes from ML-KEM

# Combine them (non-commutative order matters!)
hybrid_input = ECC_secret + PQC_secret
# = 64 bytes of mixed cryptographic material

# Create salt from nonces (randomness)
nonce_user_bytes = bytes.fromhex(nonce_user)      # 16 bytes
nonce_sensor_bytes = bytes.fromhex(nonce_sensor)  # 16 bytes
hkdf_salt = nonce_user_bytes + nonce_sensor_bytes  # 32 bytes

# Set domain-specific info
hkdf_info = b"Hybrid-ECC-PQC"  # String to ensure different purpose

# Derive session key
hybrid_session_key = HKDF(
    master=hybrid_input,           # Input: ECC_secret || PQC_secret
    key_len=32,                     # Output: 32 bytes (256 bits)
    salt=hkdf_salt,                 # Salt: random from both parties
    hashmod=SHA256,                 # Hash function: SHA-256
    context=hkdf_info,              # Domain separation: "Hybrid-ECC-PQC"
).hex()
```

### **Understanding HKDF in Detail**

HKDF has **2 phases:**

#### **Phase 1: EXTRACT (Compress the secrets)**

```
EXTRACT = HMAC-SHA256(salt, master_key)
        = HMAC-SHA256(nonce_user || nonce_sensor, ECC_secret || PQC_secret)

What it does:
- Takes two 32-byte secrets (64 bytes total)
- Processes them through HMAC with salt as key
- Produces 32-byte "pseudo-random key" (PRK)
- Removes correlations, "extracts" randomness

Why this matters:
- If ECC_secret has weakness, HMAC amplifies randomness
- If PQC_secret has weakness, HMAC still produces strong PRK
- Salt ensures different extracts even with same master
```

**In code:**
```python
# HKDF-Extract creates intermediate key
# (done inside HKDF() function)
PRK = HMAC-SHA256(salt, hybrid_input)
```

#### **Phase 2: EXPAND (Derive usable key)**

```
EXPAND = Iteration of HMAC using PRK

T(0) = "" (empty)
T(1) = HMAC-SHA256(PRK, T(0) || context || 0x01)
T(2) = HMAC-SHA256(PRK, T(1) || context || 0x02)
...

Output = first 32 bytes of T(1)

What it does:
- Uses PRK (extracted randomness) as HMAC key
- Domain-separates using "Hybrid-ECC-PQC" string
- Generates cryptographically independent key
- Each bit of output depends on all bits of input
```

**In code:**
```python
# HKDF-Expand creates final session key
# (done inside HKDF() function)
session_key = first_32_bytes(T(1))
```

### **The Complete HKDF Formula (What You Show)**

```
Formula in documentation:
session_key = HKDF-SHA256(
    master=ECC_secret || PQC_secret,
    salt=nonce_user || nonce_sensor,
    info="Hybrid-ECC-PQC",
    length=32
)

Your code shows this exactly:
hybrid_session_key = HKDF(
    master=ECC_secret + PQC_secret,
    key_len=32,
    salt=nonce_user_bytes + nonce_sensor_bytes,
    hashmod=SHA256,
    context=b"Hybrid-ECC-PQC"
)
```

### **Why This Design is Secure**

#### **Property 1: Non-Separable**
```
To break session_key, attacker needs:
  ✓ Break ECC (extract ECC_secret) AND
  ✓ Break PQC (extract PQC_secret) AND
  ✓ Invert HKDF-Extract AND
  ✓ Invert HKDF-Expand

Probability of breaking all:
  = P(break ECC) × P(break PQC) × P(break HKDF)
  ≈ 0 (all astronomical)

Breaking one is not enough!
```

#### **Property 2: Forward Secrecy (via nonces)**
```
Each session has unique nonces:
  nonce_user = random 16 bytes
  nonce_sensor = random 16 bytes

Even if all other sessions are compromised:
  - This session's salt is unique
  - This session's key is unique
  - Past/future sessions unaffected
```

#### **Property 3: Domain Separation**
```
Using "Hybrid-ECC-PQC" as context ensures:
  - Session key ≠ authentication key ≠ other keys
  - If one type of key is compromised, others are safe
  - Standard practice in cryptographic protocols
```

### **What the Dashboard Shows**

When protocol runs, you see:

```
Session Key Derivation:
├─ formula: "session_key = HKDF-SHA256(ECC_secret || PQC_secret, salt=nonce_user||nonce_sensor)"
├─ kdf: "HKDF-SHA256"
├─ shared_secret_x: <ECC shared secret X coordinate>
├─ pqc_secret: <ML-KEM 32-byte secret in hex>
├─ hybrid_input_hex: <concatenation of both secrets>
├─ nonce_user: <random 16 bytes>
├─ nonce_sensor: <random 16 bytes>
├─ hkdf_salt_hex: <hash of salt>
├─ hkdf_info: "Hybrid-ECC-PQC"
├─ session_key: <final 32-byte key in hex>
└─ post_quantum_resilience: "HIGH"
```

---

## **PART 4: THE COMPLETE FLOW (Putting It All Together)**

### **Visual Data Flow**

```
┌─────────────────────────────────────────────────────────────────┐
│                    COMPLETE PROTOCOL FLOW                        │
└─────────────────────────────────────────────────────────────────┘

PHASE 1: System Setup
  └─ Define NIST P-256 curve + ML-KEM parameters

PHASE 2-3: Authentication
  └─ User login with password

PHASE 4: Hybrid Key Agreement
  ├─ ECC Secret Generation (ECDH)
  │  ├─ User: xu × Bs (private × sensor_public)
  │  ├─ Sensor: xs × Bu (private × user_public)
  │  └─ Result: 32-byte shared secret
  │
  ├─ PQC Secret Generation (ML-KEM)
  │  ├─ Sensor generates ML-KEM keypair
  │  ├─ User encapsulates: creates ciphertext + 32-byte secret
  │  ├─ Sensor decapsulates: extracts same 32-byte secret
  │  └─ Result: 32-byte shared secret
  │
  └─ Hybrid Key Derivation (HKDF-SHA256)
     ├─ Input 1: ECC_secret (32 bytes)
     ├─ Input 2: PQC_secret (32 bytes)
     ├─ Salt: nonce_user || nonce_sensor (32 bytes)
     ├─ Info: "Hybrid-ECC-PQC"
     └─ Output: session_key (32 bytes for AES-256)

PHASE 5: Secure Data Encryption
  ├─ Sensor generates medical data
  ├─ AES-256-GCM encrypts with session_key
  │  ├─ Nonce: 12-byte random
  │  ├─ Tag: 16-byte authentication
  │  └─ Ciphertext: encrypted sensor data
  └─ Result: encrypted_message = nonce || tag || ciphertext
```

### **Numerical Example (Simplified)**

```
Assume (for example):
  ECC_secret = 0x1234567890ABCDEF...
  PQC_secret = 0xFEDCBA0987654321...
  nonce_user = 0x0000000000000001...
  nonce_sensor = 0x0000000000000002...

HKDF-Extract:
  PRK = HMAC-SHA256(
    key=0x0000000000000001 || 0x0000000000000002,
    msg=0x1234567890ABCDEF || 0xFEDCBA0987654321
  )
  PRK = 0x<64-char hex string>

HKDF-Expand:
  session_key = HMAC-SHA256(
    key=PRK,
    msg="" || "Hybrid-ECC-PQC" || 0x01
  )
  session_key = 0x<64-char hex string>  (32 bytes)

This session_key is used for AES-256-GCM!
```

### **In Your Code: Complete Function**

```python
def authentication_key_agreement(user_keys, sensor_keys, curve):
    # ECC Part
    user_shared_secret = user_private × sensor_public    # 32 bytes
    sensor_shared_secret = sensor_private × user_public  # 32 bytes
    verify: user_shared_secret == sensor_shared_secret ✓
    
    # PQC Part
    pqc_sensor_keys = generate_pqc_sensor_keypair()      # Generate ML-KEM keys
    pqc_encapsulation = pqc_encapsulate(...)             # User encapsulates
    pqc_decapsulation = pqc_decapsulate(...)             # Sensor decapsulates
    verify: encap_secret == decap_secret ✓
    
    # HKDF Combination
    hybrid_input = ECC_secret + PQC_secret               # 64 bytes
    hkdf_salt = nonce_user + nonce_sensor                # 32 bytes
    hkdf_info = b"Hybrid-ECC-PQC"
    
    session_key = HKDF(
        master=hybrid_input,
        key_len=32,
        salt=hkdf_salt,
        hashmod=SHA256,
        context=hkdf_info
    )
    
    return {
        "session_key": session_key,  # Ready for AES-256-GCM!
        "ecc_secret": ECC_secret,
        "pqc_secret": PQC_secret,
        "nonces": {"user": nonce_user, "sensor": nonce_sensor}
    }
```

---

## **PART 5: Why This Protects Against Quantum Attacks**

### **Scenario 1: ECC-Only System (Your Old Approach)**

```
Today: ✓ Secure (classical computer can't break ECC)

In 2030: ✗ Compromised
  - Attacker has quantum computer
  - Runs Shor's algorithm on public key
  - Extracts private key in hours
  - Decrypts all encrypted data
  
Medical data exposed retroactively (Harvest Now, Decrypt Later)!
```

### **Scenario 2: Hybrid ECC+PQC (Your New Approach)**

```
Today: ✓ Secure (classical computer can't break ECC or ML-KEM)

In 2030: ✓ Still Secure!
  - Attacker has quantum computer
  - Runs Shor's algorithm on ECC public key
  - Extracts ECC_secret successfully
  - BUT session_key = HKDF(ECC_secret || PQC_secret, ...)
  
  - To get session_key, attacker ALSO needs PQC_secret
  - Runs Shor on ML-KEM? ✗ Shor doesn't work on lattices!
  - Attacks lattice problem? ✗ No polynomial algorithm exists
  
  - Attacker stuck with only ECC_secret
  - Cannot extract session_key (needs both secrets)
  
Medical data remains encrypted and secure! ✓
```

### **Security Matrix**

```
┌────────────────────────────────────────────────────────┐
│                  QUANTUM THREAT ANALYSIS               │
├───────────────────┬──────────┬──────────────────────────┤
│ System Type       │ Today    │ 2030 (with quantum)      │
├───────────────────┼──────────┼──────────────────────────┤
│ ECC-only          │ ✓ Safe   │ ✗ BROKEN (Shor works)    │
│ PQC-only (ML-KEM) │ ✓ Safe   │ ✓ Safe (Shor doesn't)    │
│ Hybrid (ECC+PQC)  │ ✓ Safe   │ ✓ Safe (both needed)     │
│ ECC+PQC HKDF      │ ✓ Safe   │ ✓ Super safe (non-sep)   │
└───────────────────┴──────────┴──────────────────────────┘

Your system: HYBRID ECC+PQC with HKDF (strongest approach!)
```

---

## **PART 6: What to Explain to Your Evaluator**

### **The Pitch (1 minute)**

> "I've implemented a **hybrid cryptographic system** that protects against both classical AND quantum threats.
>
> **ECC (Elliptic Curve):** Provides proven, standard encryption. Works with Shor's algorithm vulnerabilities → demonstrable in educational mode.
>
> **ML-KEM (Kyber):** Post-quantum key encapsulation. Shor's algorithm doesn't work on lattices, so it's quantum-resistant.
>
> **HKDF Combination:** Both secrets are fed through HKDF-SHA256, which creates a non-separable session key. Even if Shor breaks ECC, the attacker still can't extract the final key without the ML-KEM secret.
>
> **Result:** Medical data is encrypted with this hybrid session key. Secure today, secure against quantum computers, and demonstrably secure through our Shor attack simulations."

### **The Technical Deep-Dive (3 minutes)**

"Let me walk through the protocol:

1. **ECC Phase:** User and sensor do ECDH — both sides compute identical shared secret using discrete log. This is the classic key agreement we all know works.

2. **PQC Phase:** Sensor generates ML-KEM keypair. User encapsulates using sensor's public key, getting ciphertext + random shared secret. Sensor decapsulates ciphertext, extracts identical random secret. No private key exchange needed.

3. **HKDF Combination:** Here's the genius part — we take both secrets (64 bytes total), mix them with HKDF using unique per-session nonces as salt. HKDF has two phases:
   - **Extract:** Condenses the mixed secrets using HMAC
   - **Expand:** Derives session key with domain separation string 'Hybrid-ECC-PQC'
   
   This creates a **non-separable** key — you need BOTH secrets and BOTH nonces to reproduce it.

4. **AES-256-GCM:** The final session key encrypts sensor data with authenticated encryption (detects tampering via authentication tag).

Why this works against quantum:
- Shor breaks ECC (we demonstrate this in educational mode)
- But Shor doesn't work on ML-KEM's lattice problem
- Session key requires both secrets via HKDF
- Attack fails because ML-KEM secret stays secure"

### **Questions They Might Ask**

**Q: Why not just use ML-KEM? Why keep ECC?**
> "Great question. ECC is 30 years of proven cryptography. ML-KEM is new (standardized 2024). Defense-in-depth: if ECC is ever broken (unlikely but mathematically proven possible with quantum), we still have ML-KEM. If ML-KEM has an undiscovered flaw, we still have ECC. This is the NIST recommendation for hybrid approach."

**Q: Isn't HKDF just hashing? Can't you just use SHA256(secret1 || secret2)?**
> "HKDF is more than just hashing. It's RFC 5869 standard with extraction + expansion. Extraction uses HMAC, which provides:
> - Secret balancing (weak secrets don't weaken strong ones)
> - Salt injection for per-session uniqueness
> - Domain separation via context string
> Simple concatenation + hash is vulnerable to length extension attacks and doesn't provide these properties. HKDF is proven secure in cryptographic literature."

**Q: What if quantum computers break both ECC and PQC?**
> "Then all modern cryptography is broken, not just this system. The premise of post-quantum crypto is that lattice problems are fundamentally harder even for quantum computers. That's an assumption we're making based on 40+ years of cryptanalysis. But no crypto system can defend against breaking its mathematical assumptions."

**Q: Why do you need nonces in HKDF?**
> "Nonces provide forward secrecy. If this session's key is somehow compromised, future sessions are safe because each session has new random nonces in the HKDF salt. This is called per-session randomness. It's why TLS 1.3 and Signal protocol use this approach."

---

## **SUMMARY TABLE**

```
┌─────────────────┬──────────────────────┬────────────────────────┐
│ Component       │ What It Does          │ Your Implementation    │
├─────────────────┼──────────────────────┼────────────────────────┤
│ ECC (NIST P256) │ Classical key         │ ECDH: user_priv ×      │
│                 │ agreement using       │ sensor_pub → 32-byte   │
│                 │ discrete log          │ shared secret           │
│                 │                       │                        │
│ ML-KEM (Kyber)  │ Post-quantum key      │ Encap/Decap: 32-byte   │
│                 │ encapsulation using   │ shared secret from      │
│                 │ lattice problem       │ lattice problem        │
│                 │                       │                        │
│ HKDF-SHA256     │ Derive session key    │ Extract: HMAC(salt,     │
│                 │ from both secrets     │         master)         │
│                 │ with randomness       │ Expand: HMAC(PRK,       │
│                 │                       │         info, ctr)      │
│                 │                       │ Output: 32-byte key     │
│                 │                       │                        │
│ AES-256-GCM     │ Encrypt sensor data   │ Uses session_key from   │
│                 │ with authentication   │ HKDF + 12-byte nonce   │
│                 │ tag                   │ + 16-byte auth tag     │
└─────────────────┴──────────────────────┴────────────────────────┘
```

---

Good luck with your evaluation! 🚀
