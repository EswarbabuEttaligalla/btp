# 🏥 WMSN Authentication Protocol Implementation

**Implementation of the ECC-Based Authentication Protocol for Wireless Medical Sensor Networks**

Based on the research paper:
> **"A Secure and Lightweight ECC-Based Authentication Protocol for Wireless Medical Sensors Networks"**  
> Yu Shang, Junhua Chen, Shenjin Wang, Ya Zhang, Kaixuan Ma  
> *Sensors* 2025, 25, 6567  
> DOI: [10.3390/s25216567](https://doi.org/10.3390/s25216567)

---

## 📚 What's Included

This repository contains a complete, working implementation of the protocol described in the paper, including:

- ✅ Core ECC cryptographic operations
- ✅ Medical sensor registration
- ✅ User registration (three-factor authentication)
- ✅ Full authentication and key agreement protocol
- ✅ Secure session key establishment
- ✅ Complete end-to-end simulation

---

## 📁 File Structure

```
btp/
├── PAPER_OVERVIEW.md          # 📖 Complete paper explanation (START HERE!)
├── sensors-25-06567-v2.pdf    # 📄 Original research paper
├── sensors-25-06567-v2.txt    # 📝 Extracted text from PDF
│
├── ecc_operations.py          # 🔐 Core ECC cryptography implementation
├── registration.py            # 📝 Registration phase (sensor & user)
├── authentication.py          # 🔑 Authentication & key agreement
├── full_simulation.py         # 🎬 Complete protocol demonstration
│
└── README.md                  # 📘 This file
```

---

## 🚀 Quick Start

### Step 1: Read the Paper Explanation

Open [`PAPER_OVERVIEW.md`](PAPER_OVERVIEW.md) to understand:
- What the paper is about
- Key concepts (ECC, WMSN, three-factor authentication)
- Protocol phases explained step-by-step
- Security features
- Performance analysis

**This is the best way to start learning!**

### Step 2: Explore Individual Modules

Run each module independently to understand specific components:

#### **A) ECC Operations**
```bash
python ecc_operations.py
```
**What you'll see:**
- Elliptic curve point operations
- Key pair generation
- ECDH key exchange
- Hash functions
- XOR operations

#### **B) Registration Phase**
```bash
python registration.py
```
**What you'll see:**
- Medical sensor registration process
- User registration process
- Three-factor authentication setup
- Public/private key generation

#### **C) Authentication Phase**
```bash
python authentication.py
```
**Note:** This requires registration to be completed first.  
See `full_simulation.py` for the complete flow.

### Step 3: Run Complete Simulation

```bash
python full_simulation.py
```

**This demonstrates:**
1. ✅ System initialization
2. ✅ Medical sensor registration
3. ✅ User registration
4. ✅ Authentication & key agreement
5. ✅ Session key establishment
6. ✅ Secure communication demo

**Expected output:**
```
======================================================================
      WMSN AUTHENTICATION PROTOCOL - FULL SIMULATION
======================================================================

[SYSTEM] Initializing Elliptic Curve Cryptography...
  ✓ Curve: y² = x³ - x + 188 (mod 751)
  ✓ Base point P: (0, 376)

...

======================================================================
      🎉 ALL PROTOCOL PHASES COMPLETED SUCCESSFULLY! 🎉
======================================================================
```

---

## 📖 Learning Path

### For Beginners

1. **Read** [`PAPER_OVERVIEW.md`](PAPER_OVERVIEW.md) - Start with "Key Concepts You Need to Understand"
2. **Run** `ecc_operations.py` - See how ECC works
3. **Read** the "System Architecture" section in the overview
4. **Run** `registration.py` - Understand registration
5. **Run** `full_simulation.py` - See the complete protocol

### For Intermediate Learners

1. **Study** the protocol phases in [`PAPER_OVERVIEW.md`](PAPER_OVERVIEW.md)
2. **Examine** the code in `registration.py` and `authentication.py`
3. **Modify** parameters and observe behavior
4. **Implement** your own variations
5. **Test** security features

### For Advanced Learners

1. **Review** the formal security proof in the overview
2. **Analyze** the ProVerif verification approach
3. **Compare** with other authentication protocols
4. **Optimize** the implementation for production use
5. **Extend** to support additional features

---

## 🔐 Core Concepts Explained

### 1. Elliptic Curve Cryptography (ECC)

**Why ECC?**
- Stronger security with smaller keys
- Lower computational cost (perfect for IoT devices)
- Less power consumption

**Key Operations:**
```python
# Generate key pair
private_key, public_key = ecc.generate_key_pair()

# Public key = private_key · Base_Point
# Multiplication on elliptic curve, NOT regular multiplication!

# Shared secret (ECDH)
shared = ecc.compute_shared_secret(my_private, their_public)
```

### 2. Three-Factor Authentication

**Three factors required:**
1. 🔐 **Knowledge**: Password
2. 👁️ **Biometric**: Fingerprint/Face ID
3. 📱 **Possession**: Smart device

**Why?** Even if attacker steals ONE or TWO factors, they CANNOT login!

### 3. Session Key Agreement

**What happens:**
1. User and Sensor independently compute random numbers
2. They exchange public information
3. Both compute the SAME session key
4. Session key is different for every session
5. Even if one session is compromised, others remain secure

---

## 🛡️ Security Features

### ✅ Mutual Authentication
- User authenticates to Server
- Server authenticates to Sensor
- Sensor authenticates back to User (via Server)

### ✅ Forward Secrecy
- Each session uses unique random numbers
- Compromising one key doesn't affect past/future sessions

### ✅ Anonymity
- User and sensor identities encrypted in messages
- Cannot track specific users by eavesdropping

### ✅ Insider Attack Protection
- Private keys generated LOCALLY (not on server)
- Server cannot impersonate users or sensors
- Random number updates prevent password guessing

### ✅ ESL Attack Resistance
- Session key combines ephemeral (temporary) + long-term keys
- Leaking random numbers alone is NOT enough

### ✅ Replay Attack Prevention
- Timestamps validated
- Messages valid only within time window (ΔT)

---

## 🧪 Code Examples

### Example 1: Generate ECC Key Pair

```python
from ecc_operations import ECCCryptography

# Initialize ECC
ecc = ECCCryptography(curve_type="simulation")

# Generate key pair
private_key, public_key = ecc.generate_key_pair()

print(f"Private key: {private_key}")
print(f"Public key: {public_key}")

# Verify public key is on curve
assert ecc.curve.is_on_curve(public_key)
```

### Example 2: Compute Shared Secret (ECDH)

```python
from ecc_operations import ECCCryptography

ecc = ECCCryptography(curve_type="simulation")

# Alice generates keys
alice_private, alice_public = ecc.generate_key_pair()

# Bob generates keys
bob_private, bob_public = ecc.generate_key_pair()

# Alice computes shared secret
shared_alice = ecc.compute_shared_secret(alice_private, bob_public)

# Bob computes shared secret
shared_bob = ecc.compute_shared_secret(bob_private, alice_public)

# They match!
assert shared_alice == shared_bob
print(f"Shared secret: {shared_alice}")
```

### Example 3: Hash Function

```python
from ecc_operations import HashFunction

# Hash a message
hash_result = HashFunction.hash("Hello, WMSN!")
print(f"Hash: {hash_result.hex()}")

# Hash multiple arguments
hash_multi = HashFunction.hash("user123", 12345, "password")
print(f"Combined hash: {hash_multi.hex()}")
```

### Example 4: Register a Medical Sensor

```python
from ecc_operations import ECCCryptography
from registration import MedicalSensorRegistration

# Setup
ecc = ECCCryptography(curve_type="simulation")
server_private, server_public = ecc.generate_key_pair()
sensor_reg = MedicalSensorRegistration(ecc)

# Sensor requests registration
request = sensor_reg.sensor_request("HeartMonitor_001")

# Server processes
response, db_entry = sensor_reg.server_process(request, server_private)

# Sensor finalizes
storage = sensor_reg.sensor_finalize(response, request['c_private'])

print(f"✅ Sensor registered!")
print(f"Private key: {storage['kms_private']}")
```

---

## 📊 Performance Metrics

Based on the paper's analysis:

### Computational Cost

| Entity | Operations | Time (Raspberry Pi) |
|--------|-----------|---------------------|
| User | 7·Th + 3·Tm + TB | ~5.067 ms |
| Server | 6·Th + 1·Tm | ~1.288 ms |
| Sensor | 4·Th + 2·Tm | ~2.536 ms |
| **Total** | **17·Th + 6·Tm + TB** | **~8.891 ms** |

**Legend:**
- Th = Hash operation (~0.019 ms)
- Tm = ECC point multiplication (~2.225 ms)
- TB = Biometric extraction (~2.225 ms)

### Communication Cost

| Message | Content | Size |
|---------|---------|------|
| M1 (User→Server) | S1, S3, S4 | 704 bits |
| M2 (Server→Sensor) | S1, S6, S7 | 640 bits |
| M3 (Sensor→Server) | S8, S9 | 576 bits |
| M4 (Server→User) | S8, S10 | 576 bits |
| **Total** | | **2496 bits** |

**Comparison:** 22-48% less than existing protocols!

---

## 🔧 Customization & Extension

### Use a Different Elliptic Curve

```python
# Change from "simulation" to "secp256k1" for production
ecc = ECCCryptography(curve_type="secp256k1")
```

**Available curves:**
- `"simulation"` - Simple curve for testing (y² = x³ - x + 188 mod 751)
- `"secp256k1"` - Production curve (used in Bitcoin)

### Implement Real Biometric Processing

Replace the `FuzzyExtractor` class in `registration.py`:

```python
class FuzzyExtractor:
    @staticmethod
    def generate(biometric: bytes) -> Tuple[bytes, bytes]:
        # Implement actual fuzzy commitment scheme
        # Use error-correcting codes
        # Extract stable features from biometric data
        pass
    
    @staticmethod
    def reproduce(biometric: bytes, helper: bytes) -> bytes:
        # Reconstruct key from noisy biometric
        # Use error correction
        pass
```

### Add Database Persistence

```python
import json

# Save server database
with open('server_db.json', 'w') as f:
    # Convert ECC points to serializable format
    json.dump(server_db, f, default=serialize_ecc_point)

# Load database
with open('server_db.json', 'r') as f:
    server_db = json.load(f, object_hook=deserialize_ecc_point)
```

### Integrate with Real Sensors

```python
# Example: Read from actual heart rate sensor
import bluetooth  # or serial, or network

def read_heart_rate():
    # Connect to sensor via Bluetooth
    sensor = bluetooth.connect(address="XX:XX:XX:XX:XX:XX")
    data = sensor.read()
    return data

# Encrypt and send
from authentication import session_key
encrypted_data = encrypt_with_session_key(data, session_key)
```

---

## 🐛 Troubleshooting

### Issue: "Timestamp verification failed"

**Cause:** Clock skew between devices

**Solution:** Increase time window
```python
auth = AuthenticationProtocol(ecc, time_window=300)  # 5 minutes
```

### Issue: "Local authentication failed"

**Cause:** Incorrect password or biometric

**Solution:** Ensure exact password and biometric data used during registration

### Issue: "Session keys don't match"

**Cause:** Implementation error or random number issue

**Solution:** Add debug prints to trace S1, S2, S8 computation

### Issue: "Point not on curve"

**Cause:** Arithmetic error in ECC operations

**Solution:** Verify curve parameters and modular arithmetic

---

## 📚 Further Reading

### Research Papers
1. Original paper: sensors-25-06567-v2.pdf
2. ECC basics: "Guide to Elliptic Curve Cryptography" by Hankerson et al.
3. Fuzzy extractors: "Fuzzy Extractors" by Dodis et al.

### Online Resources
1. [Elliptic Curve Cryptography Overview](https://en.wikipedia.org/wiki/Elliptic-curve_cryptography)
2. [ProVerif Tutorial](https://prosecco.gforge.inria.fr/personal/bblanche/proverif/)
3. [IoT Security Best Practices](https://www.owasp.org/index.php/IoT_Security)

### Related Protocols
1. TLS 1.3 (Transport Layer Security)
2. Signal Protocol (End-to-end encryption)
3. Diffie-Hellman Key Exchange

---

## 🎯 Next Steps

### For Learning
1. ✅ Read PAPER_OVERVIEW.md thoroughly
2. ✅ Run all example scripts
3. ✅ Modify parameters and observe changes
4. ✅ Implement your own test cases
5. ✅ Try implementing password change feature

### For Research
1. 📊 Benchmark on real hardware (Raspberry Pi, Arduino)
2. 🔬 Implement ProVerif formal verification
3. 📈 Compare with other protocols experimentally
4. 🛡️ Test against known attacks
5. 📝 Document your findings

### For Production
1. 🔐 Use production-grade ECC curves (secp256r1)
2. 🎛️ Implement proper biometric processing
3. 💾 Add database persistence
4. 🌐 Integrate with real sensor networks
5. ✅ Add comprehensive error handling
6. 🧪 Perform security audit
7. 📱 Build user-friendly interface

---

## 👥 Contributing

This is an educational implementation based on the research paper. Feel free to:

- 🐛 Report bugs
- 💡 Suggest improvements
- 📝 Add documentation
- 🧪 Submit test cases
- 🚀 Optimize performance

---

## 📄 License

This implementation is for **educational purposes only**, based on the published research paper.

**Paper Citation:**
```bibtex
@article{shang2025secure,
  title={A Secure and Lightweight ECC-Based Authentication Protocol for Wireless Medical Sensors Networks},
  author={Shang, Yu and Chen, Junhua and Wang, Shenjin and Zhang, Ya and Ma, Kaixuan},
  journal={Sensors},
  volume={25},
  number={21},
  pages={6567},
  year={2025},
  publisher={MDPI},
  doi={10.3390/s25216567}
}
```

---

## 🎉 Acknowledgments

- **Authors:** Yu Shang, Junhua Chen, Shenjin Wang, Ya Zhang, Kaixuan Ma
- **Institution:** School of Mathematics and Computer Science, Yunnan Minzu University
- **Journal:** Sensors 2025, MDPI

---

## 📧 Contact

For questions about this implementation:
- Open an issue on GitHub
- Refer to the original paper for theoretical questions
- Check PAPER_OVERVIEW.md for conceptual explanations

---

**Happy Learning! 🚀**
