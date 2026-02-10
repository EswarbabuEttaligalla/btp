# Project Demo Script: Advancements Added After ECC

This script is written so you can present it directly.

---

## 1. Opening (30-45 seconds)

Hello everyone.

My project started with ECC-based secure communication for IoT sensor data.
After that baseline, I upgraded it into a stronger hybrid security system by adding:

1. Post-Quantum Cryptography using ML-KEM
2. Hybrid key derivation using HKDF over ECC + PQC secrets
3. AES-256-GCM authenticated encryption
4. IDS policy enforcement with account lock and replay blocking
5. OTP-based protected access for sensitive history
6. Dual Shor demonstration modes: Educational demo and Real attack attempt mode
7. Dashboard hardening so sensitive private keys are never exposed

So now the project is not only encrypted, but also resilient against replay, tampering, brute-force, and future quantum risk.

---

## 2. What Was Added After ECC

## ECC baseline (already present)
- ECC key pair generation
- ECC shared secret between user and sensor

## New advancements after ECC

### A) PQC Integration
- Added ML-KEM key encapsulation flow for post-quantum shared secret.
- This gives a second independent secret source besides ECC.

### B) Hybrid HKDF Session Key
- Final session key is derived using HKDF:

  session_key = HKDF(ECC_secret || PQC_secret, salt=nonce_user||nonce_sensor, info="Hybrid-ECC-PQC")

- This means both secrets are required.
- Breaking only ECC is not enough to recover the final key.

### C) AES-256-GCM Data Protection
- Sensor data is encrypted with AES-GCM.
- Nonce and authentication tag are generated.
- Any ciphertext tampering causes decryption failure (MAC/tag check failure).

### D) IDS Hardening
- Replay nonce cache blocks duplicate packet re-use.
- Failed login lock policy upgraded to: lock only after more than 5 failures.
- Default lock duration: 30 minutes (configurable by environment variable).
- Decryption-failure and tamper patterns are logged and escalated.

### E) OTP Access Control
- Secure history route now requires OTP verification.
- OTP has expiry, attempt limits, resend limits, and temporary block.
- Debug OTP is disabled by default unless explicitly enabled in development.

### F) Correct Shor Demonstration Design
- Educational mode: Small-curve demonstration, clearly labeled.
- Real attack attempt mode: optional protocol run on small curve, then brute-force DLP on that run's real public key.
- Hybrid attack uses real HKDF structure and fails without PQC secret.

### G) Strict Data Exposure Rules
- Private keys are kept server-side.
- Frontend gets masked previews only.
- Dashboard values are backend-driven, not fake placeholders.

---

## 3. End-to-End Working Pipeline (How It Works)

Use this exact line in demo:

Sensor -> ECC -> PQC -> Hybrid HKDF -> AES-GCM -> Decryption -> IDS -> Dashboard

## Step-by-step logic

1. User authenticates.
2. ECC keys are created and ECC shared secret is computed.
3. PQC KEM exchange creates PQC shared secret.
4. HKDF combines ECC_secret and PQC_secret into one hybrid session key.
5. Sensor data is encrypted using AES-256-GCM with nonce and tag.
6. Receiver decrypts and verifies integrity.
7. IDS monitors replay, brute-force, tamper, and suspicious patterns.
8. Dashboard displays protocol stages and security status with safe masked values.

---

## 4. How to Explain Shor Result Correctly

## ECC-only message
- In demo attack mode, attacker can brute-force k from Q = kP on small curve.
- So ECC alone is shown as breakable in educational/controlled mode.

## Hybrid message
- Even after recovering ECC side, attacker still lacks PQC secret.
- HKDF requires both ECC and PQC inputs.
- Therefore derived key does not match real session key.
- Final statement: Hybrid key remains secure.

---

## 5. Live Demo Talk Track (Click-by-Click)

## Part A: Normal secure run

1. Login and run protocol in standard mode.
2. Say:
   - ECC keys generated
   - PQC shared secret generated
   - HKDF produced hybrid key
   - AES-GCM encrypted and decrypted successfully
   - IDS status healthy

## Part B: Shor ECC demonstration

1. Run protocol in demo attack mode.
2. Click Run Shor Attack (ECC).
3. Say:
   - This is either Educational Demo (Small Curve) or Real Attack Attempt mode shown in label.
   - The system brute-forces k from public key Q = kP.
   - Recovered private key matches in this controlled small-curve setting.

## Part C: Shor vs Hybrid

1. Click Run Shor Attack (Hybrid).
2. Say:
   - ECC secret is derivable in demo mode.
   - PQC secret remains unknown.
   - Same HKDF structure is used for attack attempt.
   - Session key still mismatches.
   - Therefore hybrid remains secure.

## Part D: IDS and OTP demonstration

1. Trigger repeated wrong logins.
2. Say:
   - Lock occurs only after more than 5 failed attempts.
   - Lock period is 30 minutes by default, configurable.
3. Open secure history without OTP.
4. Show OTP required.
5. Verify OTP and access data.
6. Mention debug OTP is disabled by default and only enabled when explicitly set in development.

---

## 6. Security Controls You Can Mention in Viva

- Replay protection with nonce + timestamp validation
- AES-GCM authenticated encryption (confidentiality + integrity)
- HKDF non-separable hybrid key derivation
- Rate-based and behavior-based IDS actions
- Account lock and OTP policy hardening
- Sensitive key material never exposed to frontend

---

## 7. Important Configuration Knobs

You can mention these quickly:

- SECURITY_MAX_FAILED_ATTEMPTS (default 5)
- SECURITY_ACCOUNT_LOCK_SECONDS (default 1800)
- OTP_VERIFY_MAX_ATTEMPTS
- OTP_RESEND_LIMIT
- OTP_EXPIRY_SECONDS
- DEBUG_OTP (must be explicitly true in development only)
- DEBUG_SIGNUP_CODE (same development-only behavior)
- REQUIRE_REAL_PQC (enforce real PQC backend)

---

## 8. Final Closing Statement (20 seconds)

In summary, this project evolved from ECC-only security into a strong hybrid architecture.
It now combines classical ECC and post-quantum KEM, derives a non-separable HKDF session key, protects data with AES-GCM, enforces IDS and OTP policies, and demonstrates quantum attack behavior in technically correct and clearly labeled modes.

So the implementation is both educational for demonstration and strong in practical security design.
