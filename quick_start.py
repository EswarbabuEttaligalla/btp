"""
Quick Start Guide - Run This First!
===================================

This script provides an interactive menu to explore the WMSN
authentication protocol implementation.
"""

import sys


def print_menu():
    """Display the main menu"""
    print("\n" + "=" * 70)
    print(" 🏥 WMSN Authentication Protocol - Quick Start Menu")
    print("=" * 70)
    print("\n📚 LEARNING OPTIONS:")
    print("  1. Read the Paper Overview (Recommended First Step)")
    print("  2. View README.md")
    
    print("\n🔬 DEMONSTRATION OPTIONS:")
    print("  3. Demo: ECC Operations")
    print("  4. Demo: Registration Phase")
    print("  5. Demo: Full Protocol Simulation")
    
    print("\n📖 KEY CONCEPTS:")
    print("  6. What is ECC?")
    print("  7. What is Three-Factor Authentication?")
    print("  8. How does Session Key Agreement work?")
    print("  9. Security Features Explained")
    
    print("\n0. Exit")
    print("=" * 70)


def show_ecc_explanation():
    """Explain ECC basics"""
    print("\n" + "=" * 70)
    print(" 🔐 ELLIPTIC CURVE CRYPTOGRAPHY (ECC)")
    print("=" * 70)
    print("""
Elliptic Curve Cryptography is a public-key cryptography approach based
on the algebraic structure of elliptic curves over finite fields.

KEY CONCEPTS:
-------------
1. Elliptic Curve Equation: y² = x³ + ax + b (mod p)
   - Example: y² = x³ - x + 188 (mod 751)

2. Point Operations:
   - Point Addition: P + Q = R (on the curve)
   - Point Doubling: P + P = 2P
   - Scalar Multiplication: k·P = P + P + ... + P (k times)

3. Why ECC is Great:
   ✅ Smaller keys (256-bit ECC ≈ 3072-bit RSA)
   ✅ Faster computation
   ✅ Lower power consumption (perfect for IoT!)
   ✅ Stronger security per bit

4. Key Generation:
   - Private key: Random number k
   - Public key: K = k·P (point on curve)

5. Security:
   - Easy: Given k and P, compute K = k·P
   - Hard: Given K and P, find k (discrete log problem)

EXAMPLE:
--------
Curve: y² = x³ - x + 188 (mod 751)
Base Point P = (0, 376)

Private key: k = 123
Public key: K = 123·P = (calculated point on curve)

Attacker sees P and K, but cannot find k!

👉 Run Option 3 to see ECC operations in action!
    """)
    input("\nPress Enter to continue...")


def show_three_factor_explanation():
    """Explain three-factor authentication"""
    print("\n" + "=" * 70)
    print(" 🔐 THREE-FACTOR AUTHENTICATION")
    print("=" * 70)
    print("""
Three-Factor Authentication combines THREE different types of
credentials to verify a user's identity.

THE THREE FACTORS:
-----------------
1. 🔐 KNOWLEDGE FACTOR - Something you KNOW
   - Password
   - PIN
   - Security question answer

2. 👁️ BIOMETRIC FACTOR - Something you ARE
   - Fingerprint
   - Face ID
   - Iris scan
   - Voice recognition

3. 📱 POSSESSION FACTOR - Something you HAVE
   - Smart card
   - Mobile device
   - Hardware token
   - USB key

WHY THREE FACTORS?
------------------
Security Matrix:

| Attacker Has           | Can Login? | Why?                        |
|------------------------|------------|-----------------------------|
| Password only          | ❌         | Needs biometric + device    |
| Biometric only         | ❌         | Needs password + device     |
| Device only            | ❌         | Needs password + biometric  |
| Password + Biometric   | ❌         | Needs device                |
| Password + Device      | ❌         | Needs biometric             |
| Biometric + Device     | ❌         | Needs password              |
| ALL THREE FACTORS      | ✅         | Legitimate user!            |

REAL-WORLD EXAMPLE:
-------------------
Banking App Login:
1. Enter password (KNOWLEDGE)
2. Scan fingerprint (BIOMETRIC)
3. Use your phone (POSSESSION)

Even if someone:
- Steals your password → They don't have your finger or phone
- Copies your fingerprint → They don't have your password or phone
- Steals your phone → They don't have your password or fingerprint

PROTOCOL IMPLEMENTATION:
-----------------------
During registration:
- User provides: Password (PW)
- User scans: Biometric (Bio)
- Device generates: Random keys stored on device

During login:
- All three factors verified before authentication proceeds!

👉 Run Option 4 to see registration in action!
    """)
    input("\nPress Enter to continue...")


def show_session_key_explanation():
    """Explain session key agreement"""
    print("\n" + "=" * 70)
    print(" 🔑 SESSION KEY AGREEMENT")
    print("=" * 70)
    print("""
Session Key Agreement allows two parties to establish a shared secret
key over an insecure channel without transmitting the key itself!

THE PROBLEM:
------------
User wants to communicate securely with Medical Sensor.
How do they agree on an encryption key without the attacker learning it?

THE SOLUTION: ECDH (Elliptic Curve Diffie-Hellman)
---------------------------------------------------

Step-by-Step:
-------------
1. Setup (Public):
   - Elliptic curve E and base point P are public
   
2. User (Alice):
   - Generates random: a1 (kept SECRET)
   - Computes: A = a1·P
   - Sends A to Sensor (PUBLIC)
   
3. Sensor (Bob):
   - Generates random: c1 (kept SECRET)
   - Computes: C = c1·P
   - Sends C to User (PUBLIC)
   
4. User computes:
   - Shared = a1·C = a1·(c1·P) = (a1·c1)·P
   
5. Sensor computes:
   - Shared = c1·A = c1·(a1·P) = (c1·a1)·P
   
6. Both get same shared secret!
   - Session Key SK = Hash(a1·c1·P)

MAGIC:
------
Attacker sees: P, A = a1·P, C = c1·P

Attacker cannot compute: a1·c1·P
(Would need to solve discrete log problem - computationally infeasible!)

PROTOCOL FEATURES:
------------------
✅ Forward Secrecy:
   - New random numbers (a1, c1) each session
   - Compromising one session doesn't affect others

✅ ESL Attack Resistance:
   - Session key ALSO uses long-term private keys (ku, kms)
   - SK = Hash(S1 || S8 || a1·ku·c1·kms·P)
   - Even if a1, c1 leak, attacker needs ku and kms too!

✅ Mutual Authentication:
   - Both parties verify each other's identity
   - Only then do they compute session key

ANALOGY:
--------
Imagine two people each mixing paint colors:

1. Public colors: Red, Blue (known to everyone)
2. Alice's secret: Yellow (private)
3. Bob's secret: Green (private)

Alice: Red + Yellow = Orange → sends Orange
Bob: Blue + Green = Teal → sends Teal

Alice: Orange + Green = Final Color
Bob: Teal + Yellow = Final Color

Both get SAME final color, but attacker only sees Red, Blue, Orange, Teal
and cannot recreate the final color without Yellow or Green!

👉 Run Option 5 to see the complete protocol!
    """)
    input("\nPress Enter to continue...")


def show_security_features():
    """Explain security features"""
    print("\n" + "=" * 70)
    print(" 🛡️ SECURITY FEATURES")
    print("=" * 70)
    print("""
This protocol provides comprehensive security against various attacks:

1. ✅ MUTUAL AUTHENTICATION
   ----------------------------
   - User authenticates to Server
   - Server authenticates to Sensor
   - Sensor authenticates back (via Server)
   - Nobody can impersonate any party

2. ✅ FORWARD SECRECY
   --------------------
   - Each session uses fresh random numbers
   - Compromising today's key doesn't reveal yesterday's messages
   - Even if long-term keys leak, past sessions remain secure

3. ✅ ANONYMITY & UNTRACEABILITY
   --------------------------------
   - User/Sensor IDs encrypted in messages
   - Different encryption each session
   - Attacker cannot track who is communicating

4. ✅ INSIDER ATTACK RESISTANCE
   ------------------------------
   - Private keys generated LOCALLY (not on server)
   - Server cannot impersonate users
   - Random number updates prevent password guessing
   - Server employees cannot access session keys

5. ✅ ESL (EPHEMERAL SECRET LEAKAGE) ATTACK RESISTANCE
   ----------------------------------------------------
   - Session key combines:
     * Ephemeral secrets (a1, c1) - temporary
     * Long-term secrets (ku, kms) - permanent
   - Leaking random numbers alone is insufficient
   - Attacker needs BOTH ephemeral AND long-term keys

6. ✅ REPLAY ATTACK PREVENTION
   ----------------------------
   - Timestamps included in all messages
   - Messages valid only within time window (ΔT)
   - Old messages rejected automatically

7. ✅ SMART DEVICE LOSS PROTECTION
   ---------------------------------
   - Password hashed with biometric
   - Verification uses fuzzy extractors
   - Random number mechanism prevents offline attacks
   - Honey-list tracks failed login attempts

8. ✅ NODE CAPTURE ATTACK RESISTANCE
   -----------------------------------
   - Capturing sensor doesn't reveal other sensors' keys
   - Each session uses unique random numbers
   - Cannot derive session keys from stored parameters

9. ✅ OFFLINE DICTIONARY ATTACK PREVENTION
   -----------------------------------------
   - Password combined with biometric and random number
   - Verification parameters don't leak password info
   - Honey-list limits online guessing attempts

10. ✅ DE-SYNCHRONIZATION ATTACK RESISTANCE
    -----------------------------------------
    - No synchronization state maintained
    - Uses timestamps instead of counters
    - Random numbers ensure freshness

ATTACK SCENARIO EXAMPLES:
-------------------------

Scenario 1: Eavesdropping Attack
   Attacker: Captures all network traffic
   Protocol: IDs encrypted, session keys secure (ECDH)
   Result: ❌ Attack FAILED

Scenario 2: Insider Attack
   Attacker: Hospital employee with database access
   Protocol: Private keys generated locally, not stored on server
   Result: ❌ Attack FAILED

Scenario 3: ESL Attack
   Attacker: Obtains random numbers a1, c1
   Protocol: Session key also needs ku, kms (not leaked)
   Result: ❌ Attack FAILED

Scenario 4: Replay Attack
   Attacker: Records and replays old messages
   Protocol: Timestamp validation rejects old messages
   Result: ❌ Attack FAILED

Scenario 5: Device Theft
   Attacker: Steals smart device
   Protocol: Still needs password + biometric
   Result: ❌ Attack FAILED

FORMAL VERIFICATION:
-------------------
✅ Proven secure under Random Oracle Model
✅ Verified using ProVerif automated tool
✅ Resistance to all known attacks confirmed

PERFORMANCE:
-----------
✅ Lightweight: 8.891 ms total computation
✅ Efficient: 2496 bits communication
✅ Better than existing protocols!

👉 Run Option 5 to see all security features in action!
    """)
    input("\nPress Enter to continue...")


def run_demo(option):
    """Run the selected demo"""
    if option == 3:
        print("\n🔬 Running ECC Operations Demo...")
        import ecc_operations
    elif option == 4:
        print("\n🔬 Running Registration Phase Demo...")
        import registration
    elif option == 5:
        print("\n🔬 Running Full Protocol Simulation...")
        import full_simulation
    
    input("\nPress Enter to return to menu...")


def main():
    """Main interactive menu"""
    while True:
        print_menu()
        
        try:
            choice = input("\nEnter your choice (0-9): ").strip()
            
            if choice == '0':
                print("\n👋 Thank you for exploring WMSN Authentication Protocol!")
                print("📚 Don't forget to read PAPER_OVERVIEW.md for complete explanation.")
                sys.exit(0)
            
            elif choice == '1':
                print("\n📖 Opening PAPER_OVERVIEW.md...")
                print("👉 Please open the file 'PAPER_OVERVIEW.md' in your favorite editor.")
                input("\nPress Enter to continue...")
            
            elif choice == '2':
                print("\n📖 Opening README.md...")
                print("👉 Please open the file 'README.md' in your favorite editor.")
                input("\nPress Enter to continue...")
            
            elif choice == '3':
                run_demo(3)
            
            elif choice == '4':
                run_demo(4)
            
            elif choice == '5':
                run_demo(5)
            
            elif choice == '6':
                show_ecc_explanation()
            
            elif choice == '7':
                show_three_factor_explanation()
            
            elif choice == '8':
                show_session_key_explanation()
            
            elif choice == '9':
                show_security_features()
            
            else:
                print("\n❌ Invalid choice. Please enter a number from 0 to 9.")
                input("Press Enter to continue...")
        
        except KeyboardInterrupt:
            print("\n\n👋 Goodbye!")
            sys.exit(0)
        except Exception as e:
            print(f"\n❌ Error: {e}")
            input("Press Enter to continue...")


if __name__ == "__main__":
    print("""
    ╔════════════════════════════════════════════════════════════════╗
    ║                                                                ║
    ║        🏥 WMSN Authentication Protocol Implementation 🏥       ║
    ║                                                                ║
    ║     Based on: "A Secure and Lightweight ECC-Based             ║
    ║                Authentication Protocol for Wireless            ║
    ║                Medical Sensors Networks"                       ║
    ║                                                                ║
    ║     Authors: Yu Shang et al., 2025                            ║
    ║     Journal: Sensors, MDPI                                    ║
    ║                                                                ║
    ╚════════════════════════════════════════════════════════════════╝
    
    Welcome to the interactive learning environment!
    
    This implementation will help you understand:
    ✨ How ECC cryptography works
    ✨ Three-factor authentication
    ✨ Session key agreement
    ✨ Complete WMSN protocol
    
    """)
    
    input("Press Enter to start exploring...")
    main()
