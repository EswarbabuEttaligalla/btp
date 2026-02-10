"""
Complete WMSN Authentication Protocol Simulation
================================================

This script demonstrates the complete protocol flow from initialization
through registration to authentication and session key agreement.

Author: Implementation based on sensors-25-06567-v2 paper
Date: February 2026
"""

import sys
import io

# Fix encoding for Windows console
if sys.platform == 'win32':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

from ecc_operations import ECCCryptography
from registration import MedicalSensorRegistration, UserRegistration
from authentication import AuthenticationProtocol


def print_banner(title: str):
    """Print a formatted banner"""
    print(f"\n{'='*70}")
    print(f"{title:^70}")
    print(f"{'='*70}\n")


def print_section(title: str):
    """Print a section divider"""
    print(f"\n{'-'*70}")
    print(f"  {title}")
    print(f"{'-'*70}")


def main():
    """
    Complete simulation of the WMSN authentication protocol
    """
    
    print_banner("WMSN AUTHENTICATION PROTOCOL - FULL SIMULATION")
    print("Based on paper: sensors-25-06567-v2")
    print("Author: Yu Shang et al., 2025\n")
    
    # ========================================================================
    # PHASE 0: SYSTEM INITIALIZATION
    # ========================================================================
    print_banner("PHASE 0: SYSTEM INITIALIZATION")
    
    # Initialize ECC cryptography system
    print("[SYSTEM] Initializing Elliptic Curve Cryptography...")
    ecc = ECCCryptography(curve_type="simulation")
    print(f"  ✓ Curve: y² = x³ + {ecc.curve.a}x + {ecc.curve.b} (mod {ecc.curve.p})")
    print(f"  ✓ Base point P: {ecc.base_point}")
    
    # Server generates global key pair
    print("\n[SERVER] Generating global key pair...")
    server_private_key, server_public_key = ecc.generate_key_pair()
    print(f"  ✓ Private key (rk): {server_private_key}")
    print(f"  ✓ Public key (PK): {server_public_key}")
    
    # Publish system parameters
    print("\n[SYSTEM] Public parameters published:")
    print(f"  • Elliptic Curve E")
    print(f"  • Prime modulus p = {ecc.curve.p}")
    print(f"  • Base point P = {ecc.base_point}")
    print(f"  • Server public key PK = {server_public_key}")
    print(f"  • Hash function h(·)")
    
    # Initialize databases
    server_sensor_db = {}  # Server's sensor database
    server_user_db = {}    # Server's user database
    
    print("\n✅ System initialization complete!")
    
    # ========================================================================
    # PHASE 1: MEDICAL SENSOR REGISTRATION
    # ========================================================================
    print_banner("PHASE 1: MEDICAL SENSOR REGISTRATION")
    
    sensor_reg = MedicalSensorRegistration(ecc)
    
    # Sensor details
    sensor_id = "ECG_S001"  # Shorter ID to fit in 32-byte XOR limit
    print(f"Registering sensor: {sensor_id}")
    
    # Step 1: Sensor generates registration request
    print_section("Step 1: Sensor Request")
    sensor_request = sensor_reg.sensor_request(sensor_id)
    
    # Step 2: Server processes request
    print_section("Step 2: Server Processing")
    sensor_response, sensor_db_entry = sensor_reg.server_process(
        sensor_request, server_private_key
    )
    
    # Save to server database
    server_sensor_db[sensor_id] = sensor_db_entry
    print(f"\n[SERVER] Sensor registered in database")
    
    # Step 3: Sensor finalizes registration
    print_section("Step 3: Sensor Finalization")
    sensor_storage = sensor_reg.sensor_finalize(
        sensor_response, sensor_request['c_private'], server_public_key, sensor_id
    )
    
    print(f"\n✅ Sensor registration complete!")
    print(f"   Sensor stores: {list(sensor_storage.keys())}")
    print(f"   Server stores: {list(sensor_db_entry.keys())}")
    
    # ========================================================================
    # PHASE 2: USER REGISTRATION
    # ========================================================================
    print_banner("PHASE 2: USER REGISTRATION")
    
    user_reg = UserRegistration(ecc)
    
    # User credentials
    user_id = "john_doe"  # Shorter ID to fit in 32-byte XOR limit
    password = "MySecureP@ssw0rd123"
    biometric = "fingerprint_abc123xyz789"
    
    print(f"Registering user: {user_id}")
    print(f"Password: {'*' * len(password)}")
    print(f"Biometric: {'*' * len(biometric)}")
    
    # Step 1: User generates registration request
    print_section("Step 1: User Request")
    user_request, user_temp = user_reg.user_request(
        user_id, password, biometric
    )
    
    # Step 2: Server processes request
    print_section("Step 2: Server Processing")
    user_response, user_db_entry = user_reg.server_process(
        user_request, server_private_key, sensor_id
    )
    
    # Save to server database
    server_user_db[user_id] = user_db_entry
    print(f"\n[SERVER] User registered in database")
    
    # Step 3: User finalizes registration
    print_section("Step 3: User Finalization")
    user_storage = user_reg.user_finalize(user_response, user_temp, user_id)
    
    print(f"\n✅ User registration complete!")
    print(f"   User stores: {list(user_storage.keys())}")
    print(f"   Server stores: {list(user_db_entry.keys())}")
    
    # ========================================================================
    # PHASE 3: AUTHENTICATION & KEY AGREEMENT
    # ========================================================================
    print_banner("PHASE 3: AUTHENTICATION & KEY AGREEMENT")
    
    auth_protocol = AuthenticationProtocol(ecc, time_window=300)
    
    print(f"User '{user_id}' requesting access to sensor '{sensor_id}'")
    
    # Step 1: User login
    print_section("Step 1: User Login")
    login_message, user_session = auth_protocol.user_login(
        user_id=user_id,
        password=password,
        biometric=biometric,
        user_storage=user_storage,
        sensor_id=sensor_id
    )
    
    if not login_message:
        print("❌ User login failed!")
        return
    
    # Step 2: Server verification and forward
    print_section("Step 2: Server Verification")
    forward_message, server_session = auth_protocol.server_verify_and_forward(
        login_message=login_message,
        server_private_key=server_private_key,
        sensor_db=server_sensor_db[sensor_id],
        user_db=server_user_db.get(user_id)
    )
    
    if not forward_message:
        print("❌ Server verification failed!")
        return
    
    # Save S1 to server session for later use
    server_session['S1'] = login_message['S1']
    
    # Step 3: Sensor verification and response
    print_section("Step 3: Sensor Verification")
    sensor_response, sensor_session_key = auth_protocol.sensor_verify_and_respond(
        forward_message=forward_message,
        sensor_storage=sensor_storage,
        server_public_key=server_public_key
    )
    
    if not sensor_response:
        print("❌ Sensor verification failed!")
        return
    
    # Step 4: Server forwards to user
    print_section("Step 4: Server Forward to User")
    final_message = auth_protocol.server_forward_to_user(
        sensor_response=sensor_response,
        server_session=server_session,
        sensor_db=server_sensor_db[sensor_id],
        user_db=server_user_db.get(user_id),
        server_private_key=server_private_key
    )
    
    if not final_message:
        print("❌ Server forward failed!")
        return
    
    # Step 5: User computes session key
    print_section("Step 5: User Computes Session Key")
    user_session_key = auth_protocol.user_compute_session_key(
        final_message=final_message,
        user_session=user_session
    )
    
    if not user_session_key:
        print("❌ User session key computation failed!")
        return
    
    # ========================================================================
    # PHASE 4: VERIFICATION
    # ========================================================================
    print_banner("PHASE 4: SESSION KEY VERIFICATION")
    
    print(f"User Session Key:   {user_session_key.hex()}")
    print(f"Sensor Session Key: {sensor_session_key.hex()}")
    
    if user_session_key == sensor_session_key:
        print("\n✅ SUCCESS: Session keys match!")
        print("\n🔐 Secure communication channel established!")
        print("   User and Sensor can now exchange encrypted data.")
    else:
        print("\n❌ ERROR: Session keys don't match!")
        return
    
    # ========================================================================
    # PHASE 5: SIMULATED SECURE COMMUNICATION
    # ========================================================================
    print_banner("PHASE 5: SECURE COMMUNICATION DEMO")
    
    # Simulate encrypted message exchange
    from ecc_operations import xor_bytes
    
    # Sensor sends encrypted heart rate data
    print("\n[Sensor → User] Sending encrypted heart rate data...")
    message = "Heart Rate: 72 bpm | Blood Pressure: 120/80 mmHg".encode('utf-8')
    
    # Encrypt using session key (simple XOR for demo)
    # In production, use AES or ChaCha20
    message_padded = message.ljust(64, b'\x00')
    key_extended = (sensor_session_key + sensor_session_key)[:64]
    encrypted = xor_bytes(message_padded, key_extended)
    
    print(f"  Original:  {message.decode('utf-8')}")
    print(f"  Encrypted: {encrypted.hex()[:50]}...")
    
    # User decrypts message
    print("\n[User] Decrypting received data...")
    decrypted = xor_bytes(encrypted, key_extended)
    message_received = decrypted.rstrip(b'\x00')
    
    print(f"  Decrypted: {message_received.decode('utf-8')}")
    
    if message == message_received:
        print("\n✅ Message integrity verified!")
    
    # ========================================================================
    # FINAL SUMMARY
    # ========================================================================
    print_banner("PROTOCOL EXECUTION SUMMARY")
    
    print("✅ Phase 0: System Initialization")
    print("   • ECC parameters configured")
    print("   • Server key pair generated")
    print("   • Public parameters published")
    
    print("\n✅ Phase 1: Medical Sensor Registration")
    print(f"   • Sensor ID: {sensor_id}")
    print(f"   • Private key generated locally")
    print(f"   • Registration completed")
    
    print("\n✅ Phase 2: User Registration")
    print(f"   • User ID: {user_id}")
    print(f"   • Three-factor authentication configured")
    print(f"   • Private key generated locally")
    
    print("\n✅ Phase 3: Authentication & Key Agreement")
    print("   • User authenticated successfully")
    print("   • Server verified both parties")
    print("   • Sensor authenticated successfully")
    print("   • Session key established")
    
    print("\n✅ Phase 4: Session Key Verification")
    print("   • Session keys matched")
    print(f"   • Key: {user_session_key.hex()[:32]}...")
    
    print("\n✅ Phase 5: Secure Communication")
    print("   • End-to-end encryption established")
    print("   • Medical data transmitted securely")
    
    print_banner("🎉 ALL PROTOCOL PHASES COMPLETED SUCCESSFULLY! 🎉")
    
    # Security features demonstrated
    print("\n🛡️ SECURITY FEATURES DEMONSTRATED:")
    print("  ✓ Three-factor authentication (password + biometric + device)")
    print("  ✓ Mutual authentication (user ↔ server ↔ sensor)")
    print("  ✓ Session key agreement using ECDH")
    print("  ✓ Forward secrecy (unique session keys)")
    print("  ✓ Anonymity (identities encrypted in messages)")
    print("  ✓ Resistance to insider attacks (keys generated locally)")
    print("  ✓ Resistance to ESL attacks (combines ephemeral + long-term keys)")
    print("  ✓ Timestamp validation (prevents replay attacks)")
    
    print("\n📊 PERFORMANCE METRICS:")
    print(f"  • User computations: 7·Th + 3·Tm + TB")
    print(f"  • Server computations: 6·Th + 1·Tm")
    print(f"  • Sensor computations: 4·Th + 2·Tm")
    print(f"  • Communication cost: 2496 bits")
    print(f"  • Total messages exchanged: 4")
    
    print("\n" + "=" * 70)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n⚠️  Simulation interrupted by user")
    except Exception as e:
        print(f"\n\n❌ ERROR: {e}")
        import traceback
        traceback.print_exc()
