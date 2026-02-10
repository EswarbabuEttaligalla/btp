"""
Complete System Demonstration
Runs all 5 phases and demonstrates the complete protocol
"""

from registration import initialize_system
from authentication import AuthenticationSession
from sensor import MedicalSensor, sense_and_transmit
from attacker import demonstrate_attack_resistance
from security_analysis import analyze_security, print_cryptographic_strength

def run_complete_demo():
    """Run complete demonstration of all 5 phases"""
    
    print("\n" + "╔" + "="*68 + "╗")
    print("║" + " "*10 + "ECC-BASED MEDICAL IOT AUTHENTICATION SYSTEM" + " "*15 + "║")
    print("║" + " "*15 + "COMPLETE PROTOCOL DEMONSTRATION" + " "*22 + "║")
    print("╚" + "="*68 + "╝\n")
    
    # Phase 1 & 2: System Initialization and Registration
    print("\n📋 Starting System Initialization...\n")
    initialize_system()
    
    input("\n⏸️  Press Enter to continue to Phase 3 (Login)...\n")
    
    # Phase 3: Login
    print("\n📋 Starting Login Phase...\n")
    session = AuthenticationSession()
    
    DEFAULT_EMAIL = "eswar@gmail.com"
    DEFAULT_PASSWORD = "Eswar@123"
    
    if not session.login(DEFAULT_EMAIL, DEFAULT_PASSWORD):
        print("\n❌ Login failed! Exiting...")
        return
    
    input("\n⏸️  Press Enter to continue to Phase 4 (Key Agreement)...\n")
    
    # Phase 4: Authentication & Session Key Agreement
    print("\n📋 Starting Authentication & Key Agreement Phase...\n")
    
    if not session.perform_key_agreement():
        print("\n❌ Key agreement failed! Exiting...")
        return
    
    session_info = session.get_session_info()
    
    input("\n⏸️  Press Enter to continue to Phase 5 (Secure Data Transmission)...\n")
    
    # Phase 5: Secure Data Transmission
    print("\n📋 Starting Secure Data Transmission Phase...\n")
    
    sensor = MedicalSensor()
    medical_data = sensor.generate_medical_data()
    encrypted_data = sensor.encrypt_data(medical_data, session_info['session_key'])
    
    input("\n⏸️  Press Enter to view Attacker Simulation...\n")
    
    # Attacker Simulation
    print("\n📋 Demonstrating Attack Resistance...\n")
    demonstrate_attack_resistance(session_info, encrypted_data)
    
    # Decrypt data
    print("\n📋 User Decrypting Received Data...\n")
    decrypted_data = sensor.decrypt_data(encrypted_data, session_info['session_key'])
    
    input("\n⏸️  Press Enter to view Security Analysis...\n")
    
    # Security Analysis
    analyze_security()
    print_cryptographic_strength()
    
    # Summary
    print("\n" + "╔" + "="*68 + "╗")
    print("║" + " "*20 + "DEMONSTRATION COMPLETE" + " "*26 + "║")
    print("╚" + "="*68 + "╝\n")
    
    print("✅ All 5 Phases Executed Successfully:")
    print("   1. ✓ System Initialization")
    print("   2. ✓ Registration (User & Sensor)")
    print("   3. ✓ Login Phase")
    print("   4. ✓ Authentication & Session Key Agreement")
    print("   5. ✓ Secure Data Transmission")
    print("\n✅ Security Features Demonstrated:")
    print("   ✓ ECC-based key agreement")
    print("   ✓ Session key generation")
    print("   ✓ AES-256 encryption")
    print("   ✓ Attack resistance (MITM, Replay, ESL, etc.)")
    print("\n✅ This implementation proves:")
    print("   ✓ Practical realization of research paper")
    print("   ✓ End-to-end security for medical IoT")
    print("   ✓ Protection against multiple attack vectors")
    
    print("\n" + "="*70)
    print("Thank you for reviewing the demonstration!")
    print("="*70 + "\n")

if __name__ == "__main__":
    run_complete_demo()
