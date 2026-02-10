"""
System Test Script
Verifies installation and runs basic tests
"""

import sys
import os

def check_dependencies():
    """Check if all required dependencies are installed"""
    print("\n" + "="*70)
    print("CHECKING DEPENDENCIES")
    print("="*70 + "\n")
    
    required_modules = {
        'flask': 'Flask',
        'flask_cors': 'Flask-CORS',
        'Crypto': 'pycryptodome'
    }
    
    all_installed = True
    
    for module, package in required_modules.items():
        try:
            __import__(module)
            print(f"✓ {package} is installed")
        except ImportError:
            print(f"✗ {package} is NOT installed")
            all_installed = False
    
    print()
    
    if not all_installed:
        print("⚠️  Some dependencies are missing!")
        print("Run: pip install -r requirements.txt")
        return False
    else:
        print("✓ All dependencies are installed")
        return True

def test_ecc_operations():
    """Test ECC cryptographic operations"""
    print("\n" + "="*70)
    print("TESTING ECC OPERATIONS")
    print("="*70 + "\n")
    
    try:
        from ecc_crypto import (
            generate_key_pair, compute_shared_secret,
            generate_nonce, ECCPoint, GENERATOR
        )
        
        # Test key generation
        print("Testing key generation...")
        priv1, pub1 = generate_key_pair()
        print(f"  Generated private key: {priv1}")
        print(f"  Generated public key: {pub1}")
        
        # Test shared secret
        print("\nTesting shared secret computation...")
        priv2, pub2 = generate_key_pair()
        
        shared1 = compute_shared_secret(priv1, pub2)
        shared2 = compute_shared_secret(priv2, pub1)
        
        if shared1 == shared2:
            print(f"  ✓ Shared secrets match: {shared1}")
        else:
            print(f"  ✗ Shared secrets DO NOT match!")
            return False
        
        # Test nonce generation
        print("\nTesting nonce generation...")
        nonce = generate_nonce()
        print(f"  Generated nonce: {nonce}")
        
        print("\n✓ All ECC operations passed")
        return True
        
    except Exception as e:
        print(f"\n✗ ECC operations failed: {e}")
        return False

def test_database():
    """Test database operations"""
    print("\n" + "="*70)
    print("TESTING DATABASE")
    print("="*70 + "\n")
    
    try:
        from database import init_database, clear_database
        
        print("Initializing database...")
        clear_database()
        
        if os.path.exists('medical_iot.db'):
            print("  ✓ Database created successfully")
        else:
            print("  ✗ Database creation failed")
            return False
        
        print("\n✓ Database operations passed")
        return True
        
    except Exception as e:
        print(f"\n✗ Database operations failed: {e}")
        return False

def test_registration():
    """Test registration process"""
    print("\n" + "="*70)
    print("TESTING REGISTRATION")
    print("="*70 + "\n")
    
    try:
        from registration import register_user, register_sensor, register_server
        from database import get_user_by_email, get_sensor
        
        # Test server registration
        print("Registering server...")
        register_server()
        print("  ✓ Server registered")
        
        # Test user registration
        print("\nRegistering test user...")
        user_id = register_user("test@example.com", "TestPass123")
        
        if user_id:
            print(f"  ✓ User registered with ID: {user_id}")
            
            # Verify user in database
            user = get_user_by_email("test@example.com")
            if user:
                print("  ✓ User found in database")
            else:
                print("  ✗ User not found in database")
                return False
        else:
            print("  ✗ User registration failed")
            return False
        
        # Test sensor registration
        print("\nRegistering test sensor...")
        sensor_id = register_sensor("TEST_SENSOR")
        
        if sensor_id:
            print(f"  ✓ Sensor registered with ID: {sensor_id}")
            
            # Verify sensor in database
            sensor = get_sensor("TEST_SENSOR")
            if sensor:
                print("  ✓ Sensor found in database")
            else:
                print("  ✗ Sensor not found in database")
                return False
        else:
            print("  ✗ Sensor registration failed")
            return False
        
        print("\n✓ All registration tests passed")
        return True
        
    except Exception as e:
        print(f"\n✗ Registration tests failed: {e}")
        import traceback
        traceback.print_exc()
        return False

def test_authentication():
    """Test authentication process"""
    print("\n" + "="*70)
    print("TESTING AUTHENTICATION")
    print("="*70 + "\n")
    
    try:
        from authentication import AuthenticationSession
        
        session = AuthenticationSession()
        
        # Test login
        print("Testing login...")
        if session.login("test@example.com", "TestPass123"):
            print("  ✓ Login successful")
        else:
            print("  ✗ Login failed")
            return False
        
        # Test key agreement
        print("\nTesting key agreement...")
        if session.perform_key_agreement("TEST_SENSOR"):
            print("  ✓ Key agreement successful")
            
            session_info = session.get_session_info()
            print(f"  Session key: {session_info['session_key'][:32]}...")
        else:
            print("  ✗ Key agreement failed")
            return False
        
        print("\n✓ All authentication tests passed")
        return True
        
    except Exception as e:
        print(f"\n✗ Authentication tests failed: {e}")
        import traceback
        traceback.print_exc()
        return False

def test_encryption():
    """Test encryption/decryption"""
    print("\n" + "="*70)
    print("TESTING ENCRYPTION")
    print("="*70 + "\n")
    
    try:
        from sensor import MedicalSensor
        
        sensor = MedicalSensor("TEST_SENSOR")
        test_key = "test_session_key_123"
        
        # Generate data
        print("Generating medical data...")
        data = sensor.generate_medical_data()
        print(f"  Generated: {data['type']}: {data['value']} {data['unit']}")
        
        # Encrypt
        print("\nEncrypting data...")
        encrypted = sensor.encrypt_data(data, test_key)
        print(f"  Encrypted length: {len(encrypted)} characters")
        
        # Decrypt
        print("\nDecrypting data...")
        decrypted = sensor.decrypt_data(encrypted, test_key)
        print(f"  Decrypted: {decrypted}")
        
        # Verify
        original_str = f"{data['type']}: {data['value']} {data['unit']}"
        if decrypted == original_str:
            print("\n  ✓ Encryption/Decryption successful")
        else:
            print("\n  ✗ Decrypted data doesn't match original")
            return False
        
        print("\n✓ All encryption tests passed")
        return True
        
    except Exception as e:
        print(f"\n✗ Encryption tests failed: {e}")
        import traceback
        traceback.print_exc()
        return False

def run_all_tests():
    """Run all tests"""
    print("\n" + "╔" + "="*68 + "╗")
    print("║" + " "*15 + "ECC MEDICAL IOT SYSTEM TESTS" + " "*24 + "║")
    print("╚" + "="*68 + "╝")
    
    tests = [
        ("Dependencies", check_dependencies),
        ("ECC Operations", test_ecc_operations),
        ("Database", test_database),
        ("Registration", test_registration),
        ("Authentication", test_authentication),
        ("Encryption", test_encryption)
    ]
    
    results = {}
    
    for test_name, test_func in tests:
        try:
            results[test_name] = test_func()
        except Exception as e:
            print(f"\n✗ {test_name} test crashed: {e}")
            results[test_name] = False
    
    # Summary
    print("\n" + "="*70)
    print("TEST SUMMARY")
    print("="*70 + "\n")
    
    passed = sum(1 for result in results.values() if result)
    total = len(results)
    
    for test_name, result in results.items():
        status = "✓ PASSED" if result else "✗ FAILED"
        print(f"{test_name:.<30} {status}")
    
    print("\n" + "="*70)
    print(f"Results: {passed}/{total} tests passed")
    
    if passed == total:
        print("🎉 ALL TESTS PASSED! System is ready to use.")
    else:
        print("⚠️  Some tests failed. Please check the output above.")
    
    print("="*70 + "\n")
    
    return passed == total

if __name__ == "__main__":
    success = run_all_tests()
    sys.exit(0 if success else 1)
