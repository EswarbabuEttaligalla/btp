"""
Authentication Module
Handles login and session key agreement (Phase 3 & 4)
"""

from ecc_crypto import (
    hash_password, generate_nonce, ECCPoint,
    compute_shared_secret, derive_session_key
)
from database import get_user_by_email, get_sensor, store_session

class AuthenticationSession:
    def __init__(self):
        self.user_data = None
        self.sensor_data = None
        self.nonce_user = None
        self.nonce_sensor = None
        self.session_key = None
        self.authenticated = False
    
    def login(self, email, password):
        """Phase 3: User Login"""
        print("\n" + "="*70)
        print("PHASE 3: LOGIN PHASE")
        print("="*70)
        
        print(f"\n[LOGIN] User attempting login: {email}")
        
        # Get user from database
        user = get_user_by_email(email)
        
        if not user:
            print("[LOGIN] ERROR: User not found")
            print("="*70 + "\n")
            return False
        
        # Verify password
        password_hash = hash_password(password)
        
        if user['password_hash'] != password_hash:
            print("[LOGIN] ERROR: Invalid password")
            print("="*70 + "\n")
            return False
        
        print(f"[LOGIN] Password verified successfully")
        print(f"[LOGIN] User ID: {user['id']}")
        
        self.user_data = user
        
        # Generate nonces
        self.nonce_user = generate_nonce()
        self.nonce_sensor = generate_nonce()
        
        print(f"\n[USER] Generated Nonce (ru): {self.nonce_user}")
        print(f"[SENSOR] Generated Nonce (rs): {self.nonce_sensor}")
        
        print("\n[LOGIN] Login successful")
        print("="*70 + "\n")
        
        return True
    
    def perform_key_agreement(self, sensor_id="SENSOR_001"):
        """Phase 4: Authentication & Session Key Agreement"""
        print("\n" + "="*70)
        print("PHASE 4: AUTHENTICATION & SESSION KEY AGREEMENT")
        print("="*70)
        
        if not self.user_data:
            print("[ERROR] User not authenticated")
            return False
        
        # Get sensor data
        sensor = get_sensor(sensor_id)
        if not sensor:
            print(f"[ERROR] Sensor {sensor_id} not found")
            return False
        
        self.sensor_data = sensor
        
        print(f"\n[KEY AGREEMENT] User: {self.user_data['email']}")
        print(f"[KEY AGREEMENT] Sensor: {sensor_id}")
        
        # User computes shared secret: SK_user = xu × Xs
        user_private_key = self.user_data['private_key']
        sensor_public_key = ECCPoint(*self.sensor_data['public_key'])
        
        sk_user = compute_shared_secret(user_private_key, sensor_public_key)
        
        print(f"\n[USER] Computing: SK_user = xu × Xs")
        print(f"[USER] Session Key Point: {sk_user}")
        
        # Sensor computes shared secret: SK_sensor = xs × Xu
        sensor_private_key = self.sensor_data['private_key']
        user_public_key = ECCPoint(*self.user_data['public_key'])
        
        sk_sensor = compute_shared_secret(sensor_private_key, user_public_key)
        
        print(f"\n[SENSOR] Computing: SK_sensor = xs × Xu")
        print(f"[SENSOR] Session Key Point: {sk_sensor}")
        
        # Verify session keys match
        keys_match = (sk_user == sk_sensor)
        
        print(f"\n[VERIFICATION] Session Key Match: {keys_match}")
        
        if not keys_match:
            print("[ERROR] Session key agreement failed!")
            print("="*70 + "\n")
            return False
        
        # Derive final session key: SK_final = SHA256(shared_secret || ru || rs)
        session_key = derive_session_key(sk_user, self.nonce_user, self.nonce_sensor)
        self.session_key = session_key
        
        print(f"\n[SESSION KEY] Deriving: SK = SHA256(shared_secret || ru || rs)")
        print(f"[SESSION KEY] Final Session Key: {session_key}")
        
        # Store session in database
        session_id = store_session(
            self.user_data['id'],
            self.sensor_data['id'],
            session_key,
            self.nonce_user,
            self.nonce_sensor
        )
        
        self.authenticated = True
        
        print(f"\n[SUCCESS] Session established with ID: {session_id}")
        print("="*70 + "\n")
        
        return True
    
    def get_session_info(self):
        """Get current session information"""
        if not self.authenticated:
            return None
        
        return {
            'user_email': self.user_data['email'],
            'sensor_id': self.sensor_data['sensor_id'],
            'session_key': self.session_key,
            'nonce_user': self.nonce_user,
            'nonce_sensor': self.nonce_sensor,
            'user_public_key': self.user_data['public_key'],
            'sensor_public_key': self.sensor_data['public_key']
        }

if __name__ == "__main__":
    # Test authentication
    session = AuthenticationSession()
    
    # Login
    if session.login("eswar@gmail.com", "Eswar@123"):
        # Perform key agreement
        if session.perform_key_agreement():
            print("\n[TEST] Authentication and key agreement successful!")
            info = session.get_session_info()
            print(f"Session Key: {info['session_key']}")
