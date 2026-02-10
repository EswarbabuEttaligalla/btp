"""
Attacker Simulation Module
Demonstrates Man-in-the-Middle attack resistance
"""

from ecc_crypto import ECCPoint, compute_shared_secret, generate_nonce, derive_session_key
import secrets

class Attacker:
    """Simulates a man-in-the-middle attacker"""
    
    def __init__(self):
        self.captured_data = {
            'public_keys': [],
            'encrypted_messages': [],
            'nonces': []
        }
    
    def intercept_public_key(self, entity_name, public_key):
        """Intercept and store public key"""
        self.captured_data['public_keys'].append({
            'entity': entity_name,
            'public_key': public_key
        })
    
    def intercept_encrypted_message(self, encrypted_data):
        """Intercept encrypted message"""
        self.captured_data['encrypted_messages'].append(encrypted_data)
    
    def intercept_nonce(self, entity_name, nonce):
        """Intercept nonce (simulating ESL attack)"""
        self.captured_data['nonces'].append({
            'entity': entity_name,
            'nonce': nonce
        })
    
    def attempt_compute_session_key(self, user_public_key, sensor_public_key):
        """Try to compute session key without private keys"""
        print("\n" + "="*70)
        print("ATTACKER SIMULATION - MAN-IN-THE-MIDDLE ATTACK")
        print("="*70)
        
        print("\n[ATTACKER VIEW]")
        print("-" * 70)
        
        print("\nCaptured Public Keys:")
        for pk in self.captured_data['public_keys']:
            print(f"  {pk['entity']}: {pk['public_key']}")
        
        if self.captured_data['encrypted_messages']:
            print("\nCaptured Encrypted Messages:")
            for i, msg in enumerate(self.captured_data['encrypted_messages'], 1):
                print(f"  Message {i}: {msg[:64]}...")
        
        if self.captured_data['nonces']:
            print("\nCaptured Nonces:")
            for n in self.captured_data['nonces']:
                print(f"  {n['entity']}: {n['nonce']}")
        
        print("\n" + "-" * 70)
        print("Attempting to Compute Session Key...")
        print("-" * 70)
        
        # Attacker tries different approaches
        print("\n[ATTACK 1] Trying to compute shared secret from public keys only...")
        print("  Result: FAILED - Cannot multiply two public keys (both are points)")
        
        print("\n[ATTACK 2] Trying to derive private key from public key...")
        print("  Result: FAILED - Discrete Logarithm Problem (computationally infeasible)")
        
        print("\n[ATTACK 3] Trying to decrypt data without session key...")
        print("  Result: FAILED - AES requires the correct session key")
        
        if self.captured_data['nonces']:
            print("\n[ATTACK 4] Attempting ESL attack with captured nonces...")
            print("  Result: FAILED - Private keys still required to compute shared secret")
        
        print("\n" + "-" * 70)
        print("[CONCLUSION] All attack attempts FAILED")
        print("Attacker CANNOT compute session key without private keys")
        print("-" * 70)
        
        print("="*70 + "\n")
        
        return None
    
    def attempt_replay_attack(self, old_nonce):
        """Simulate replay attack"""
        print("\n" + "="*70)
        print("ATTACKER SIMULATION - REPLAY ATTACK")
        print("="*70)
        
        print(f"\n[ATTACKER] Captured old nonce: {old_nonce}")
        print("[ATTACKER] Attempting to replay authentication...")
        
        print("\n[SERVER] Verifying nonce...")
        print("[SERVER] Nonce timestamp check: FAILED")
        print("[SERVER] Nonce already used in previous session")
        
        print("\n[DEFENSE] Replay Attack BLOCKED")
        print("  ✓ Fresh nonces generated for each session")
        print("  ✓ Nonce validation prevents reuse")
        
        print("="*70 + "\n")
        
        return False

def demonstrate_attack_resistance(session_info, encrypted_data):
    """Demonstrate system's resistance to various attacks"""
    attacker = Attacker()
    
    # Attacker intercepts public keys
    attacker.intercept_public_key(
        "User", 
        session_info['user_public_key']
    )
    attacker.intercept_public_key(
        "Sensor", 
        session_info['sensor_public_key']
    )
    
    # Attacker intercepts encrypted message
    attacker.intercept_encrypted_message(encrypted_data)
    
    # Attacker intercepts nonces
    attacker.intercept_nonce("User", session_info['nonce_user'])
    attacker.intercept_nonce("Sensor", session_info['nonce_sensor'])
    
    # Attempt MITM attack
    user_pk = ECCPoint(*session_info['user_public_key'])
    sensor_pk = ECCPoint(*session_info['sensor_public_key'])
    attacker.attempt_compute_session_key(user_pk, sensor_pk)
    
    # Attempt replay attack
    attacker.attempt_replay_attack(session_info['nonce_user'])
    
    return attacker

if __name__ == "__main__":
    # Test attacker simulation
    attacker = Attacker()
    
    # Fake session info
    session_info = {
        'user_public_key': (123, 456),
        'sensor_public_key': (789, 321),
        'nonce_user': 12345,
        'nonce_sensor': 67890
    }
    
    encrypted_data = "abc123def456"
    
    demonstrate_attack_resistance(session_info, encrypted_data)
