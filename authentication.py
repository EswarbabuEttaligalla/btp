"""
Authentication and Key Agreement Phase Implementation  
======================================================

This module implements the authentication and key agreement protocol
that allows a user to securely access data from medical sensors.

Author: Implementation based on sensors-25-06567-v2 paper
Date: February 2026
"""

import secrets
import time
from typing import Dict, Any, Tuple, Optional
from ecc_operations import ECCCryptography, HashFunction, xor_bytes
from registration import FuzzyExtractor


class AuthenticationProtocol:
    """
    Implements the three-party authentication and key agreement protocol
    between User, Server, and Medical Sensor
    """
    
    def __init__(self, ecc: ECCCryptography, time_window: int = 5):
        """
        Initialize authentication protocol
        
        Args:
            ecc: ECC cryptography instance
            time_window: Timestamp validity window in seconds (ΔT)
        """
        self.ecc = ecc
        self.time_window = time_window
        self.fuzzy = FuzzyExtractor()
    
    def user_login(self,
                  user_id: str,
                  password: str,
                  biometric: str,
                  user_storage: Dict[str, Any],
                  sensor_id: str) -> Tuple[Optional[Dict], Optional[Dict]]:
        """
        STEP 1: User Login and Authentication Request
        
        Protocol Steps:
        1. Input ID*u, PW*u, Bio*u
        2. Compute δ*u = Rep(Biou, θu)
        3. Calculate HPW*u = h(PW*u || δ*u || a)
        4. Compute B*1 = B2 ⊕ h(HPW*u || ID*u)
        5. Calculate A*2 = h(ID*u || HPW*u || B*1) mod n0
        6. Verify A*2 == A2 (local authentication)
        7. Generate random a1 and timestamp T1
        8. Compute:
           - S1 = a1·Ku
           - S2 = (a1·ku mod q)·PK
           - S3 = h(S1 || S2) ⊕ (IDu || IDms)
           - S4 = h(B*1 || IDu || S1 || S2 || IDms)
        9. Send {S1, S3, S4} to Server
        
        Args:
            user_id: User identifier
            password: User password
            biometric: Biometric data
            user_storage: User's stored parameters
            sensor_id: Target sensor ID
            
        Returns:
            (login_message, user_session_data) or (None, None) if failed
        """
        print(f"\n{'='*70}")
        print(f"STEP 1: USER LOGIN")
        print(f"{'='*70}")
        print(f"[User] Attempting login for: {user_id}")
        print(f"[User] Target sensor: {sensor_id}")
        
        # Extract stored parameters
        Ku = user_storage['Ku']
        A2_stored = user_storage['A2']
        B2 = user_storage['B2']
        n0 = user_storage['n0']
        theta = user_storage['theta']
        PK = user_storage['PK']
        ku = user_storage['ku_private']
        a = user_storage.get('a', 0)  # Get stored 'a' value
        
        # Step 1: Reproduce biometric key
        delta_star = self.fuzzy.reproduce(biometric, theta)
        print(f"[User] Reproduced biometric δ*: {delta_star.hex()[:16]}...")
        
        # Step 2: Calculate HPW*u using stored 'a'
        HPW_star = HashFunction.hash(password, delta_star, a)
        print(f"[User] Computed HPW*u: {HPW_star.hex()[:32]}...")
        
        # Step 3: Calculate B*1 = B2 ⊕ h(HPW*u || ID*u)
        hash_HPW_ID = HashFunction.hash(HPW_star, user_id)
        B1_star = xor_bytes(B2, hash_HPW_ID)
        print(f"[User] Computed B*1: {B1_star.hex()[:32]}...")
        
        # Step 4: Calculate A*2 for verification
        hash_value = HashFunction.hash_to_int(user_id, HPW_star, B1_star)
        A2_star = hash_value % n0
        print(f"[User] Computed A*2: {A2_star}")
        print(f"[User] Stored A2: {A2_stored}")
        
        # Step 5: Verify local authentication
        if A2_star != A2_stored:
            print(f"[User] ❌ LOCAL AUTHENTICATION FAILED!")
            print(f"[User] Invalid password or biometric!")
            return None, None
        
        print(f"[User] ✅ Local authentication successful!")
        
        # Step 6: Generate random number a1
        a1 = secrets.randbelow(self.ecc.n - 1) + 1
        print(f"[User] Generated session random a1: {a1}")
        
        # Step 7: Generate timestamp
        T1 = int(time.time())
        print(f"[User] Generated timestamp T1: {T1}")
        
        # Step 8: Compute S1 = a1·Ku
        S1 = self.ecc.curve.scalar_multiplication(a1, Ku)
        print(f"[User] Computed S1 = a1·Ku: {S1}")
        
        # Step 9: Compute S2 = (a1·ku mod q)·PK
        a1_ku = (a1 * ku) % self.ecc.n
        S2 = self.ecc.curve.scalar_multiplication(a1_ku, PK)
        print(f"[User] DEBUG: a1={a1}, ku={ku}, a1*ku mod n={a1_ku}, PK={PK}")
        print(f"[User] Computed S2 = (a1·ku)·PK: {S2}")
        
        # Step 10: Compute S3 = h(S1 || S2) ⊕ (IDu || IDms)
        # Truncate/pad ID concatenation to match hash length (32 bytes)
        hash_S1_S2 = HashFunction.hash(S1, S2)
        id_concat = (user_id + "|" + sensor_id).encode('utf-8')
        # Truncate to 32 bytes if longer, then pad with null bytes if shorter
        id_concat = id_concat[:32].ljust(32, b'\x00')
        S3 = xor_bytes(hash_S1_S2, id_concat)
        print(f"[User] Computed S3 = h(S1||S2) ⊕ (IDu||IDms): {S3.hex()[:32]}...")
        
        # Step 11: Compute S4 = h(B*1 || IDu || S1 || S2 || IDms)
        S4 = HashFunction.hash(B1_star, user_id, S1, S2, sensor_id)
        print(f"[User] Computed S4: {S4.hex()[:32]}...")
        
        # Prepare login message
        login_message = {
            'S1': S1,
            'S3': S3,
            'S4': S4,
            'T1': T1
        }
        
        # Save session data
        user_session = {
            'a1': a1,
            'ku': ku,
            'S1': S1,
            'S2': S2,
            'B1_star': B1_star,
            'user_id': user_id,
            'sensor_id': sensor_id
        }
        
        print(f"[User] 📤 Sending login request to server...")
        return login_message, user_session
    
    def server_verify_and_forward(self,
                                  login_message: Dict[str, Any],
                                  server_private_key: int,
                                  sensor_db: Dict[str, Any],
                                  user_db: Dict[str, Any] = None) -> Tuple[Optional[Dict], Optional[Dict]]:
        """
        STEP 2: Server Verification and Forward to Sensor
        
        Protocol Steps:
        1. Check timestamp: |T'1 - T1| < ΔT
        2. Compute S'2 = rk·S1
        3. Extract ID'u || ID'ms = h(S1 || S'2) ⊕ S3
        4. Calculate S'4 = h(B1 || ID'u || S1 || S'2 || ID'ms)
        5. Verify S'4 == S4
        6. Generate timestamp T2
        7. Compute:
           - S5 = h(Wsr || T2)
           - S6 = S5 ⊕ ID'u
           - S7 = h(S1 || S5 || ID'ms || ID'u)
        8. Send {S1, S6, S7} to Sensor
        
        Args:
            login_message: Message from user
            server_private_key: Server's private key (rk)
            sensor_db: Server database with sensor info
            
        Returns:
            (forward_message, server_session) or (None, None) if failed
        """
        print(f"\n{'='*70}")
        print(f"STEP 2: SERVER VERIFICATION")
        print(f"{'='*70}")
        
        S1 = login_message['S1']
        S3 = login_message['S3']
        S4 = login_message['S4']
        T1 = login_message['T1']
        
        # Step 1: Verify timestamp
        current_time = int(time.time())
        time_diff = abs(current_time - T1)
        print(f"[Server] Checking timestamp: diff = {time_diff}s (max = {self.time_window}s)")
        
        if time_diff > self.time_window:
            print(f"[Server] ❌ TIMESTAMP VERIFICATION FAILED!")
            return None, None
        
        print(f"[Server] ✅ Timestamp valid")
        
        # Step 2: Compute S'2 = rk·S1
        S2_prime = self.ecc.curve.scalar_multiplication(server_private_key, S1)
        print(f"[Server] DEBUG: rk={server_private_key}, S1={S1}")
        print(f"[Server] Computed S'2 = rk·S1: {S2_prime}")
        
        # Step 3: Extract identities: ID'u || ID'ms = h(S1 || S'2) ⊕ S3
        hash_S1_S2 = HashFunction.hash(S1, S2_prime)
        id_concat = xor_bytes(hash_S1_S2, S3)
        id_string = id_concat.rstrip(b'\x00').decode('utf-8')
        
        try:
            user_id_prime, sensor_id_prime = id_string.split('|')
            print(f"[Server] Extracted ID'u: {user_id_prime}")
            print(f"[Server] Extracted ID'ms: {sensor_id_prime}")
        except:
            print(f"[Server] ❌ FAILED TO EXTRACT IDENTITIES!")
            return None, None
        
        # Step 4: Retrieve b from user database and recompute B1
        # B1 = h(IDu || rk || b)
        if user_db and 'b' in user_db:
            b = user_db['b']
            B1 = HashFunction.hash(user_id_prime, server_private_key, b)
            print(f"[Server] Recomputed B1 = h(ID'u || rk || b): {B1.hex()[:32]}...")
        else:
            # Fallback for demo/testing
            print(f"[Server] WARNING: User database not provided, using b=0")
            B1 = HashFunction.hash(user_id_prime, server_private_key, 0)
        
        # Step 5: Calculate S'4 and verify
        S4_prime = HashFunction.hash(B1, user_id_prime, S1, S2_prime, sensor_id_prime)
        print(f"[Server] Computed S'4: {S4_prime.hex()[:32]}...")
        print(f"[Server] Received S4:  {S4.hex()[:32]}...")
        
        if S4_prime != S4:
            print(f"[Server] ❌ USER AUTHENTICATION FAILED!")
            return None, None
        
        print(f"[Server] ✅ User authenticated successfully!")
        
        # Step 6: Generate timestamp T2
        T2 = int(time.time())
        print(f"[Server] Generated timestamp T2: {T2}")
        
        # Step 7: Retrieve Wsr from database
        Wsr = sensor_db.get('Wsr')
        if not Wsr:
            print(f"[Server] ❌ Sensor not found in database!")
            return None, None
        
        # Step 8: Compute S5 = h(Wsr || T2)
        S5 = HashFunction.hash(Wsr, T2)
        print(f"[Server] Computed S5 = h(Wsr || T2): {S5.hex()[:32]}...")
        
        # Step 9: Compute S6 = S5 ⊕ ID'u
        user_id_bytes = user_id_prime.encode('utf-8').ljust(32, b'\x00')
        S6 = xor_bytes(S5, user_id_bytes)
        print(f"[Server] Computed S6 = S5 ⊕ ID'u: {S6.hex()[:32]}...")
        
        # Step 10: Compute S7 = h(S1 || S5 || ID'ms || ID'u)
        S7 = HashFunction.hash(S1, S5, sensor_id_prime, user_id_prime)
        print(f"[Server] Computed S7: {S7.hex()[:32]}...")
        
        # Prepare forward message to sensor
        forward_message = {
            'S1': S1,
            'S6': S6,
            'S7': S7,
            'T2': T2
        }
        
        # Save server session data
        server_session = {
            'user_id': user_id_prime,
            'sensor_id': sensor_id_prime,
            'S2_prime': S2_prime
        }
        
        print(f"[Server] 📤 Forwarding authentication to sensor...")
        return forward_message, server_session
    
    def sensor_verify_and_respond(self,
                                 forward_message: Dict[str, Any],
                                 sensor_storage: Dict[str, Any],
                                 server_public_key: Tuple[int, int]) -> Tuple[Optional[Dict], Optional[bytes]]:
        """
        STEP 3: Sensor Verification and Session Key Generation
        
        Protocol Steps:
        1. Check timestamp: |T'2 - T2| < ΔT
        2. Compute S'5 = h(Wrs || T'2)
        3. Extract ID''u = S'5 ⊕ S6
        4. Calculate S'7 = h(S1 || S'5 || IDms || ID''u)
        5. Verify S'7 == S7
        6. Generate random c1
        7. Compute:
           - S8 = c1·Kms
           - S = (c1·kms mod q)·S1
           - SK = h(S1 || S8 || S)  [SESSION KEY]
           - S9 = h(S1 || S8 || IDms || Kms)
        8. Send {S8, S9} to Server
        
        Args:
            forward_message: Message from server
            sensor_storage: Sensor's stored parameters
            server_public_key: Server's public key (to compute Wrs)
            
        Returns:
            (response_message, session_key) or (None, None) if failed
        """
        print(f"\n{'='*70}")
        print(f"STEP 3: SENSOR VERIFICATION")
        print(f"{'='*70}")
        
        S1 = forward_message['S1']
        S6 = forward_message['S6']
        S7 = forward_message['S7']
        T2 = forward_message['T2']
        
        # Extract stored parameters
        sensor_id = sensor_storage.get('user_id', 'sensor001')  # Using user_id field
        Kms = sensor_storage['Kms']
        kms = sensor_storage['kms_private']
        
        # Step 1: Verify timestamp
        current_time = int(time.time())
        time_diff = abs(current_time - T2)
        print(f"[Sensor] Checking timestamp: diff = {time_diff}s (max = {self.time_window}s)")
        
        if time_diff > self.time_window:
            print(f"[Sensor] ❌ TIMESTAMP VERIFICATION FAILED!")
            return None, None
        
        print(f"[Sensor] ✅ Timestamp valid")
        
        # Step 2: Compute Wrs = kms·PK
        Wrs = self.ecc.curve.scalar_multiplication(kms, server_public_key)
        print(f"[Sensor] Computed Wrs = kms·PK")
        
        # Step 3: Compute S'5 = h(Wrs || T2)
        S5_prime = HashFunction.hash(Wrs, T2)
        print(f"[Sensor] Computed S'5 = h(Wrs || T2): {S5_prime.hex()[:32]}...")
        
        # Step 4: Extract ID''u = S'5 ⊕ S6
        user_id_bytes = xor_bytes(S5_prime, S6)
        user_id_prime = user_id_bytes.rstrip(b'\x00').decode('utf-8')
        print(f"[Sensor] Extracted ID''u: {user_id_prime}")
        
        # Step 5: Calculate S'7 and verify
        S7_prime = HashFunction.hash(S1, S5_prime, sensor_id, user_id_prime)
        print(f"[Sensor] Computed S'7: {S7_prime.hex()[:32]}...")
        print(f"[Sensor] Received S7:  {S7.hex()[:32]}...")
        
        if S7_prime != S7:
            print(f"[Sensor] ❌ SERVER AUTHENTICATION FAILED!")
            return None, None
        
        print(f"[Sensor] ✅ Server authenticated successfully!")
        
        # Step 6: Generate random c1
        c1 = secrets.randbelow(self.ecc.n - 1) + 1
        print(f"[Sensor] Generated session random c1: {c1}")
        
        # Step 7: Compute S8 = c1·Kms
        S8 = self.ecc.curve.scalar_multiplication(c1, Kms)
        print(f"[Sensor] Computed S8 = c1·Kms: {S8}")
        
        # Step 8: Compute S = (c1·kms mod q)·S1
        c1_kms = (c1 * kms) % self.ecc.n
        S = self.ecc.curve.scalar_multiplication(c1_kms, S1)
        print(f"[Sensor] Computed S = (c1·kms)·S1: {S}")
        
        # Step 9: Compute SESSION KEY: SK = h(S1 || S8 || S)
        session_key = HashFunction.hash(S1, S8, S)
        print(f"[Sensor] 🔑 Generated SESSION KEY: {session_key.hex()[:32]}...")
        
        # Step 10: Compute S9 = h(S1 || S8 || IDms || Kms)
        S9 = HashFunction.hash(S1, S8, sensor_id, Kms)
        print(f"[Sensor] Computed S9: {S9.hex()[:32]}...")
        
        # Prepare response
        response_message = {
            'S8': S8,
            'S9': S9
        }
        
        print(f"[Sensor] 📤 Sending response to server...")
        return response_message, session_key
    
    def server_forward_to_user(self,
                              sensor_response: Dict[str, Any],
                              server_session: Dict[str, Any],
                              sensor_db: Dict[str, Any],
                              user_db: Dict[str, Any] = None,
                              server_private_key: int = None) -> Optional[Dict]:
        """
        STEP 4: Server Forwards Response to User
        
        Protocol Steps:
        1. Compute S'9 = h(S1 || S8 || ID'ms || K'ms)
        2. Verify S'9 == S9
        3. Calculate S10 = h(S1 || S'2 || ID'u || ID'ms || B'1 || S8)
        4. Send {S8, S10} to User
        
        Args:
            sensor_response: Response from sensor
            server_session: Server session data
            sensor_db: Sensor database entry
            
        Returns:
            final_message or None if failed
        """
        print(f"\n{'='*70}")
        print(f"STEP 4: SERVER FORWARD TO USER")
        print(f"{'='*70}")
        
        S8 = sensor_response['S8']
        S9 = sensor_response['S9']
        
        S1 = server_session.get('S1')  # Would be saved from step 2
        user_id = server_session['user_id']
        sensor_id = server_session['sensor_id']
        S2_prime = server_session['S2_prime']
        
        # Step 1: Retrieve Kms from database
        Kms = sensor_db['Kms']
        
        # Step 2: Compute S'9 and verify
        S9_prime = HashFunction.hash(S1, S8, sensor_id, Kms)
        print(f"[Server] Computed S'9: {S9_prime.hex()[:32]}...")
        print(f"[Server] Received S9:  {S9.hex()[:32]}...")
        
        if S9_prime != S9:
            print(f"[Server] ❌ SENSOR AUTHENTICATION FAILED!")
            return None
        
        print(f"[Server] ✅ Sensor authenticated successfully!")
        
        # Step 3: Retrieve/recompute B1 from user database
        if user_db and 'b' in user_db and server_private_key is not None:
            b = user_db['b']
            B1 = HashFunction.hash(user_id, server_private_key, b)
            print(f"[Server] Recomputed B1 = h(ID'u || rk || b): {B1.hex()[:32]}...")
        else:
            # Fallback for demo/testing
            print(f"[Server] WARNING: Missing user_db or rk, using mock B1")
            B1 = HashFunction.hash(user_id, 0, 0)
        
        # Step 4: Compute S10 = h(S1 || S'2 || ID'u || ID'ms || B'1 || S8)
        S10 = HashFunction.hash(S1, S2_prime, user_id, sensor_id, B1, S8)
        print(f"[Server] Computed S10: {S10.hex()[:32]}...")
        
        # Prepare final message to user
        final_message = {
            'S8': S8,
            'S10': S10
        }
        
        # Save S1 for user to access
        final_message['S1'] = S1
        
        print(f"[Server] 📤 Forwarding final response to user...")
        return final_message
    
    def user_compute_session_key(self,
                                final_message: Dict[str, Any],
                                user_session: Dict[str, Any]) -> Optional[bytes]:
        """
        STEP 5: User Computes Session Key
        
        Protocol Steps:
        1. Compute S'10 = h(S1 || S2 || IDu || IDms || B*1 || S8)
        2. Verify S'10 == S10
        3. Compute SESSION KEY: SK = h(S1 || S8 || (a1·ku mod q)·S8)
        
        Args:
            final_message: Final message from server
            user_session: User session data
            
        Returns:
            session_key or None if failed
        """
        print(f"\n{'='*70}")
        print(f"STEP 5: USER COMPUTES SESSION KEY")
        print(f"{'='*70}")
        
        S8 = final_message['S8']
        S10 = final_message['S10']
        
        # Extract session data
        S1 = user_session['S1']
        S2 = user_session['S2']
        user_id = user_session['user_id']
        sensor_id = user_session['sensor_id']
        B1_star = user_session['B1_star']
        a1 = user_session['a1']
        ku = user_session['ku']
        
        # Step 1: Compute S'10 and verify
        S10_prime = HashFunction.hash(S1, S2, user_id, sensor_id, B1_star, S8)
        print(f"[User] Computed S'10: {S10_prime.hex()[:32]}...")
        print(f"[User] Received S10:  {S10.hex()[:32]}...")
        
        if S10_prime != S10:
            print(f"[User] ❌ SERVER VERIFICATION FAILED!")
            return None
        
        print(f"[User] ✅ Server verified successfully!")
        
        # Step 2: Compute session key component: (a1·ku mod q)·S8
        a1_ku = (a1 * ku) % self.ecc.n
        S_component = self.ecc.curve.scalar_multiplication(a1_ku, S8)
        
        # Step 3: Compute SESSION KEY: SK = h(S1 || S8 || S_component)
        session_key = HashFunction.hash(S1, S8, S_component)
        print(f"[User] 🔑 Generated SESSION KEY: {session_key.hex()[:32]}...")
        
        print(f"[User] ✅ Authentication and key agreement completed!")
        
        return session_key


# ============================================================================
# DEMONSTRATION
# ============================================================================

if __name__ == "__main__":
    print("=" * 70)
    print("AUTHENTICATION & KEY AGREEMENT DEMONSTRATION")
    print("=" * 70)
    
    # This will be run after registration - see full_simulation.py
    print("\n⚠️  This module requires registration to be completed first.")
    print("    Please run 'full_simulation.py' for complete demonstration.")
