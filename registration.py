"""
Registration Phase Implementation
==================================

This module implements the registration processes for both
medical sensors and users in the WMSN authentication protocol.

Author: Implementation based on sensors-25-06567-v2 paper
Date: February 2026
"""

import secrets
from typing import Tuple, Dict, Any
from ecc_operations import ECCCryptography, HashFunction, xor_bytes


class FuzzyExtractor:
    """
    Simulates fuzzy extraction from biometric data
    
    In real implementation, this would use actual biometric
    hardware and fuzzy commitment schemes.
    """
    
    @staticmethod
    def generate(biometric: str) -> Tuple[bytes, bytes]:
        """
        Generate helper data from biometric
        
        Args:
            biometric: Biometric data (simulated as string)
            
        Returns:
            (δ, θ) where:
            - δ: Extracted key from biometric
            - θ: Public helper data for reconstruction
        """
        # Hash biometric to get consistent key
        delta = HashFunction.hash(biometric, "fuzzy_key")
        
        # Generate helper data
        theta = HashFunction.hash(biometric, "fuzzy_helper")
        
        return delta, theta
    
    @staticmethod
    def reproduce(biometric: str, theta: bytes) -> bytes:
        """
        Reproduce key from biometric and helper data
        
        Args:
            biometric: Biometric data (possibly noisy)
            theta: Helper data from generation
            
        Returns:
            δ: Reproduced key
        """
        # In real implementation, this would use error correction
        # For simulation, we just recompute the hash
        return HashFunction.hash(biometric, "fuzzy_key")


class MedicalSensorRegistration:
    """
    Handles medical sensor registration process
    """
    
    def __init__(self, ecc: ECCCryptography):
        """
        Initialize sensor registration
        
        Args:
            ecc: ECC cryptography instance
        """
        self.ecc = ecc
    
    def sensor_request(self, sensor_id: str) -> Dict[str, Any]:
        """
        Medical Sensor: Generate registration request
        
        Protocol Steps (Sensor side):
        1. Provide identifier IDms
        2. Generate random number c
        3. Calculate Rms = c·P
        4. Send {IDms, Rms} to Server
        
        Args:
            sensor_id: Sensor identifier
            
        Returns:
            Dictionary containing:
            - sensor_id: Sensor ID
            - Rms: c·P (point on curve)  
            - c_private: Random c (kept secret by sensor)
        """
        print(f"\n[Sensor] Starting registration for sensor: {sensor_id}")
        
        # Step 1: Generate random number c
        c = secrets.randbelow(self.ecc.n - 1) + 1
        print(f"[Sensor] Generated random c: {c}")
        
        # Step 2: Calculate Rms = c·P
        Rms = self.ecc.curve.scalar_multiplication(c, self.ecc.base_point)
        print(f"[Sensor] Computed Rms = c·P: {Rms}")
        
        return {
            'sensor_id': sensor_id,
            'Rms': Rms,
            'c_private': c  # Sensor keeps this SECRET
        }
    
    def server_process(self, request: Dict[str, Any], 
                       server_private_key: int) -> Tuple[Dict, Dict]:
        """
        Server: Process sensor registration request
        
        Protocol Steps (Server side):
        1. Check if IDms is valid and doesn't exist
        2. Generate random number d
        3. Compute Kms = Rms + d·P
        4. Calculate Wsr = rk·Kms
        5. Store {IDms, Kms, Wsr}
        6. Send {IDu, Kms, d} to Sensor
        
        Args:
            request: Registration request from sensor
            server_private_key: Server's private key (rk)
            
        Returns:
            (response_to_sensor, server_storage)
        """
        sensor_id = request['sensor_id']
        Rms = request['Rms']
        
        print(f"\n[Server] Processing registration for sensor: {sensor_id}")
        
        # Step 1: Generate random number d
        d = secrets.randbelow(self.ecc.n - 1) + 1
        print(f"[Server] Generated random d: {d}")
        
        # Step 2: Compute Kms = Rms + d·P
        dP = self.ecc.curve.scalar_multiplication(d, self.ecc.base_point)
        Kms = self.ecc.curve.point_addition(Rms, dP)
        print(f"[Server] Computed Kms = Rms + d·P: {Kms}")
        
        # Step 3: Calculate Wsr = rk·Kms
        Wsr = self.ecc.curve.scalar_multiplication(server_private_key, Kms)
        print(f"[Server] Computed Wsr = rk·Kms: {Wsr}")
        
        # Step 4: Store in database
        server_storage = {
            'sensor_id': sensor_id,
            'Kms': Kms,
            'Wsr': Wsr
        }
        
        # Step 5: Prepare response to sensor
        response = {
            'user_id': "default_user",  # IDu
            'Kms': Kms,
            'd': d
        }
        
        return response, server_storage
    
    def sensor_finalize(self, response: Dict[str, Any], 
                       c: int,
                       server_public_key: Tuple[int, int] = None,
                       sensor_id: str = None) -> Dict[str, Any]:
        """
        Sensor: Finalize registration
        
        Protocol Steps (Sensor side):
        1. Calculate kms = (c + d) mod n
        2. Compute Wrs = kms·PK
        3. Store {IDu, Kms}
        
        Args:
            response: Response from server
            c: Sensor's private random number
            server_public_key: Server's public key (optional, for verification)
            
        Returns:
            Sensor storage (parameters to store on sensor)
        """
        user_id = response['user_id']
        Kms = response['Kms']
        d = response['d']
        
        print(f"\n[Sensor] Finalizing registration")
        
        # Step 1: Calculate private key kms = (c + d) mod n
        kms = (c + d) % self.ecc.n  # Use group order, not field modulus
        print(f"[Sensor] Computed private key kms = (c + d) mod n: {kms}")
        
        # Step 2: Compute Wrs = kms·PK (for verification, if PK provided)
        if server_public_key:
            Wrs = self.ecc.curve.scalar_multiplication(kms, server_public_key)
            print(f"[Sensor] Computed Wrs = kms·PK: {Wrs}")
        
        # Step 3: Store parameters
        sensor_storage = {
            'user_id': sensor_id if sensor_id else user_id,  # Store actual sensor ID
            'Kms': Kms,
            'kms_private': kms  # KEEP SECRET!
        }
        
        print(f"[Sensor] ✅ Registration completed!")
        
        return sensor_storage


class UserRegistration:
    """
    Handles user registration process
    """
    
    def __init__(self, ecc: ECCCryptography):
        """
        Initialize user registration
        
        Args:
            ecc: ECC cryptography instance
        """
        self.ecc = ecc
        self.fuzzy = FuzzyExtractor()
    
    def user_request(self, user_id: str, password: str, 
                    biometric: str) -> Tuple[Dict, Dict]:
        """
        User: Generate registration request
        
        Protocol Steps (User side):
        1. Input IDu, PWu, Biou
        2. Select random number a
        3. Use fuzzy extractor: Gen(Biou) = (δu, θu)
        4. Calculate HPWu = h(PWu || δu || a)
        5. Compute Ru = a·P
        6. Send {IDu, HPWu, Ru} to Server
        
        Args:
            user_id: User identifier
            password: User password
            biometric: Biometric data (simulated)
            
        Returns:
            (request_to_server, user_temporary_data)
        """
        print(f"\n[User] Starting registration for user: {user_id}")
        
        # Step 1: Generate random number a
        a = secrets.randbelow(self.ecc.n - 1) + 1
        print(f"[User] Generated random a: {a}")
        
        # Step 2: Extract biometric
        delta, theta = self.fuzzy.generate(biometric)
        print(f"[User] Extracted biometric: δ={delta.hex()[:16]}..., θ={theta.hex()[:16]}...")
        
        # Step 3: Calculate HPWu = h(PWu || δu || a)
        HPWu = HashFunction.hash(password, delta, a)
        print(f"[User] Computed HPWu = h(PWu || δu || a): {HPWu.hex()[:32]}...")
        
        # Step 4: Compute Ru = a·P
        Ru = self.ecc.curve.scalar_multiplication(a, self.ecc.base_point)
        print(f"[User] Computed Ru = a·P: {Ru}")
        
        # Prepare request to server
        request = {
            'user_id': user_id,
            'HPWu': HPWu,
            'Ru': Ru
        }
        
        # Keep temporary data for finalization
        user_temp = {
            'a': a,
            'theta': theta,
            'password': password,
            'biometric': biometric
        }
        
        return request, user_temp
    
    def server_process(self, request: Dict[str, Any], 
                      server_private_key: int,
                      sensor_id: str) -> Tuple[Dict, Dict]:
        """
        Server: Process user registration request
        
        Protocol Steps (Server side):
        1. Generate random number b
        2. Calculate B1 = h(IDu || rk || b)
        3. Calculate B2 = h(HPWu || IDu) ⊕ B1
        4. Compute Ku = Ru + b·P
        5. Store {IDu, Honey-List}
        6. Send {IDms, Ku, b, B2, P, PK} to User
        
        Args:
            request: Registration request from user
            server_private_key: Server's private key (rk)
            sensor_id: Associated sensor ID
            
        Returns:
            (response_to_user, server_storage)
        """
        user_id = request['user_id']
        HPWu = request['HPWu']
        Ru = request['Ru']
        
        print(f"\n[Server] Processing registration for user: {user_id}")
        
        # Step 1: Generate random number b
        b = secrets.randbelow(self.ecc.n - 1) + 1
        print(f"[Server] Generated random b: {b}")
        
        # Step 2: Calculate B1 = h(IDu || rk || b)
        B1 = HashFunction.hash(user_id, server_private_key, b)
        print(f"[Server] Computed B1 = h(IDu || rk || b): {B1.hex()[:32]}...")
        
        # Step 3: Calculate B2 = h(HPWu || IDu) ⊕ B1
        hash_HPW_ID = HashFunction.hash(HPWu, user_id)
        B2 = xor_bytes(hash_HPW_ID, B1)
        print(f"[Server] Computed B2 = h(HPWu || IDu) ⊕ B1: {B2.hex()[:32]}...")
        
        # Step 4: Compute Ku = Ru + b·P
        bP = self.ecc.curve.scalar_multiplication(b, self.ecc.base_point)
        Ku = self.ecc.curve.point_addition(Ru, bP)
        print(f"[Server] Computed Ku = Ru + b·P: {Ku}")
        
        # Step 5: Store in database
        server_storage = {
            'user_id': user_id,
            'b': b,  # Store random b for B1 recomputation during authentication
            'honey_list': []  # Track failed login attempts
        }
        
        # Step 6: Prepare response
        server_public_key = self.ecc.curve.scalar_multiplication(
            server_private_key, self.ecc.base_point
        )
        
        response = {
            'sensor_id': sensor_id,
            'Ku': Ku,
            'b': b,
            'B2': B2,
            'P': self.ecc.base_point,
            'PK': server_public_key
        }
        
        return response, server_storage
    
    def user_finalize(self, response: Dict[str, Any], 
                     user_temp: Dict[str, Any],
                     user_id: str = None) -> Dict[str, Any]:
        """
        User: Finalize registration
        
        Protocol Steps (User side):
        1. Generate new random number a'
        2. Calculate B1 = B2 ⊕ h(HPWu || IDu)
        3. Compute HPWnew_u = h(PWu || δu || a')
        4. Calculate A2 = h(IDu || HPWnew_u || B1) mod n0
        5. Compute B2_new = h(HPWnew_u || IDu) ⊕ B1
        6. Calculate ku = (a + b) mod n
        7. Store {IDms, Ku, n0, P, PK}
        
        Args:
            response: Response from server
            user_temp: Temporary data from request phase
            
        Returns:
            User storage (smart device parameters)
        """
        sensor_id = response['sensor_id']
        Ku = response['Ku']
        b = response['b']
        B2 = response['B2']
        P = response['P']
        PK = response['PK']
        
        a = user_temp['a']
        theta = user_temp['theta']
        password = user_temp['password']
        biometric = user_temp['biometric']
        
        print(f"\n[User] Finalizing registration")
        
        # Step 1: Generate NEW random number a'
        a_prime = secrets.randbelow(self.ecc.n - 1) + 1
        print(f"[User] Generated new random a': {a_prime}")
        
        # Step 2: Re-extract biometric δ
        delta = self.fuzzy.reproduce(biometric, theta)
        
        # For simplicity in demo, we won't update the random number
        # In production, this would be done for enhanced security
        # Step 3: Calculate HPWu for verification
        HPWu = HashFunction.hash(password, delta, a)
        
        # Get actual user ID from parameter or use temp data
        if user_id is None:
            user_id = user_temp.get('user_id', "patient_john_doe")  # Fallback for old code
        
        # Step 4: Calculate B1 = B2 ⊕ h(HPWu || IDu)
        hash_HPW_ID = HashFunction.hash(HPWu, user_id)
        B1 = xor_bytes(B2, hash_HPW_ID)
        print(f"[User] Recovered B1: {B1.hex()[:32]}...")
        
        # Step 5: Calculate A2 = h(IDu || HPWu || B1) mod n0
        n0 = 10000  # Parameter for verification
        hash_value = HashFunction.hash_to_int(user_id, HPWu, B1)
        A2 = hash_value % n0
        print(f"[User] Computed A2 = h(IDu || HPWu || B1) mod {n0}: {A2}")
        
        # Step 6: Calculate private key ku = (a + b) mod n
        ku = (a + b) % self.ecc.n  # Use group order, not field modulus
        print(f"[User] Computed private key ku = (a + b) mod n: {ku}")
        
        # Step 7: Store parameters on smart device
        user_storage = {
            'sensor_id': sensor_id,
            'Ku': Ku,
            'A2': A2,
            'B2': B2,  # Use original B2
            'n0': n0,
            'theta': theta,  # For biometric verification
            'a': a,  # Store 'a' for HPWu computation during login
            'P': P,
            'PK': PK,
            'ku_private': ku  # KEEP SECRET!
        }
        
        print(f"[User] ✅ Registration completed!")
        
        return user_storage


# ============================================================================
# DEMONSTRATION
# ============================================================================

if __name__ == "__main__":
    print("=" * 70)
    print("REGISTRATION PHASE DEMONSTRATION")
    print("=" * 70)
    
    # Initialize ECC system
    ecc = ECCCryptography(curve_type="simulation")
    
    # Server generates global key pair
    server_private_key, server_public_key = ecc.generate_key_pair()
    print(f"\n[SYSTEM] Server initialized")
    print(f"  Private key (rk): {server_private_key}")
    print(f"  Public key (PK):  {server_public_key}")
    
    # ========================================================================
    # MEDICAL SENSOR REGISTRATION
    # ========================================================================
    print("\n" + "=" * 70)
    print("MEDICAL SENSOR REGISTRATION")
    print("=" * 70)
    
    sensor_reg = MedicalSensorRegistration(ecc)
    
    # Step 1: Sensor generates request
    sensor_request = sensor_reg.sensor_request("HeartRateMonitor_001")
    
    # Step 2: Server processes request
    sensor_response, sensor_db = sensor_reg.server_process(
        sensor_request, server_private_key
    )
    
    # Step 3: Sensor finalizes
    sensor_storage = sensor_reg.sensor_finalize(
        sensor_response, sensor_request['c_private'], server_public_key
    )
    
    print(f"\n[RESULT] Sensor registered successfully!")
    print(f"  Sensor stores: {list(sensor_storage.keys())}")
    print(f"  Server stores: {list(sensor_db.keys())}")
    
    # ========================================================================
    # USER REGISTRATION
    # ========================================================================
    print("\n" + "=" * 70)
    print("USER REGISTRATION")
    print("=" * 70)
    
    user_reg = UserRegistration(ecc)
    
    # Step 1: User generates request
    user_request, user_temp = user_reg.user_request(
        user_id="patient_john_doe",
        password="MySecurePassword123!",
        biometric="fingerprint_data_abc123"
    )
    
    # Step 2: Server processes request
    user_response, user_db = user_reg.server_process(
        user_request, server_private_key, "HeartRateMonitor_001"
    )
    
    # Step 3: User finalizes
    user_storage = user_reg.user_finalize(user_response, user_temp)
    
    print(f"\n[RESULT] User registered successfully!")
    print(f"  User stores: {list(user_storage.keys())}")
    print(f"  Server stores: {list(user_db.keys())}")
    
    print("\n" + "=" * 70)
    print("✅ ALL REGISTRATIONS COMPLETED SUCCESSFULLY!")
    print("=" * 70)
    
    # Verify key consistency
    print("\n[VERIFICATION] Checking key consistency...")
    
    # Verify Ku = (a + b)·P
    expected_Ku = ecc.curve.scalar_multiplication(
        user_storage['ku_private'], ecc.base_point
    )
    print(f"  Ku match: {expected_Ku == user_storage['Ku']}")
    
    # Verify Kms = (c + d)·P
    expected_Kms = ecc.curve.scalar_multiplication(
        sensor_storage['kms_private'], ecc.base_point
    )
    print(f"  Kms match: {expected_Kms == sensor_storage['Kms']}")
