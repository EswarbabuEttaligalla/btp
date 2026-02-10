"""
Medical Sensor Module
Handles secure data transmission (Phase 5)
"""

import random
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import hashlib

class MedicalSensor:
    """Simulates a medical sensor that generates and encrypts data"""
    
    SENSOR_TYPES = {
        'heart_rate': (60, 100),
        'blood_pressure_sys': (110, 140),
        'blood_pressure_dia': (70, 90),
        'temperature': (36.5, 37.5),
        'oxygen_saturation': (95, 100)
    }
    
    def __init__(self, sensor_id="SENSOR_001"):
        self.sensor_id = sensor_id
    
    def generate_medical_data(self):
        """Generate random medical data"""
        sensor_type = random.choice(list(self.SENSOR_TYPES.keys()))
        min_val, max_val = self.SENSOR_TYPES[sensor_type]
        
        if sensor_type == 'temperature':
            value = round(random.uniform(min_val, max_val), 1)
        elif sensor_type in ['blood_pressure_sys', 'blood_pressure_dia']:
            value = random.randint(int(min_val), int(max_val))
        else:
            value = random.randint(int(min_val), int(max_val))
        
        return {
            'sensor_id': self.sensor_id,
            'type': sensor_type.replace('_', ' ').title(),
            'value': value,
            'unit': self._get_unit(sensor_type)
        }
    
    def _get_unit(self, sensor_type):
        """Get measurement unit for sensor type"""
        units = {
            'heart_rate': 'bpm',
            'blood_pressure_sys': 'mmHg',
            'blood_pressure_dia': 'mmHg',
            'temperature': '°C',
            'oxygen_saturation': '%'
        }
        return units.get(sensor_type, '')
    
    def encrypt_data(self, data, session_key):
        """Encrypt medical data using AES with session key"""
        print("\n" + "="*70)
        print("PHASE 5: SECURE DATA TRANSMISSION")
        print("="*70)
        
        # Convert data to string
        data_str = f"{data['type']}: {data['value']} {data['unit']}"
        
        print(f"\n[SENSOR] Original Sensor Data: {data_str}")
        
        # Derive AES key from session key (use first 32 bytes for AES-256)
        aes_key = hashlib.sha256(session_key.encode()).digest()
        
        # Create AES cipher in CBC mode
        cipher = AES.new(aes_key, AES.MODE_CBC)
        
        # Encrypt data
        ct_bytes = cipher.encrypt(pad(data_str.encode(), AES.block_size))
        iv = cipher.iv
        
        # Combine IV and ciphertext
        encrypted_data = iv + ct_bytes
        
        print(f"[SENSOR] Encrypting data with AES-256...")
        print(f"[SENSOR] Encrypted Data (hex): {encrypted_data.hex()[:64]}...")
        print(f"[SENSOR] Encrypted Data Length: {len(encrypted_data)} bytes")
        
        print("\n[SENSOR] Data encrypted successfully")
        print("="*70 + "\n")
        
        return encrypted_data.hex()
    
    def decrypt_data(self, encrypted_data_hex, session_key):
        """Decrypt medical data using AES with session key"""
        print("\n" + "="*70)
        print("PHASE 5: DATA DECRYPTION")
        print("="*70)
        
        print(f"\n[USER] Received Encrypted Data: {encrypted_data_hex[:64]}...")
        
        # Convert hex to bytes
        encrypted_data = bytes.fromhex(encrypted_data_hex)
        
        # Derive AES key from session key
        aes_key = hashlib.sha256(session_key.encode()).digest()
        
        # Extract IV and ciphertext
        iv = encrypted_data[:16]
        ct = encrypted_data[16:]
        
        # Create AES cipher
        cipher = AES.new(aes_key, AES.MODE_CBC, iv)
        
        # Decrypt and unpad
        decrypted_data = unpad(cipher.decrypt(ct), AES.block_size).decode()
        
        print(f"[USER] Decrypting data with session key...")
        print(f"[USER] Decrypted Data: {decrypted_data}")
        
        print("\n[SUCCESS] Data decrypted successfully")
        print("="*70 + "\n")
        
        return decrypted_data

def sense_and_transmit(session_key):
    """Complete flow: sense → encrypt → transmit → decrypt"""
    sensor = MedicalSensor()
    
    # Generate medical data
    medical_data = sensor.generate_medical_data()
    
    # Encrypt data
    encrypted_data = sensor.encrypt_data(medical_data, session_key)
    
    # Simulate transmission (in real system, this would go over network)
    # ...
    
    # Decrypt data
    decrypted_data = sensor.decrypt_data(encrypted_data, session_key)
    
    return {
        'original': medical_data,
        'encrypted': encrypted_data,
        'decrypted': decrypted_data
    }

if __name__ == "__main__":
    # Test sensor
    sensor = MedicalSensor()
    
    # Generate fake session key for testing
    test_session_key = "test_session_key_12345"
    
    data = sensor.generate_medical_data()
    print(f"Generated Data: {data}")
    
    encrypted = sensor.encrypt_data(data, test_session_key)
    print(f"\nEncrypted: {encrypted[:64]}...")
    
    decrypted = sensor.decrypt_data(encrypted, test_session_key)
    print(f"\nDecrypted: {decrypted}")
