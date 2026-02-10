"""
Registration Module
Handles user and sensor registration (Phase 2)
"""

from ecc_crypto import (
    generate_key_pair, hash_password, print_curve_parameters
)
from database import (
    init_database, store_user, store_sensor, get_user_by_email,
    get_sensor, store_server_keys
)

def register_server():
    """Phase 1: System Initialization - Generate server keys"""
    print("\n" + "="*70)
    print("PHASE 1: SYSTEM INITIALIZATION")
    print("="*70)
    
    print_curve_parameters()
    
    print("Generating Server Key Pair...")
    server_private_key, server_public_key = generate_key_pair()
    
    print(f"\n[SERVER] Private Key (rk): {server_private_key}")
    print(f"[SERVER] Public Key (PK): {server_public_key}")
    
    store_server_keys(server_private_key, server_public_key)
    
    print("\n[SERVER] Server keys generated and stored successfully")
    print("="*70 + "\n")
    
    return server_private_key, server_public_key

def register_user(email, password):
    """Phase 2: Register user with email and password"""
    print("\n" + "="*70)
    print("PHASE 2: USER REGISTRATION")
    print("="*70)
    
    # Check if user already exists
    existing_user = get_user_by_email(email)
    if existing_user:
        print(f"[REGISTRATION] User {email} already registered")
        print(f"User Private Key (xu): {existing_user['private_key']}")
        print(f"User Public Key (Xu): {existing_user['public_key']}")
        print("="*70 + "\n")
        return existing_user['id']
    
    # Hash password
    password_hash = hash_password(password)
    print(f"\n[USER] Email: {email}")
    print(f"[USER] Password: {password}")
    print(f"[USER] Password Hash (SHA-256): {password_hash[:32]}...")
    
    # Generate user ECC key pair
    print("\nGenerating User Key Pair...")
    user_private_key, user_public_key = generate_key_pair()
    
    print(f"\n[USER] Private Key (xu): {user_private_key}")
    print(f"[USER] Public Key (Xu): {user_public_key}")
    
    # Store in database
    user_id = store_user(email, password_hash, user_private_key, user_public_key)
    
    if user_id:
        print(f"\n[REGISTRATION] User registered successfully with ID: {user_id}")
    else:
        print("\n[ERROR] User registration failed")
    
    print("="*70 + "\n")
    return user_id

def register_sensor(sensor_id):
    """Phase 2: Register medical sensor"""
    print("\n" + "="*70)
    print("PHASE 2: SENSOR REGISTRATION")
    print("="*70)
    
    # Check if sensor already exists
    existing_sensor = get_sensor(sensor_id)
    if existing_sensor:
        print(f"[REGISTRATION] Sensor {sensor_id} already registered")
        print(f"Sensor Private Key (xs): {existing_sensor['private_key']}")
        print(f"Sensor Public Key (Xs): {existing_sensor['public_key']}")
        print("="*70 + "\n")
        return existing_sensor['id']
    
    print(f"\n[SENSOR] Sensor ID: {sensor_id}")
    
    # Generate sensor ECC key pair
    print("\nGenerating Sensor Key Pair...")
    sensor_private_key, sensor_public_key = generate_key_pair()
    
    print(f"\n[SENSOR] Private Key (xs): {sensor_private_key}")
    print(f"[SENSOR] Public Key (Xs): {sensor_public_key}")
    
    # Store in database
    sid = store_sensor(sensor_id, sensor_private_key, sensor_public_key)
    
    if sid:
        print(f"\n[REGISTRATION] Sensor registered successfully with ID: {sid}")
    else:
        print("\n[ERROR] Sensor registration failed")
    
    print("="*70 + "\n")
    return sid

def initialize_system():
    """Initialize complete system with server, default user, and sensor"""
    print("\n" + "#"*70)
    print("#" + " "*20 + "SYSTEM INITIALIZATION" + " "*28 + "#")
    print("#"*70 + "\n")
    
    # Initialize database
    init_database()
    
    # Register server
    register_server()
    
    # Register default user
    DEFAULT_EMAIL = "eswar@gmail.com"
    DEFAULT_PASSWORD = "Eswar@123"
    register_user(DEFAULT_EMAIL, DEFAULT_PASSWORD)
    
    # Register default sensor
    DEFAULT_SENSOR_ID = "SENSOR_001"
    register_sensor(DEFAULT_SENSOR_ID)
    
    print("\n" + "#"*70)
    print("#" + " "*15 + "SYSTEM INITIALIZATION COMPLETE" + " "*23 + "#")
    print("#"*70 + "\n")

if __name__ == "__main__":
    initialize_system()
