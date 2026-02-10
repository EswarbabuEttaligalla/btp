"""
Database Module
Manages SQLite database for storing user and sensor information
"""

import sqlite3
import os

DB_PATH = 'medical_iot.db'

def init_database():
    """Initialize database with required tables"""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    # Create users table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            private_key INTEGER NOT NULL,
            public_key_x INTEGER NOT NULL,
            public_key_y INTEGER NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # Create sensors table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS sensors (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sensor_id TEXT UNIQUE NOT NULL,
            private_key INTEGER NOT NULL,
            public_key_x INTEGER NOT NULL,
            public_key_y INTEGER NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # Create server table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS server (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            private_key INTEGER NOT NULL,
            public_key_x INTEGER NOT NULL,
            public_key_y INTEGER NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # Create sessions table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            sensor_id INTEGER NOT NULL,
            session_key TEXT NOT NULL,
            nonce_user INTEGER NOT NULL,
            nonce_sensor INTEGER NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id),
            FOREIGN KEY (sensor_id) REFERENCES sensors(id)
        )
    ''')
    
    conn.commit()
    conn.close()
    print("[DATABASE] Database initialized successfully")

def store_user(email, password_hash, private_key, public_key):
    """Store user in database"""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    try:
        cursor.execute('''
            INSERT INTO users (email, password_hash, private_key, public_key_x, public_key_y)
            VALUES (?, ?, ?, ?, ?)
        ''', (email, password_hash, private_key, public_key.x, public_key.y))
        
        conn.commit()
        user_id = cursor.lastrowid
        conn.close()
        return user_id
    except sqlite3.IntegrityError:
        conn.close()
        return None

def get_user_by_email(email):
    """Retrieve user by email"""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    cursor.execute('''
        SELECT id, email, password_hash, private_key, public_key_x, public_key_y
        FROM users WHERE email = ?
    ''', (email,))
    
    user = cursor.fetchone()
    conn.close()
    
    if user:
        return {
            'id': user[0],
            'email': user[1],
            'password_hash': user[2],
            'private_key': user[3],
            'public_key': (user[4], user[5])
        }
    return None

def store_sensor(sensor_id, private_key, public_key):
    """Store sensor in database"""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    try:
        cursor.execute('''
            INSERT INTO sensors (sensor_id, private_key, public_key_x, public_key_y)
            VALUES (?, ?, ?, ?)
        ''', (sensor_id, private_key, public_key.x, public_key.y))
        
        conn.commit()
        sid = cursor.lastrowid
        conn.close()
        return sid
    except sqlite3.IntegrityError:
        conn.close()
        return None

def get_sensor(sensor_id):
    """Retrieve sensor by ID"""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    cursor.execute('''
        SELECT id, sensor_id, private_key, public_key_x, public_key_y
        FROM sensors WHERE sensor_id = ?
    ''', (sensor_id,))
    
    sensor = cursor.fetchone()
    conn.close()
    
    if sensor:
        return {
            'id': sensor[0],
            'sensor_id': sensor[1],
            'private_key': sensor[2],
            'public_key': (sensor[3], sensor[4])
        }
    return None

def store_server_keys(private_key, public_key):
    """Store server keys in database"""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    # Clear existing server keys
    cursor.execute('DELETE FROM server')
    
    cursor.execute('''
        INSERT INTO server (private_key, public_key_x, public_key_y)
        VALUES (?, ?, ?)
    ''', (private_key, public_key.x, public_key.y))
    
    conn.commit()
    conn.close()

def get_server_keys():
    """Retrieve server keys"""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    cursor.execute('''
        SELECT private_key, public_key_x, public_key_y
        FROM server ORDER BY id DESC LIMIT 1
    ''')
    
    keys = cursor.fetchone()
    conn.close()
    
    if keys:
        return {
            'private_key': keys[0],
            'public_key': (keys[1], keys[2])
        }
    return None

def store_session(user_id, sensor_id, session_key, nonce_user, nonce_sensor):
    """Store session information"""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    cursor.execute('''
        INSERT INTO sessions (user_id, sensor_id, session_key, nonce_user, nonce_sensor)
        VALUES (?, ?, ?, ?, ?)
    ''', (user_id, sensor_id, session_key, nonce_user, nonce_sensor))
    
    conn.commit()
    session_id = cursor.lastrowid
    conn.close()
    return session_id

def clear_database():
    """Clear all tables in database"""
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    init_database()

if __name__ == "__main__":
    # Test database operations
    clear_database()
    print("Database cleared and initialized")
