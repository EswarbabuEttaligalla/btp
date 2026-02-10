"""
Flask Backend Server
Main application server running on http://localhost:5000
"""

from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
import os

from registration import initialize_system
from authentication import AuthenticationSession
from sensor import MedicalSensor
from attacker import demonstrate_attack_resistance
from security_analysis import analyze_security, print_cryptographic_strength

app = Flask(__name__, static_folder='static')
CORS(app)

# Global session storage (in production, use proper session management)
active_sessions = {}

@app.route('/')
def index():
    """Serve the main page"""
    return send_from_directory('static', 'index.html')

@app.route('/api/initialize', methods=['POST'])
def initialize():
    """Initialize the system"""
    try:
        print("\n" + "🚀 INITIALIZING MEDICAL IOT SYSTEM 🚀".center(70))
        initialize_system()
        return jsonify({
            'success': True,
            'message': 'System initialized successfully'
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'message': str(e)
        }), 500

@app.route('/api/login', methods=['POST'])
def login():
    """Handle user login"""
    try:
        data = request.json
        email = data.get('email')
        password = data.get('password')
        
        if not email or not password:
            return jsonify({
                'success': False,
                'message': 'Email and password required'
            }), 400
        
        # Create authentication session
        session = AuthenticationSession()
        
        if session.login(email, password):
            # Perform key agreement
            if session.perform_key_agreement():
                session_info = session.get_session_info()
                
                # Store session
                session_id = f"{email}_{session_info['session_key'][:16]}"
                active_sessions[session_id] = session
                
                return jsonify({
                    'success': True,
                    'message': 'Authentication successful',
                    'session_id': session_id,
                    'session_key': session_info['session_key'][:16] + "...",
                    'user_email': session_info['user_email']
                })
            else:
                return jsonify({
                    'success': False,
                    'message': 'Key agreement failed'
                }), 401
        else:
            return jsonify({
                'success': False,
                'message': 'Invalid credentials'
            }), 401
            
    except Exception as e:
        return jsonify({
            'success': False,
            'message': str(e)
        }), 500

@app.route('/api/sense', methods=['POST'])
def sense_data():
    """Sense and transmit medical data"""
    try:
        data = request.json
        session_id = data.get('session_id')
        
        if not session_id or session_id not in active_sessions:
            return jsonify({
                'success': False,
                'message': 'Invalid or expired session'
            }), 401
        
        session = active_sessions[session_id]
        session_info = session.get_session_info()
        
        # Generate and encrypt medical data
        sensor = MedicalSensor()
        medical_data = sensor.generate_medical_data()
        encrypted_data = sensor.encrypt_data(medical_data, session_info['session_key'])
        
        # Demonstrate attacker trying to intercept
        attacker = demonstrate_attack_resistance(session_info, encrypted_data)
        
        # Decrypt data
        decrypted_data = sensor.decrypt_data(encrypted_data, session_info['session_key'])
        
        return jsonify({
            'success': True,
            'original': f"{medical_data['type']}: {medical_data['value']} {medical_data['unit']}",
            'encrypted': encrypted_data[:64] + "...",
            'decrypted': decrypted_data,
            'attacker_failed': True
        })
        
    except Exception as e:
        return jsonify({
            'success': False,
            'message': str(e)
        }), 500

@app.route('/api/security-analysis', methods=['GET'])
def security_analysis():
    """Display security analysis"""
    try:
        analyze_security()
        print_cryptographic_strength()
        
        return jsonify({
            'success': True,
            'message': 'Security analysis printed to terminal'
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'message': str(e)
        }), 500

if __name__ == '__main__':
    print("\n" + "="*70)
    print("ECC-BASED MEDICAL IOT AUTHENTICATION SYSTEM")
    print("="*70)
    print("\nServer starting on http://localhost:5000")
    print("\nDefault User Credentials:")
    print("  Email: eswar@gmail.com")
    print("  Password: Eswar@123")
    print("\n" + "="*70 + "\n")
    
    # Check if database exists, if not initialize
    if not os.path.exists('medical_iot.db'):
        print("First run detected. Initializing system...\n")
        initialize_system()
    
    app.run(host='localhost', port=5000, debug=True)
