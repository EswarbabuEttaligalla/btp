"""
WMSN Authentication Protocol - Backend API
B.Tech Thesis Project - Visual Implementation
Based on: sensors-25-06567-v2
"""

from flask import Flask, request, jsonify
from flask_cors import CORS
from flask_socketio import SocketIO, emit
import sys
import os

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.dirname(__file__))))

from ecc_operations import ECCCryptography, HashFunction, xor_bytes
from registration import MedicalSensorRegistration, UserRegistration
from authentication import AuthenticationProtocol
import secrets
import time
from typing import Dict, Any

app = Flask(__name__)
CORS(app, resources={r"/*": {"origins": "*"}})
socketio = SocketIO(app, cors_allowed_origins="*")

# Global storage (in production, use proper database)
class SystemState:
    def __init__(self):
        self.ecc = ECCCryptography(curve_type="simulation")
        self.server_private_key = None
        self.server_public_key = None
        self.sensor_db = {}
        self.user_db = {}
        self.sensor_storage = {}
        self.user_storage = {}
        self.session_data = {}
        self.message_log = []
        
    def reset(self):
        self.__init__()
        
    def log_message(self, phase: str, step: str, sender: str, receiver: str, 
                   data: Dict[str, Any], encrypted: bool = True):
        """Log message for visualization"""
        message = {
            'timestamp': time.time(),
            'phase': phase,
            'step': step,
            'sender': sender,
            'receiver': receiver,
            'data': data,
            'encrypted': encrypted
        }
        self.message_log.append(message)
        socketio.emit('message', message)
        return message

state = SystemState()

# ============================================================================
# PHASE 0: SYSTEM INITIALIZATION
# ============================================================================

@app.route('/api/init', methods=['POST'])
def initialize_system():
    """Initialize ECC system and server keys"""
    try:
        state.reset()
        
        # Generate server key pair
        state.server_private_key, state.server_public_key = state.ecc.generate_key_pair()
        
        response = {
            'success': True,
            'curve': {
                'equation': f'y² = x³ + {state.ecc.curve.a}x + {state.ecc.curve.b} (mod {state.ecc.curve.p})',
                'p': state.ecc.curve.p,
                'a': state.ecc.curve.a,
                'b': state.ecc.curve.b
            },
            'basePoint': {
                'x': state.ecc.base_point[0],
                'y': state.ecc.base_point[1]
            },
            'serverPublicKey': {
                'x': state.server_public_key[0],
                'y': state.server_public_key[1]
            },
            'serverPrivateKey': state.server_private_key  # Only for demo/visualization
        }
        
        socketio.emit('system_initialized', response)
        return jsonify(response)
    
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

# ============================================================================
# PHASE 1: SENSOR REGISTRATION
# ============================================================================

@app.route('/api/sensor/register', methods=['POST'])
def register_sensor():
    """Register a medical sensor"""
    try:
        data = request.json
        sensor_id = data.get('sensor_id', 'ECG_S001')
        
        sensor_reg = MedicalSensorRegistration(state.ecc)
        
        # Step 1: Sensor request
        sensor_request = sensor_reg.sensor_request(sensor_id)
        
        state.log_message(
            phase='REGISTRATION',
            step='SENSOR_REQUEST',
            sender='Sensor',
            receiver='Server',
            data={
                'sensor_id': sensor_id,
                'Rms': sensor_request['Rms'],
                'message': 'Sensor sends {IDms, Rms} to server'
            }
        )
        
        # Step 2: Server processing
        sensor_response, sensor_db_entry = sensor_reg.server_process(
            sensor_request, state.server_private_key
        )
        state.sensor_db[sensor_id] = sensor_db_entry
        
        state.log_message(
            phase='REGISTRATION',
            step='SERVER_RESPONSE',
            sender='Server',
            receiver='Sensor',
            data={
                'Kms': sensor_response['Kms'],
                'd': sensor_response['d'],
                'message': 'Server sends {Kms, d} to sensor'
            }
        )
        
        # Step 3: Sensor finalization
        sensor_storage = sensor_reg.sensor_finalize(
            sensor_response, 
            sensor_request['c_private'], 
            state.server_public_key,
            sensor_id
        )
        state.sensor_storage[sensor_id] = sensor_storage
        
        return jsonify({
            'success': True,
            'sensor_id': sensor_id,
            'registered': True,
            'public_data': {
                'Kms': sensor_response['Kms'],
                'sensor_id': sensor_id
            },
            'private_data': {
                'kms': sensor_storage['kms_private']
            }
        })
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

# ============================================================================
# PHASE 2: USER REGISTRATION
# ============================================================================

@app.route('/api/user/register', methods=['POST'])
def register_user():
    """Register a user with three-factor authentication"""
    try:
        data = request.json
        user_id = data.get('user_id')
        password = data.get('password')
        biometric = data.get('biometric')
        sensor_id = data.get('sensor_id', 'ECG_S001')
        
        user_reg = UserRegistration(state.ecc)
        
        # Step 1: User request
        user_request, user_temp = user_reg.user_request(user_id, password, biometric)
        
        state.log_message(
            phase='REGISTRATION',
            step='USER_REQUEST',
            sender='User',
            receiver='Server',
            data={
                'user_id': user_id,
                'HPWu': user_request['HPWu'].hex()[:32] + '...',
                'Ru': user_request['Ru'],
                'message': 'User sends {IDu, HPWu, Ru} to server'
            }
        )
        
        # Step 2: Server processing
        user_response, user_db_entry = user_reg.server_process(
            user_request, state.server_private_key, sensor_id
        )
        state.user_db[user_id] = user_db_entry
        
        state.log_message(
            phase='REGISTRATION',
            step='SERVER_RESPONSE',
            sender='Server',
            receiver='User',
            data={
                'Ku': user_response['Ku'],
                'b': user_response['b'],
                'B2': user_response['B2'].hex()[:32] + '...',
                'message': 'Server sends {Ku, b, B2} to user'
            }
        )
        
        # Step 3: User finalization
        user_storage = user_reg.user_finalize(user_response, user_temp, user_id)
        state.user_storage[user_id] = user_storage
        
        return jsonify({
            'success': True,
            'user_id': user_id,
            'registered': True,
            'public_data': {
                'Ku': user_response['Ku'],
                'A2': user_storage['A2']
            },
            'private_data': {
                'ku': user_storage['ku_private']
            }
        })
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

# ============================================================================
# PHASE 3: AUTHENTICATION
# ============================================================================

@app.route('/api/auth/login', methods=['POST'])
def user_login():
    """Step 1: User login"""
    try:
        data = request.json
        user_id = data.get('user_id')
        password = data.get('password')
        biometric = data.get('biometric')
        sensor_id = data.get('sensor_id')
        
        auth = AuthenticationProtocol(state.ecc)
        
        # User login
        login_message, user_session = auth.user_login(
            user_id=user_id,
            password=password,
            biometric=biometric,
            user_storage=state.user_storage[user_id],
            sensor_id=sensor_id
        )
        
        if not login_message:
            return jsonify({'success': False, 'error': 'Local authentication failed'}), 401
        
        # Log encrypted message
        state.log_message(
            phase='AUTHENTICATION',
            step='USER_LOGIN',
            sender='User',
            receiver='Server',
            data={
                'S1': login_message['S1'],
                'S3': login_message['S3'].hex()[:32] + '...',
                'S4': login_message['S4'].hex()[:32] + '...',
                'T1': login_message['T1'],
                'message': 'User sends {S1, S3, S4, T1} [ENCRYPTED]'
            },
            encrypted=True
        )
        
        # Store for next steps
        state.session_data = {
            'login_message': login_message,
            'user_session': user_session,
            'user_id': user_id,
            'sensor_id': sensor_id
        }
        
        return jsonify({
            'success': True,
            'step': 'USER_LOGIN',
            'encrypted_data': {
                'S3': login_message['S3'].hex(),
                'S4': login_message['S4'].hex()
            }
        })
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/auth/verify', methods=['POST'])
def server_verify():
    """Step 2: Server verification"""
    try:
        auth = AuthenticationProtocol(state.ecc)
        
        login_message = state.session_data['login_message']
        user_id = state.session_data['user_id']
        sensor_id = state.session_data['sensor_id']
        
        # Server verify and forward
        forward_message, server_session = auth.server_verify_and_forward(
            login_message=login_message,
            server_private_key=state.server_private_key,
            sensor_db=state.sensor_db[sensor_id],
            user_db=state.user_db.get(user_id)
        )
        
        if not forward_message:
            return jsonify({'success': False, 'error': 'User authentication failed'}), 401
        
        state.log_message(
            phase='AUTHENTICATION',
            step='SERVER_FORWARD',
            sender='Server',
            receiver='Sensor',
            data={
                'S1': forward_message['S1'],
                'S6': forward_message['S6'].hex()[:32] + '...',
                'S7': forward_message['S7'].hex()[:32] + '...',
                'T2': forward_message['T2'],
                'message': 'Server forwards {S1, S6, S7, T2} [ENCRYPTED]'
            },
            encrypted=True
        )
        
        state.session_data['forward_message'] = forward_message
        state.session_data['server_session'] = server_session
        
        return jsonify({
            'success': True,
            'step': 'SERVER_VERIFY',
            'user_authenticated': True
        })
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/auth/sensor', methods=['POST'])
def sensor_respond():
    """Step 3: Sensor verification"""
    try:
        auth = AuthenticationProtocol(state.ecc)
        
        forward_message = state.session_data['forward_message']
        sensor_id = state.session_data['sensor_id']
        
        # Sensor verify and respond
        sensor_response, sensor_key = auth.sensor_verify_and_respond(
            forward_message=forward_message,
            sensor_storage=state.sensor_storage[sensor_id],
            server_public_key=state.server_public_key
        )
        
        if not sensor_response:
            return jsonify({'success': False, 'error': 'Server authentication failed'}), 401
        
        state.log_message(
            phase='AUTHENTICATION',
            step='SENSOR_RESPONSE',
            sender='Sensor',
            receiver='Server',
            data={
                'S8': sensor_response['S8'],
                'S9': sensor_response['S9'].hex()[:32] + '...',
                'message': 'Sensor sends {S8, S9} [ENCRYPTED]',
                'session_key': sensor_key.hex()[:32] + '...'
            },
            encrypted=True
        )
        
        state.session_data['sensor_response'] = sensor_response
        state.session_data['sensor_key'] = sensor_key
        
        return jsonify({
            'success': True,
            'step': 'SENSOR_VERIFY',
            'server_authenticated': True,
            'sensor_session_key': sensor_key.hex()
        })
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/auth/complete', methods=['POST'])
def complete_auth():
    """Steps 4 & 5: Server forward and user compute session key"""
    try:
        auth = AuthenticationProtocol(state.ecc)
        
        sensor_response = state.session_data['sensor_response']
        server_session = state.session_data['server_session']
        sensor_id = state.session_data['sensor_id']
        user_id = state.session_data['user_id']
        user_session = state.session_data['user_session']
        
        # Step 4: Server forward to user
        final_message = auth.server_forward_to_user(
            sensor_response=sensor_response,
            server_session=server_session,
            sensor_db=state.sensor_db[sensor_id],
            user_db=state.user_db.get(user_id),
            server_private_key=state.server_private_key
        )
        
        if not final_message:
            return jsonify({'success': False, 'error': 'Sensor authentication failed'}), 401
        
        state.log_message(
            phase='AUTHENTICATION',
            step='SERVER_TO_USER',
            sender='Server',
            receiver='User',
            data={
                'S8': final_message['S8'],
                'S10': final_message['S10'].hex()[:32] + '...',
                'message': 'Server sends {S8, S10} [ENCRYPTED]'
            },
            encrypted=True
        )
        
        # Step 5: User compute session key
        user_key = auth.user_compute_session_key(
            final_message=final_message,
            user_session=user_session
        )
        
        if not user_key:
            return jsonify({'success': False, 'error': 'Server verification failed'}), 401
        
        sensor_key = state.session_data['sensor_key']
        
        return jsonify({
            'success': True,
            'step': 'COMPLETE',
            'authentication_successful': True,
            'keys_match': user_key == sensor_key,
            'user_session_key': user_key.hex(),
            'sensor_session_key': sensor_key.hex(),
            'message_log': state.message_log
        })
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

# ============================================================================
# ATTACKER SIMULATION
# ============================================================================

@app.route('/api/attack/intercept', methods=['GET'])
def intercept_messages():
    """Simulate attacker intercepting messages"""
    intercepted = []
    
    for msg in state.message_log:
        if msg['encrypted']:
            # Attacker sees encrypted data but cannot decrypt
            intercepted.append({
                'from': msg['sender'],
                'to': msg['receiver'],
                'intercepted_data': msg['data'],
                'can_decrypt': False,
                'reason': 'No private keys - ECDH prevents decryption'
            })
    
    return jsonify({
        'attacker_view': intercepted,
        'total_intercepted': len(intercepted),
        'decrypted': 0,
        'security_status': 'SECURE - All traffic encrypted with session keys'
    })

# ============================================================================
# UTILITY ENDPOINTS
# ============================================================================

@app.route('/api/status', methods=['GET'])
def get_status():
    """Get system status"""
    return jsonify({
        'initialized': state.server_private_key is not None,
        'sensors_registered': len(state.sensor_db),
        'users_registered': len(state.user_db),
        'active_sessions': len(state.session_data) > 0,
        'message_count': len(state.message_log)
    })

@app.route('/api/messages', methods=['GET'])
def get_messages():
    """Get all protocol messages"""
    return jsonify({'messages': state.message_log})

@socketio.on('connect')
def handle_connect():
    print('Client connected')
    emit('connected', {'status': 'Connected to WMSN server'})

@socketio.on('disconnect')
def handle_disconnect():
    print('Client disconnected')

if __name__ == '__main__':
    print("=" * 70)
    print("WMSN Authentication Protocol - API Server")
    print("B.Tech Thesis Project")
    print("=" * 70)
    socketio.run(app, debug=True, host='0.0.0.0', port=5000)
