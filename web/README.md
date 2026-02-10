# WMSN Authentication Protocol - Web Visualization
## B.Tech Thesis Project

**Visual implementation of ECC-based Three-Factor Authentication for Wireless Medical Sensor Networks**

Based on research paper: sensors-25-06567-v2 (Yu Shang et al., 2025)

---

## 🎯 Project Overview

This web application provides a **visual demonstration** of a secure authentication protocol for medical sensor networks. It showcases:

- **Three-factor authentication** (Password + Biometric + Device)
- **Elliptic Curve Cryptography** (ECC) for key agreement
- **End-to-end encryption** of medical data
- **Security against various attacks** (replay, MITM, insider, ESL)
- **Real-time protocol message flow**
- **Attacker simulation** to demonstrate security

---

## 📁 Project Structure

```
btp/
├── web/
│   ├── backend/
│   │   ├── app.py              # Flask API server
│   │   └── requirements.txt    # Python dependencies
│   └── frontend/
│       ├── public/
│       │   └── index.html
│       ├── src/
│       │   ├── components/
│       │   │   ├── ProtocolFlow.js
│       │   │   ├── MessageLog.js
│       │   │   ├── AttackerView.js
│       │   │   ├── MobileView.js
│       │   │   └── EncryptionDemo.js
│       │   ├── App.js
│       │   ├── App.css
│       │   └── index.js
│       └── package.json
├── ecc_operations.py          # Core ECC implementation
├── registration.py            # Registration protocols
├── authentication.py          # Authentication protocol
└── full_simulation.py         # CLI simulation
```

---

## 🚀 Quick Start

### Prerequisites

- **Python 3.8+**
- **Node.js 16+**
- **npm** or **yarn**

### 1. Backend Setup

```powershell
# Navigate to backend directory
cd web\backend

# Install Python dependencies
pip install flask flask-cors flask-socketio python-socketio

# Run the backend server
python app.py
```

Backend will start at: `http://localhost:5000`

### 2. Frontend Setup

```powershell
# Navigate to frontend directory
cd web\frontend

# Install dependencies
npm install

# Start development server
npm start
```

Frontend will open at: `http://localhost:3000`

---

## 🎮 How to Use

### Step-by-Step Protocol Execution

1. **Phase 0: Initialize System**
   - Click "Initialize" button
   - Server generates ECC key pair
   - Public parameters are published

2. **Phase 1: Register Sensor**
   - Click "Register Sensor"
   - ECG sensor registers with server
   - Sensor receives encryption keys

3. **Phase 2: Register User**
   - Click "Register User"
   - User provides password + biometric
   - Three-factor authentication setup

4. **Phase 3: Authenticate**
   - Click "Authenticate"
   - 5-step authentication protocol executes
   - Session key is established

5. **Explore Features**
   - **Protocol Flow**: Visual diagram of messages
   - **Message Log**: Detailed message inspection
   - **Mobile UI**: Patient's phone interface
   - **Attacker View**: Security demonstration
   - **Encryption Demo**: Encrypt/decrypt medical data

---

## 🔐 Security Features Demonstrated

| Feature | Description |
|---------|-------------|
| **Three-Factor Auth** | Password + Biometric + Smart Device |
| **Mutual Authentication** | User ↔ Server ↔ Sensor verification |
| **Forward Secrecy** | Unique session keys per session |
| **Identity Privacy** | User/sensor IDs encrypted in transit |
| **Replay Prevention** | Timestamp validation (ΔT = 300s) |
| **MITM Resistance** | ECC-based key agreement |
| **Insider Attack Resistance** | Private keys stay local |
| **ESL Attack Resistance** | Combines ephemeral + long-term keys |

---

## 🎓 For Thesis Defense

### Key Points to Highlight

1. **Novel Contribution**
   - Visual implementation of theoretical protocol
   - Real-time message flow visualization
   - Security demonstration through attacker simulation

2. **Technical Implementation**
   - Elliptic Curve: y² = x³ - x + 188 (mod 751)
   - Base point order: n = 727
   - Session key size: 256 bits
   - Hash function: SHA-256

3. **Performance Metrics**
   - User computations: 7·Th + 3·Tm + TB
   - Server computations: 6·Th + 1·Tm
   - Sensor computations: 4·Th + 2·Tm
   - Communication cost: 2496 bits
   - Messages exchanged: 4

4. **Security Analysis**
   - **ECDLP hardness**: 128-bit security level
   - **No key escrow**: Keys generated locally
   - **Perfect forward secrecy**: Random ephemeral keys
   - **Tested attacks**: Replay, MITM, impersonation

---

## 📊 Demo Scenarios

### Scenario 1: Normal Operation
```
User (john_doe) → Authenticate with ECG_S001
✓ Local authentication passes (A2 verification)
✓ Server verifies user credentials
✓ Sensor authenticates server
✓ Session key established: SK = h(S1 || S8 || ...)
✓ Medical data encrypted and transmitted
```

### Scenario 2: Attacker Interception
```
Attacker intercepts:
- S3 = h(S1||S2) ⊕ (IDu||IDms) [encrypted IDs]
- S4 = h(B1||IDu||S1||S2||IDms) [authentication tag]
- S6 = S5 ⊕ IDu [encrypted user ID]
- S7, S9, S10 [authentication tags]

Attacker CANNOT:
× Decrypt identities (missing keys)
× Compute session key (ECDLP infeasible)
× Impersonate user/sensor (no private keys)
× Replay messages (timestamp validation)
```

---

## 🌐 Deployment Options

### Option 1: Local Deployment (Demo)
Use the Quick Start instructions above.

### Option 2: Cloud Deployment

#### Backend (Python/Flask)
- **Platform**: Heroku, Railway, Render, AWS EC2
- **Requirements**: `requirements.txt`
- **Environment Variables**: None needed for demo

#### Frontend (React)
- **Platform**: Vercel, Netlify, GitHub Pages
- **Build command**: `npm run build`
- **Output directory**: `build`

#### Database (Optional)
- **Replace in-memory storage** with:
  - PostgreSQL (user/sensor registration)
  - Redis (session management)
  - MongoDB (message logs)

---

## 🔧 Customization

### Change Elliptic Curve

Edit `ecc_operations.py`:
```python
# Use secp256k1 for production
ecc = ECCCryptography(curve_type="secp256k1")
```

### Modify UI Theme

Edit `frontend/src/index.js`:
```javascript
const theme = createTheme({
  palette: {
    primary: { main: '#1976d2' },  // Change colors
    secondary: { main: '#dc004e' }
  }
});
```

### Add More Sensors

Edit `backend/app.py` and frontend components to support multiple sensor types.

---

## 📝 Testing Checklist

- [x] System initialization
- [x] Sensor registration
- [x] User registration with 3 factors
- [x] User authentication
- [x] Session key agreement
- [x] Session keys match (user == sensor)
- [x] Encrypted data transmission
- [x] Attacker cannot decrypt
- [x] Timestamp validation
- [x] Real-time message updates

---

## 🐛 Troubleshooting

### Backend won't start
```powershell
# Check if port 5000 is already in use
netstat -ano | findstr :5000

# Use different port
flask run --port 5001
```

### Frontend can't connect to backend
```javascript
// Edit src/App.js
const API_URL = 'http://localhost:5000';  // Update port if needed
```

### CORS errors
```python
# backend/app.py - ensure CORS is enabled
CORS(app, resources={r"/*": {"origins": "*"}})
```

---

## 📚 References

1. **Research Paper**: sensors-25-06567-v2
   - Title: "Improved Three-Factor Authentication Protocol for WSNs"
   - Authors: Yu Shang et al.
   - Year: 2025

2. **ECC Standards**: NIST FIPS 186-4
3. **Security Proofs**: Random Oracle Model (ROR)
4. **Formal Verification**: ProVerif tool

---

## 👤 Author

**B.Tech Student**
- Project: WMSN Authentication Protocol Visual Implementation
- Institution: [Your University]
- Year: 2026

---

## 📄 License

This project is for educational/research purposes (B.Tech thesis).

---

## 🎉 Acknowledgments

- Research paper authors: Yu Shang et al.
- Open-source libraries: React, Flask, Material-UI
- Cryptographic implementations: Python hashlib, secrets

---

## 📞 Support

For questions during thesis defense or implementation:
- Review `PAPER_OVERVIEW.md` for theoretical background
- Check `README.md` in root directory
- Run CLI simulation: `python full_simulation.py`

---

**Ready for Thesis Defense! 🎓**
