# Quick Start Guide

## Prerequisites
- Python 3.8 or higher
- pip (Python package manager)

## Installation

1. **Navigate to project directory:**
   ```bash
   cd ecc_medical_iot
   ```

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

## Running the System

### Option 1: Web Interface (Recommended)

1. **Start the server:**
   ```bash
   python server.py
   ```
   Or double-click `run_server.bat` on Windows

2. **Open web browser:**
   Navigate to: http://localhost:5000

3. **Login with default credentials:**
   - Email: **eswar@gmail.com**
   - Password: **Eswar@123**

4. **Click "Sense Medical Data"** to see encrypted data transmission

### Option 2: Terminal Demo

1. **Run the complete demo:**
   ```bash
   python demo.py
   ```
   Or double-click `run_demo.bat` on Windows

2. **Follow the prompts** to see all 5 phases

## What You'll See

### Terminal Output Shows:
- ✓ Elliptic curve parameters
- ✓ Server, user, and sensor key generation
- ✓ Login verification
- ✓ Nonce generation
- ✓ Session key computation (ECDH)
- ✓ AES encryption/decryption
- ✓ Attacker simulation (failed attempts)
- ✓ Security analysis

### Web Interface Shows:
- ✓ Login page
- ✓ Authentication success message
- ✓ Session key display
- ✓ Medical data sensing button
- ✓ Original, encrypted, and decrypted data
- ✓ Security status

## Testing Individual Components

Test ECC operations:
```bash
python ecc_crypto.py
```

Test registration:
```bash
python registration.py
```

Test authentication:
```bash
python authentication.py
```

Test sensor:
```bash
python sensor.py
```

Test attacker simulation:
```bash
python attacker.py
```

Test security analysis:
```bash
python security_analysis.py
```

## Troubleshooting

**Server won't start:**
- Check if port 5000 is available
- Make sure Flask is installed: `pip install Flask`

**Database errors:**
- Delete `medical_iot.db` and restart server
- Database will be recreated automatically

**Import errors:**
- Reinstall dependencies: `pip install -r requirements.txt`

## Next Steps

1. Review the terminal output to understand each phase
2. Check the security analysis for attack resistance
3. Modify elliptic curve parameters in `ecc_crypto.py` (advanced)
4. Add more sensors or users (advanced)

Enjoy exploring the ECC-based Medical IoT Authentication System! 🏥🔒
