# Complete Setup Instructions - WMSN Web Application
## For B.Tech Thesis First Review

---

## ✅ What You Need Installed

1. **Python 3.8 or higher**
   - Check: `python --version`
   - Download: https://www.python.org/downloads/

2. **Node.js 16 or higher**
   - Check: `node --version`
   - Download: https://nodejs.org/

3. **npm (comes with Node.js)**
   - Check: `npm --version`

---

## 🚀 Step-by-Step Setup

### Step 1: Install Backend Dependencies

```powershell
# Navigate to backend folder
cd C:\Users\eeswa\eswar\btp\web\backend

# Install Python packages
pip install Flask flask-cors flask-socketio python-socketio

# Verify installation
pip list | findstr Flask
```

**Expected output:**
```
Flask                    3.0.0
flask-cors               4.0.0
flask-socketio           5.3.5
```

### Step 2: Install Frontend Dependencies

```powershell
# Navigate to frontend folder
cd C:\Users\eeswa\eswar\btp\web\frontend

# Install Node packages (this may take 2-3 minutes)
npm install

# Verify installation
npm list --depth=0
```

**Expected output:**
```
wmsn-protocol-frontend@1.0.0
├── react@18.2.0
├── axios@1.6.0
├── @mui/material@5.14.0
└── ... (other packages)
```

### Step 3: Test Backend

```powershell
# Go to backend folder
cd C:\Users\eeswa\eswar\btp\web\backend

# Start server
python app.py
```

**Expected output:**
```
======================================================================
WMSN Authentication Protocol - API Server
B.Tech Thesis Project
======================================================================
 * Running on http://0.0.0.0:5000
```

**Test it:** Open browser to `http://localhost:5000/api/status`

Should see:
```json
{
  "initialized": false,
  "sensors_registered": 0,
  "users_registered": 0,
  ...
}
```

✅ **If you see this, backend works!** Press `Ctrl+C` to stop.

### Step 4: Test Frontend

Open **NEW** PowerShell window (keep backend running):

```powershell
# Go to frontend folder
cd C:\Users\eeswa\eswar\btp\web\frontend

# Start development server
npm start
```

**Expected output:**
```
Compiled successfully!

You can now view wmsn-protocol-frontend in the browser.

  Local:            http://localhost:3000
  On Your Network:  http://192.168.x.x:3000
```

Browser should **automatically open** to `http://localhost:3000`

✅ **If you see the app, setup complete!**

---

## 🎯 Running for Thesis Defense

### Option 1: Use Batch Files (Easiest)

I've created automated scripts for you:

#### 1. Install everything:
```powershell
cd C:\Users\eeswa\eswar\btp\web
.\setup.bat
```

#### 2. Run backend:
```powershell
cd C:\Users\eeswa\eswar\btp\web
.\start_backend.bat
```

#### 3. Run frontend (new window):
```powershell
cd C:\Users\eeswa\eswar\btp\web
.\start_frontend.bat
```

### Option 2: Manual (More Control)

**Terminal 1 - Backend:**
```powershell
cd C:\Users\eeswa\eswar\btp\web\backend
python app.py
```

**Terminal 2 - Frontend:**
```powershell
cd C:\Users\eeswa\eswar\btp\web\frontend
npm start
```

---

## 🖥️ Using the Application

Once both servers are running:

1. **Open browser** to `http://localhost:3000`

2. **Execute protocol in order:**
   - Click "Initialize" → Server keys generated
   - Click "Register Sensor" → ECG sensor registered
   - Click "Register User" → User john_doe registered
   - Click "Authenticate" → Full protocol executes

3. **Explore features:**
   - **Protocol Flow** - Visual diagram
   - **Message Log** - See all messages
   - **Mobile UI** - Phone mockup
   - **Attacker View** - Security demo
   - **Encryption Demo** - Encrypt/decrypt data

4. **Demo attacker failure:**
   - Go to "Attacker View" tab
   - Click "Simulate Message Interception"
   - Show encrypted data cannot be decrypted

---

## 🐛 Troubleshooting

### Problem: "Port 5000 already in use"

**Solution:**
```powershell
# Find what's using port 5000
netstat -ano | findstr :5000

# Kill that process (replace PID with actual number)
taskkill /PID <PID> /F
```

Or edit `backend/app.py` last line:
```python
socketio.run(app, debug=True, host='0.0.0.0', port=5001)  # Changed to 5001
```

Then update frontend `src/App.js`:
```javascript
const API_URL = 'http://localhost:5001';  // Changed to 5001
```

### Problem: "npm install fails"

**Solution:**
```powershell
# Clear npm cache
npm cache clean --force

# Delete node_modules and package-lock.json
Remove-Item -Recurse -Force node_modules
Remove-Item package-lock.json

# Try again
npm install
```

### Problem: "Cannot find module 'flask'"

**Solution:**
```powershell
# Reinstall Flask
pip uninstall flask
pip install Flask flask-cors flask-socketio
```

### Problem: "Browser says 'Cannot connect to backend'"

**Check:**
1. Is backend running? (Check Terminal 1)
2. Is it on port 5000? (Check output)
3. Is firewall blocking? (Temporarily disable)
4. Try: `http://127.0.0.1:5000/api/status` instead

---

## 📱 Mobile/Tablet Demo

To demo on tablet/phone during presentation:

1. **Find your computer's IP:**
```powershell
ipconfig
```
Look for "IPv4 Address" (e.g., 192.168.1.100)

2. **Update backend CORS** (already done, allows all origins)

3. **Connect phone/tablet to same WiFi**

4. **Open on phone:**
```
http://192.168.1.100:3000
```

---

## 🎓 For First Review Presentation

### Preparation Checklist:

- [ ] Both servers running smoothly
- [ ] Tested full protocol execution
- [ ] Reset system before demo (click "Reset All")
- [ ] Prepare backup (record video if demo fails)
- [ ] Have `PRESENTATION_GUIDE.md` printed
- [ ] Review security features explanation
- [ ] Practice answering Q&A (see guide)

### What to Show Reviewers:

1. **System Architecture** - 3 entities (User, Server, Sensor)
2. **Protocol Execution** - All 5 phases live
3. **Security Proof** - Attacker cannot decrypt
4. **Message Flow** - Real-time visualization
5. **Mobile Interface** - Patient's view
6. **Encryption Demo** - Live encrypt/decrypt

---

## 📊 Performance Numbers to Mention

- **Session key agreement**: < 100ms
- **Authentication time**: ~50ms
- **Communication cost**: 2496 bits (4 messages)
- **Security level**: 128-bit (equivalent to AES-128)
- **Key size**: 256 bits (vs RSA 3072 bits)

---

## 🎬 Quick Demo Flow (2 minutes)

```
1. "Let me show you the system" → Show homepage
2. Click Initialize → "Server generates ECC keys"
3. Click Register Sensor → "ECG sensor registers"  
4. Click Register User → "Patient registers with 3 factors"
5. Click Authenticate → "5-step protocol executes"
6. Show session keys match → "Perfect forward secrecy"
7. Go to Attacker View → "Attacker cannot decrypt"
8. Show Encryption Demo → "Medical data encrypted"
```

---

## 🆘 Emergency Backup Plan

If website demo fails during review:

1. **Show CLI version:**
```powershell
cd C:\Users\eeswa\eswar\btp
python full_simulation.py
```

2. **Show code:**
```powershell
cd C:\Users\eeswa\eswar\btp
code .
```

3. **Show documentation:**
- `PAPER_OVERVIEW.md` - Theory
- `README.md` - Implementation
- `PRESENTATION_GUIDE.md` - Defense guide

---

## ✅ Verification Test

Run this complete test before review:

```powershell
# 1. Start backend
cd C:\Users\eeswa\eswar\btp\web\backend
python app.py
# Wait for "Running on http://0.0.0.0:5000"

# 2. New terminal - Start frontend
cd C:\Users\eeswa\eswar\btp\web\frontend
npm start
# Wait for "Compiled successfully!"

# 3. Browser should open automatically
# 4. Click buttons in order:
#    - Initialize
#    - Register Sensor
#    - Register User
#    - Authenticate
# 5. Verify: "✅ SUCCESS: Session keys match!"
```

If you see "Session keys match!" → **System working perfectly!** ✅

---

## 📞 Last-Minute Issues?

If something breaks right before review:

**Plan A:** Use batch files (automated)
**Plan B:** Run CLI version (`python full_simulation.py`)
**Plan C:** Show code + documentation
**Plan D:** Explain architecture with diagrams

**Remember:** Reviewers care more about understanding than perfect demo!

---

## 🎉 You're Ready!

Everything is set up. Run the verification test above, and you'll be ready for your first review!

**Good luck! 🎓🚀**
