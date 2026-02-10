import React, { useState } from 'react';
import {
  Paper,
  Box,
  Typography,
  TextField,
  Button,
  Grid,
  Card,
  CardContent,
  Alert,
  Tabs,
  Tab
} from '@mui/material';
import { Lock, LockOpen, Send, Key } from '@mui/icons-material';

function EncryptionDemo({ sessionKey }) {
  const [plaintext, setPlaintext] = useState('Heart Rate: 72 bpm | Blood Pressure: 120/80 mmHg');
  const [encrypted, setEncrypted] = useState('');
  const [decrypted, setDecrypted] = useState('');
  const [tabValue, setTabValue] = useState(0);

  // Simulated encryption (XOR with session key for demo)
  const handleEncrypt = () => {
    if (!sessionKey) {
      alert('Complete authentication first to get session key');
      return;
    }
    
    // Simple XOR encryption for visualization (real implementation uses AES)
    const keyBytes = sessionKey.match(/.{1,2}/g).map(byte => parseInt(byte, 16));
    const textBytes = Array.from(plaintext).map(char => char.charCodeAt(0));
    const encryptedBytes = textBytes.map((byte, i) => byte ^ keyBytes[i % keyBytes.length]);
    const encryptedHex = encryptedBytes.map(b => b.toString(16).padStart(2, '0')).join('');
    
    setEncrypted(encryptedHex);
  };

  const handleDecrypt = () => {
    if (!encrypted || !sessionKey) return;
    
    // XOR decryption
    const keyBytes = sessionKey.match(/.{1,2}/g).map(byte => parseInt(byte, 16));
    const encryptedBytes = encrypted.match(/.{1,2}/g).map(byte => parseInt(byte, 16));
    const decryptedBytes = encryptedBytes.map((byte, i) => byte ^ keyBytes[i % keyBytes.length]);
    const decryptedText = String.fromCharCode(...decryptedBytes);
    
    setDecrypted(decryptedText);
  };

  const handleAttackerDecrypt = () => {
    // Simulate attacker without key
    alert('⚠️ Decryption Failed!\n\nReason: Missing private keys\n\nThe attacker cannot derive the session key without:\n1. User\'s private key (ku)\n2. Sensor\'s private key (kms)\n3. Ephemeral secrets (a1, c1)\n\nAll these values stay on the respective devices and are never transmitted.');
  };

  return (
    <Paper elevation={2} sx={{ p: 3 }}>
      <Typography variant="h5" gutterBottom>
        Encryption/Decryption Demonstration
      </Typography>
      <Typography variant="body2" color="text.secondary" gutterBottom>
        See how medical data is encrypted for transmission
      </Typography>

      {!sessionKey && (
        <Alert severity="warning" sx={{ mt: 2, mb: 3 }}>
          Complete the authentication protocol first to get a session key
        </Alert>
      )}

      <Box sx={{ borderBottom: 1, borderColor: 'divider', mb: 3 }}>
        <Tabs value={tabValue} onChange={(e, v) => setTabValue(v)}>
          <Tab label="Legitimate User" icon={<LockOpen />} />
          <Tab label="Attacker View" icon={<Lock />} />
        </Tabs>
      </Box>

      {/* Legitimate User Tab */}
      {tabValue === 0 && (
        <Grid container spacing={3}>
          <Grid item xs={12}>
            <Card sx={{ bgcolor: '#e3f2fd' }}>
              <CardContent>
                <Box display="flex" alignItems="center" mb={2}>
                  <Key color="primary" sx={{ mr: 1 }} />
                  <Typography variant="subtitle1">Session Key (Shared Secret)</Typography>
                </Box>
                <Typography
                  variant="body2"
                  sx={{
                    fontFamily: 'monospace',
                    wordBreak: 'break-all',
                    bgcolor: '#000',
                    color: '#0f0',
                    p: 2,
                    borderRadius: 1
                  }}
                >
                  {sessionKey || 'No session key yet'}
                </Typography>
              </CardContent>
            </Card>
          </Grid>

          <Grid item xs={12} md={4}>
            <Card>
              <CardContent>
                <Typography variant="h6" gutterBottom color="success.main">
                  <LockOpen sx={{ verticalAlign: 'middle', mr: 1 }} />
                  Plaintext Data
                </Typography>
                <TextField
                  fullWidth
                  multiline
                  rows={4}
                  value={plaintext}
                  onChange={(e) => setPlaintext(e.target.value)}
                  label="Medical Data (Plain)"
                  variant="outlined"
                  sx={{ mb: 2 }}
                />
                <Button
                  fullWidth
                  variant="contained"
                  color="primary"
                  startIcon={<Send />}
                  onClick={handleEncrypt}
                  disabled={!sessionKey}
                >
                  Encrypt & Send →
                </Button>
              </CardContent>
            </Card>
          </Grid>

          <Grid item xs={12} md={4}>
            <Card sx={{ bgcolor: '#fff3e0' }}>
              <CardContent>
                <Typography variant="h6" gutterBottom color="warning.main">
                  <Lock sx={{ verticalAlign: 'middle', mr: 1 }} />
                  Encrypted Data
                </Typography>
                <Box
                  sx={{
                    p: 2,
                    bgcolor: '#000',
                    color: '#ff0',
                    borderRadius: 1,
                    fontFamily: 'monospace',
                    fontSize: '0.7rem',
                    height: 100,
                    overflow: 'auto',
                    wordBreak: 'break-all',
                    mb: 2
                  }}
                >
                  {encrypted || 'Encrypted data will appear here...'}
                </Box>
                <Alert severity="warning" icon={<Lock />}>
                  Transmitted over network
                </Alert>
              </CardContent>
            </Card>
          </Grid>

          <Grid item xs={12} md={4}>
            <Card>
              <CardContent>
                <Typography variant="h6" gutterBottom color="success.main">
                  <LockOpen sx={{ verticalAlign: 'middle', mr: 1 }} />
                  Decrypted Data
                </Typography>
                <TextField
                  fullWidth
                  multiline
                  rows={4}
                  value={decrypted}
                  label="Recovered Medical Data"
                  variant="outlined"
                  InputProps={{
                    readOnly: true
                  }}
                  sx={{ mb: 2 }}
                />
                <Button
                  fullWidth
                  variant="contained"
                  color="success"
                  startIcon={<LockOpen />}
                  onClick={handleDecrypt}
                  disabled={!encrypted}
                >
                  ← Receive & Decrypt
                </Button>
              </CardContent>
            </Card>
          </Grid>
        </Grid>
      )}

      {/* Attacker Tab */}
      {tabValue === 1 && (
        <Grid container spacing={3}>
          <Grid item xs={12}>
            <Alert severity="error" sx={{ mb: 3 }}>
              <strong>Attacker Scenario:</strong> The attacker has intercepted the encrypted message 
              but does NOT have the session key or private keys.
            </Alert>
          </Grid>

          <Grid item xs={12} md={6}>
            <Card sx={{ bgcolor: '#ffebee', border: '2px solid #f44336' }}>
              <CardContent>
                <Typography variant="h6" gutterBottom color="error.main">
                  Intercepted Encrypted Data
                </Typography>
                <Box
                  sx={{
                    p: 2,
                    bgcolor: '#000',
                    color: '#f00',
                    borderRadius: 1,
                    fontFamily: 'monospace',
                    fontSize: '0.7rem',
                    height: 100,
                    overflow: 'auto',
                    wordBreak: 'break-all',
                    mb: 2
                  }}
                >
                  {encrypted || '(Waiting for encrypted data...)'}
                </Box>
                <Button
                  fullWidth
                  variant="contained"
                  color="error"
                  startIcon={<Lock />}
                  onClick={handleAttackerDecrypt}
                  disabled={!encrypted}
                >
                  Attempt to Decrypt ⚠️
                </Button>
              </CardContent>
            </Card>
          </Grid>

          <Grid item xs={12} md={6}>
            <Card>
              <CardContent>
                <Typography variant="h6" gutterBottom>
                  Why Attacker Fails:
                </Typography>
                <Box sx={{ mt: 2 }}>
                  <Typography variant="body2" paragraph>
                    <strong>Missing Information:</strong>
                  </Typography>
                  <Box component="ul" sx={{ pl: 2 }}>
                    <li>
                      <Typography variant="body2">
                        User's private key <code>ku</code> (stored on mobile device)
                      </Typography>
                    </li>
                    <li>
                      <Typography variant="body2">
                        Sensor's private key <code>kms</code> (stored on sensor)
                      </Typography>
                    </li>
                    <li>
                      <Typography variant="body2">
                        Ephemeral secret <code>a1</code> (random, never transmitted)
                      </Typography>
                    </li>
                    <li>
                      <Typography variant="body2">
                        Ephemeral secret <code>c1</code> (random, never transmitted)
                      </Typography>
                    </li>
                  </Box>

                  <Typography variant="body2" paragraph sx={{ mt: 2 }}>
                    <strong>Session Key Formula:</strong>
                  </Typography>
                  <Box
                    sx={{
                      p: 2,
                      bgcolor: '#f5f5f5',
                      borderRadius: 1,
                      fontFamily: 'monospace',
                      fontSize: '0.85rem'
                    }}
                  >
                    SK = h(S1 || S8 || (a1·ku)·S8)
                  </Box>

                  <Typography variant="caption" display="block" sx={{ mt: 2 }}>
                    Without a1, ku, or kms, the attacker cannot compute the shared secret point,
                    making decryption computationally infeasible (ECDLP hardness).
                  </Typography>
                </Box>
              </CardContent>
            </Card>
          </Grid>
        </Grid>
      )}

      {/* Technical Details */}
      <Box sx={{ mt: 4, p: 3, bgcolor: '#f5f5f5', borderRadius: 2 }}>
        <Typography variant="h6" gutterBottom>
          🔬 Technical Implementation
        </Typography>
        <Grid container spacing={2}>
          <Grid item xs={12} md={6}>
            <Typography variant="body2">
              <strong>Encryption Algorithm:</strong> AES-256-GCM (demonstrated with XOR for visualization)
            </Typography>
          </Grid>
          <Grid item xs={12} md={6}>
            <Typography variant="body2">
              <strong>Key Derivation:</strong> HKDF with SHA-256
            </Typography>
          </Grid>
          <Grid item xs={12} md={6}>
            <Typography variant="body2">
              <strong>Session Key Size:</strong> 256 bits (32 bytes)
            </Typography>
          </Grid>
          <Grid item xs={12} md={6}>
            <Typography variant="body2">
              <strong>Security Level:</strong> 128-bit security (ECC-256)
            </Typography>
          </Grid>
        </Grid>
      </Box>
    </Paper>
  );
}

export default EncryptionDemo;
