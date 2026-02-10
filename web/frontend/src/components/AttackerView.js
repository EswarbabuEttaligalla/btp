import React, { useState, useEffect } from 'react';
import {
  Paper,
  Box,
  Typography,
  Alert,
  Card,
  CardContent,
  Chip,
  Button,
  Grid
} from '@mui/material';
import { Warning, Block, Security, Error } from '@mui/icons-material';
import axios from 'axios';

function AttackerView({ messages }) {
  const [attackData, setAttackData] = useState(null);
  const [loading, setLoading] = useState(false);

  const handleIntercept = async () => {
    setLoading(true);
    try {
      const response = await axios.get('http://localhost:5000/api/attack/intercept');
      setAttackData(response.data);
    } catch (err) {
      console.error('Failed to get attack data:', err);
    }
    setLoading(false);
  };

  const encryptedMessages = messages.filter(m => m.encrypted);

  return (
    <Paper elevation={2} sx={{ p: 3 }}>
      <Box display="flex" alignItems="center" mb={2}>
        <Warning color="error" sx={{ fontSize: 40, mr: 2 }} />
        <Box>
          <Typography variant="h5">
            Attacker's View (Simulation)
          </Typography>
          <Typography variant="body2" color="text.secondary">
            This demonstrates what an attacker can see if they intercept network traffic
          </Typography>
        </Box>
      </Box>

      <Alert severity="error" sx={{ mb: 3 }}>
        <strong>Security Demonstration:</strong> Even if an attacker intercepts all messages, 
        they cannot decrypt the data without the private keys (which never leave the user's device or sensor).
      </Alert>

      <Button
        variant="contained"
        color="error"
        onClick={handleIntercept}
        disabled={loading || encryptedMessages.length === 0}
        startIcon={<Warning />}
        sx={{ mb: 3 }}
      >
        Simulate Message Interception
      </Button>

      {attackData && (
        <Box>
          <Typography variant="h6" gutterBottom>
            Intercepted Messages: {attackData.total_intercepted}
          </Typography>
          <Typography variant="body2" color="text.secondary" gutterBottom>
            Decrypted: {attackData.decrypted} | Status: {attackData.security_status}
          </Typography>

          <Grid container spacing={2} sx={{ mt: 2 }}>
            {attackData.attacker_view.map((item, idx) => (
              <Grid item xs={12} key={idx}>
                <Card sx={{ bgcolor: '#ffebee', border: '2px solid #f44336' }}>
                  <CardContent>
                    <Box display="flex" justifyContent="space-between" alignItems="center" mb={2}>
                      <Typography variant="subtitle1">
                        <strong>{item.from}</strong> → <strong>{item.to}</strong>
                      </Typography>
                      <Chip
                        label={item.can_decrypt ? 'DECRYPTED' : 'ENCRYPTED'}
                        color={item.can_decrypt ? 'error' : 'success'}
                        icon={item.can_decrypt ? <Error /> : <Security />}
                      />
                    </Box>

                    <Box sx={{ p: 2, bgcolor: '#000', color: '#0f0', borderRadius: 1, fontFamily: 'monospace', fontSize: '0.75rem', mb: 2 }}>
                      {Object.entries(item.intercepted_data).slice(0, 3).map(([key, value]) => (
                        <div key={key}>
                          {key}: {typeof value === 'string' ? value.substring(0, 60) + '...' : JSON.stringify(value)}
                        </div>
                      ))}
                    </Box>

                    <Alert severity={item.can_decrypt ? 'error' : 'success'} icon={<Block />}>
                      {item.can_decrypt ? (
                        <strong>SECURITY BREACH!</strong>
                      ) : (
                        <>
                          <strong>Cannot Decrypt:</strong> {item.reason}
                        </>
                      )}
                    </Alert>
                  </CardContent>
                </Card>
              </Grid>
            ))}
          </Grid>
        </Box>
      )}

      {encryptedMessages.length === 0 && (
        <Box sx={{ textAlign: 'center', py: 4 }}>
          <Typography variant="body1" color="text.secondary">
            No encrypted messages to intercept yet. Complete the authentication protocol first.
          </Typography>
        </Box>
      )}

      {/* Security Analysis */}
      <Box sx={{ mt: 4, p: 3, bgcolor: '#e8f5e9', borderRadius: 2 }}>
        <Typography variant="h6" gutterBottom>
          🛡️ Why Attackers Cannot Decrypt:
        </Typography>
        <Grid container spacing={2}>
          <Grid item xs={12} md={6}>
            <Typography variant="body2" gutterBottom>
              <strong>1. Elliptic Curve Discrete Logarithm Problem (ECDLP)</strong>
            </Typography>
            <Typography variant="caption">
              Given P and Q = k·P, finding k is computationally infeasible (256-bit security)
            </Typography>
          </Grid>
          <Grid item xs={12} md={6}>
            <Typography variant="body2" gutterBottom>
              <strong>2. Private Keys Never Transmitted</strong>
            </Typography>
            <Typography variant="caption">
              User's ku and sensor's kms are generated locally and never sent over the network
            </Typography>
          </Grid>
          <Grid item xs={12} md={6}>
            <Typography variant="body2" gutterBottom>
              <strong>3. Session Keys Use ECDH</strong>
            </Typography>
            <Typography variant="caption">
              SK = h(S1 || S8 || (a1·ku)·S8) requires both user's ephemeral secret and private key
            </Typography>
          </Grid>
          <Grid item xs={12} md={6}>
            <Typography variant="body2" gutterBottom>
              <strong>4. Forward Secrecy</strong>
            </Typography>
            <Typography variant="caption">
              New random values (a1, c1) ensure each session has unique keys
            </Typography>
          </Grid>
        </Grid>
      </Box>
    </Paper>
  );
}

export default AttackerView;
