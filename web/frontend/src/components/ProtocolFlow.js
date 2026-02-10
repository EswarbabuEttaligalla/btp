import React from 'react';
import { Paper, Box, Typography, Grid, Card, CardContent, Chip } from '@mui/material';
import { Person, Cloud, Sensors, ArrowForward, Lock, LockOpen } from '@mui/icons-material';

const EntityCard = ({ icon: Icon, label, color, data }) => (
  <Card sx={{ height: '100%', bgcolor: `${color}.50`, border: `2px solid ${color}.main` }}>
    <CardContent>
      <Box display="flex" alignItems="center" mb={2}>
        <Icon sx={{ fontSize: 40, mr: 1, color: `${color}.main` }} />
        <Typography variant="h6">{label}</Typography>
      </Box>
      {data && (
        <Box>
          {Object.entries(data).map(([key, value]) => (
            <Typography key={key} variant="caption" display="block" sx={{ mb: 0.5 }}>
              <strong>{key}:</strong> {typeof value === 'object' ? JSON.stringify(value) : value}
            </Typography>
          ))}
        </Box>
      )}
    </CardContent>
  </Card>
);

const MessageFlow = ({ from, to, data, encrypted }) => (
  <Box sx={{ my: 2, p: 2, bgcolor: '#f5f5f5', borderRadius: 2, border: '1px solid #ddd' }}>
    <Box display="flex" alignItems="center" justifyContent="space-between" mb={1}>
      <Chip label={from} size="small" color="primary" />
      <Box display="flex" alignItems="center">
        <ArrowForward sx={{ mx: 1 }} />
        {encrypted && <Lock sx={{ fontSize: 16, color: 'warning.main', mr: 1 }} />}
        <Typography variant="caption">
          {encrypted ? 'ENCRYPTED' : 'PLAIN'}
        </Typography>
        <ArrowForward sx={{ mx: 1 }} />
      </Box>
      <Chip label={to} size="small" color="secondary" />
    </Box>
    <Typography variant="body2" sx={{ fontFamily: 'monospace', fontSize: '0.75rem' }}>
      {data.message || JSON.stringify(data).substring(0, 100)}...
    </Typography>
  </Box>
);

function ProtocolFlow({ activePhase, messages, sessionKeys }) {
  // Filter messages by phase
  const phaseMessages = messages.filter(m => {
    if (activePhase === 0) return false;
    if (activePhase === 1) return m.phase === 'REGISTRATION' && m.sender === 'Sensor';
    if (activePhase === 2) return m.phase === 'REGISTRATION' && m.sender === 'User';
    if (activePhase >= 3) return m.phase === 'AUTHENTICATION';
    return false;
  });

  return (
    <Paper elevation={2} sx={{ p: 3 }}>
      <Typography variant="h5" gutterBottom>
        Protocol Flow Visualization
      </Typography>
      
      {/* Entity Diagram */}
      <Grid container spacing={2} sx={{ mb: 4 }}>
        <Grid item xs={12} md={4}>
          <EntityCard
            icon={Person}
            label="User (Patient)"
            color="primary"
            data={activePhase >= 2 ? {
              'ID': 'john_doe',
              'Status': 'Registered',
              'Factors': '3 (PWD+BIO+DEV)'
            } : null}
          />
        </Grid>
        <Grid item xs={12} md={4}>
          <EntityCard
            icon={Cloud}
            label="Server (Cloud)"
            color="success"
            data={activePhase >= 0 ? {
              'Status': 'Active',
              'Public Key': 'PK = (x, y)',
              'Role': 'Mediator'
            } : null}
          />
        </Grid>
        <Grid item xs={12} md={4}>
          <EntityCard
            icon={Sensors}
            label="Sensor (ECG)"
            color="error"
            data={activePhase >= 1 ? {
              'ID': 'ECG_S001',
              'Status': 'Registered',
              'Type': 'Heart Monitor'
            } : null}
          />
        </Grid>
      </Grid>

      {/* Message Flow */}
      <Box sx={{ mt: 3 }}>
        <Typography variant="h6" gutterBottom>
          Message Exchange:
        </Typography>
        
        {phaseMessages.length === 0 ? (
          <Typography variant="body2" color="text.secondary" sx={{ textAlign: 'center', py: 4 }}>
            No messages yet. Start by executing the protocol phases.
          </Typography>
        ) : (
          phaseMessages.map((msg, idx) => (
            <MessageFlow
              key={idx}
              from={msg.sender}
              to={msg.receiver}
              data={msg.data}
              encrypted={msg.encrypted}
            />
          ))
        )}
      </Box>

      {/* Security Features */}
      {activePhase >= 4 && sessionKeys && (
        <Box sx={{ mt: 4, p: 2, bgcolor: '#e8f5e9', borderRadius: 2 }}>
          <Typography variant="h6" gutterBottom>
            🛡️ Security Features Demonstrated:
          </Typography>
          <Grid container spacing={1}>
            {[
              'Three-Factor Authentication (Password + Biometric + Device)',
              'Mutual Authentication (User ↔ Server ↔ Sensor)',
              'Session Key Agreement using ECDH',
              'Forward Secrecy (Unique session keys per session)',
              'Identity Privacy (IDs encrypted in messages)',
              'Replay Attack Prevention (Timestamp validation)',
              'Insider Attack Resistance (Private keys stay local)',
              'ESL Attack Resistance (Ephemeral + Long-term keys)'
            ].map((feature, idx) => (
              <Grid item xs={12} sm={6} key={idx}>
                <Typography variant="body2">✓ {feature}</Typography>
              </Grid>
            ))}
          </Grid>
        </Box>
      )}
    </Paper>
  );
}

export default ProtocolFlow;
