import React, { useState, useEffect } from 'react';
import {
  Box,
  Container,
  Typography,
  Stepper,
  Step,
  StepLabel,
  Button,
  Paper,
  Grid,
  Alert,
  Card,
  CardContent,
  Chip,
  Tab,
  Tabs
} from '@mui/material';
import {
  Security,
  Sensors,
  Person,
  Cloud,
  Lock,
  LockOpen,
  Verified,
  Warning
} from '@mui/icons-material';
import axios from 'axios';
import io from 'socket.io-client';
import ProtocolFlow from './components/ProtocolFlow';
import MessageLog from './components/MessageLog';
import AttackerView from './components/AttackerView';
import MobileView from './components/MobileView';
import EncryptionDemo from './components/EncryptionDemo';
import './App.css';

const API_URL = 'http://localhost:5000';
const socket = io(API_URL);

const phases = [
  'System Init',
  'Sensor Registration',
  'User Registration',
  'Authentication',
  'Session Key Agreement'
];

function App() {
  const [activePhase, setActivePhase] = useState(0);
  const [systemInitialized, setSystemInitialized] = useState(false);
  const [sensorRegistered, setSensorRegistered] = useState(false);
  const [userRegistered, setUserRegistered] = useState(false);
  const [authenticated, setAuthenticated] = useState(false);
  const [messages, setMessages] = useState([]);
  const [sessionKeys, setSessionKeys] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [currentTab, setCurrentTab] = useState(0);
  
  // User credentials for demo
  const [credentials] = useState({
    userId: 'john_doe',
    password: 'SecurePassword123!',
    biometric: 'fingerprint_template_data',
    sensorId: 'ECG_S001'
  });

  useEffect(() => {
    // Listen for real-time messages
    socket.on('message', (msg) => {
      setMessages(prev => [...prev, msg]);
    });

    socket.on('system_initialized', () => {
      setSystemInitialized(true);
    });

    return () => {
      socket.off('message');
      socket.off('system_initialized');
    };
  }, []);

  const handleInitSystem = async () => {
    setLoading(true);
    setError(null);
    try {
      const response = await axios.post(`${API_URL}/api/init`);
      if (response.data.success) {
        setSystemInitialized(true);
        setActivePhase(1);
      }
    } catch (err) {
      setError(err.response?.data?.error || 'System initialization failed');
    }
    setLoading(false);
  };

  const handleRegisterSensor = async () => {
    setLoading(true);
    setError(null);
    try {
      const response = await axios.post(`${API_URL}/api/sensor/register`, {
        sensor_id: credentials.sensorId
      });
      if (response.data.success) {
        setSensorRegistered(true);
        setActivePhase(2);
      }
    } catch (err) {
      setError(err.response?.data?.error || 'Sensor registration failed');
    }
    setLoading(false);
  };

  const handleRegisterUser = async () => {
    setLoading(true);
    setError(null);
    try {
      const response = await axios.post(`${API_URL}/api/user/register`, {
        user_id: credentials.userId,
        password: credentials.password,
        biometric: credentials.biometric,
        sensor_id: credentials.sensorId
      });
      if (response.data.success) {
        setUserRegistered(true);
        setActivePhase(3);
      }
    } catch (err) {
      setError(err.response?.data?.error || 'User registration failed');
    }
    setLoading(false);
  };

  const handleAuthenticate = async () => {
    setLoading(true);
    setError(null);
    try {
      // Step 1: User login
      const login = await axios.post(`${API_URL}/api/auth/login`, {
        user_id: credentials.userId,
        password: credentials.password,
        biometric: credentials.biometric,
        sensor_id: credentials.sensorId
      });
      
      if (!login.data.success) throw new Error('Login failed');

      // Step 2: Server verify
      const verify = await axios.post(`${API_URL}/api/auth/verify`);
      if (!verify.data.success) throw new Error('Server verification failed');

      // Step 3: Sensor respond
      const sensor = await axios.post(`${API_URL}/api/auth/sensor`);
      if (!sensor.data.success) throw new Error('Sensor verification failed');

      // Steps 4 & 5: Complete authentication
      const complete = await axios.post(`${API_URL}/api/auth/complete`);
      if (complete.data.success) {
        setAuthenticated(true);
        setSessionKeys({
          user: complete.data.user_session_key,
          sensor: complete.data.sensor_session_key,
          match: complete.data.keys_match
        });
        setActivePhase(4);
      }
    } catch (err) {
      setError(err.response?.data?.error || err.message || 'Authentication failed');
    }
    setLoading(false);
  };

  const handleReset = async () => {
    setSystemInitialized(false);
    setSensorRegistered(false);
    setUserRegistered(false);
    setAuthenticated(false);
    setMessages([]);
    setSessionKeys(null);
    setActivePhase(0);
    setError(null);
  };

  return (
    <Box sx={{ bgcolor: '#f5f5f5', minHeight: '100vh', py: 4 }}>
      <Container maxWidth="xl">
        {/* Header */}
        <Paper elevation={3} sx={{ p: 3, mb: 4, bgcolor: '#1976d2', color: 'white' }}>
          <Grid container alignItems="center" spacing={2}>
            <Grid item>
              <Security sx={{ fontSize: 50 }} />
            </Grid>
            <Grid item xs>
              <Typography variant="h4" gutterBottom>
                WMSN Authentication Protocol
              </Typography>
              <Typography variant="subtitle1">
                Three-Factor ECC-Based Authentication for Wireless Medical Sensor Networks
              </Typography>
              <Typography variant="caption" display="block" sx={{ mt: 1 }}>
                B.Tech Thesis Project | Based on: sensors-25-06567-v2
              </Typography>
            </Grid>
            <Grid item>
              <Button
                variant="contained"
                color="error"
                onClick={handleReset}
                disabled={!systemInitialized}
              >
                Reset All
              </Button>
            </Grid>
          </Grid>
        </Paper>

        {/* Error Alert */}
        {error && (
          <Alert severity="error" sx={{ mb: 3 }} onClose={() => setError(null)}>
            {error}
          </Alert>
        )}

        {/* Phase Stepper */}
        <Paper elevation={2} sx={{ p: 3, mb: 3 }}>
          <Stepper activeStep={activePhase} alternativeLabel>
            {phases.map((label) => (
              <Step key={label}>
                <StepLabel>{label}</StepLabel>
              </Step>
            ))}
          </Stepper>
        </Paper>

        {/* Tab Navigation */}
        <Paper sx={{ mb: 3 }}>
          <Tabs value={currentTab} onChange={(e, v) => setCurrentTab(v)} centered>
            <Tab label="Protocol Flow" icon={<Security />} />
            <Tab label="Message Log" icon={<Cloud />} />
            <Tab label="Mobile UI" icon={<Person />} />
            <Tab label="Attacker View" icon={<Warning />} />
            <Tab label="Encryption Demo" icon={<Lock />} />
          </Tabs>
        </Paper>

        {/* Tab Content */}
        {currentTab === 0 && (
          <ProtocolFlow
            activePhase={activePhase}
            messages={messages}
            sessionKeys={sessionKeys}
          />
        )}

        {currentTab === 1 && (
          <MessageLog messages={messages} />
        )}

        {currentTab === 2 && (
          <MobileView
            credentials={credentials}
            authenticated={authenticated}
            sessionKey={sessionKeys?.user}
          />
        )}

        {currentTab === 3 && (
          <AttackerView messages={messages} />
        )}

        {currentTab === 4 && (
          <EncryptionDemo sessionKey={sessionKeys?.user} />
        )}

        {/* Control Panel */}
        <Paper elevation={3} sx={{ p: 3, mt: 3 }}>
          <Typography variant="h6" gutterBottom>
            Protocol Execution Controls
          </Typography>
          
          <Grid container spacing={2}>
            {/* Phase 0 */}
            <Grid item xs={12} md={6} lg={2.4}>
              <Card sx={{ height: '100%' }}>
                <CardContent>
                  <Box display="flex" alignItems="center" mb={2}>
                    <Security color="primary" sx={{ mr: 1 }} />
                    <Typography variant="subtitle2">Phase 0</Typography>
                  </Box>
                  <Typography variant="body2" color="text.secondary" mb={2}>
                    Initialize ECC system and server keys
                  </Typography>
                  <Button
                    fullWidth
                    variant="contained"
                    onClick={handleInitSystem}
                    disabled={systemInitialized || loading}
                    startIcon={systemInitialized ? <Verified /> : <LockOpen />}
                  >
                    {systemInitialized ? 'Initialized' : 'Initialize'}
                  </Button>
                </CardContent>
              </Card>
            </Grid>

            {/* Phase 1 */}
            <Grid item xs={12} md={6} lg={2.4}>
              <Card sx={{ height: '100%' }}>
                <CardContent>
                  <Box display="flex" alignItems="center" mb={2}>
                    <Sensors color="primary" sx={{ mr: 1 }} />
                    <Typography variant="subtitle2">Phase 1</Typography>
                  </Box>
                  <Typography variant="body2" color="text.secondary" mb={2}>
                    Register medical sensor (ECG)
                  </Typography>
                  <Button
                    fullWidth
                    variant="contained"
                    onClick={handleRegisterSensor}
                    disabled={!systemInitialized || sensorRegistered || loading}
                    startIcon={sensorRegistered ? <Verified /> : <Sensors />}
                  >
                    {sensorRegistered ? 'Registered' : 'Register Sensor'}
                  </Button>
                </CardContent>
              </Card>
            </Grid>

            {/* Phase 2 */}
            <Grid item xs={12} md={6} lg={2.4}>
              <Card sx={{ height: '100%' }}>
                <CardContent>
                  <Box display="flex" alignItems="center" mb={2}>
                    <Person color="primary" sx={{ mr: 1 }} />
                    <Typography variant="subtitle2">Phase 2</Typography>
                  </Box>
                  <Typography variant="body2" color="text.secondary" mb={2}>
                    Register user with 3-factor auth
                  </Typography>
                  <Button
                    fullWidth
                    variant="contained"
                    onClick={handleRegisterUser}
                    disabled={!sensorRegistered || userRegistered || loading}
                    startIcon={userRegistered ? <Verified /> : <Person />}
                  >
                    {userRegistered ? 'Registered' : 'Register User'}
                  </Button>
                </CardContent>
              </Card>
            </Grid>

            {/* Phase 3 */}
            <Grid item xs={12} md={6} lg={2.4}>
              <Card sx={{ height: '100%' }}>
                <CardContent>
                  <Box display="flex" alignItems="center" mb={2}>
                    <Lock color="primary" sx={{ mr: 1 }} />
                    <Typography variant="subtitle2">Phase 3</Typography>
                  </Box>
                  <Typography variant="body2" color="text.secondary" mb={2}>
                    Execute authentication protocol
                  </Typography>
                  <Button
                    fullWidth
                    variant="contained"
                    onClick={handleAuthenticate}
                    disabled={!userRegistered || authenticated || loading}
                    startIcon={authenticated ? <Verified /> : <Lock />}
                  >
                    {authenticated ? 'Authenticated' : 'Authenticate'}
                  </Button>
                </CardContent>
              </Card>
            </Grid>

            {/* Session Status */}
            <Grid item xs={12} md={6} lg={2.4}>
              <Card sx={{ height: '100%', bgcolor: authenticated ? '#e8f5e9' : '#fff' }}>
                <CardContent>
                  <Box display="flex" alignItems="center" mb={2}>
                    <Security color={authenticated ? 'success' : 'disabled'} sx={{ mr: 1 }} />
                    <Typography variant="subtitle2">Session Status</Typography>
                  </Box>
                  <Typography variant="body2" color="text.secondary" mb={2}>
                    {authenticated ? 'Secure channel established' : 'No active session'}
                  </Typography>
                  <Chip
                    label={authenticated ? 'SECURE' : 'NOT ACTIVE'}
                    color={authenticated ? 'success' : 'default'}
                    icon={authenticated ? <Verified /> : <Warning />}
                    sx={{ width: '100%' }}
                  />
                </CardContent>
              </Card>
            </Grid>
          </Grid>
        </Paper>

        {/* Session Keys Display */}
        {sessionKeys && (
          <Paper elevation={3} sx={{ p: 3, mt: 3, bgcolor: '#e8f5e9' }}>
            <Typography variant="h6" gutterBottom>
              <Verified color="success" sx={{ mr: 1, verticalAlign: 'middle' }} />
              Session Key Agreement Successful
            </Typography>
            
            <Grid container spacing={2} mt={1}>
              <Grid item xs={12} md={6}>
                <Typography variant="subtitle2" color="text.secondary">
                  User Session Key:
                </Typography>
                <Typography variant="body2" sx={{ fontFamily: 'monospace', wordBreak: 'break-all' }}>
                  {sessionKeys.user.substring(0, 64)}...
                </Typography>
              </Grid>
              <Grid item xs={12} md={6}>
                <Typography variant="subtitle2" color="text.secondary">
                  Sensor Session Key:
                </Typography>
                <Typography variant="body2" sx={{ fontFamily: 'monospace', wordBreak: 'break-all' }}>
                  {sessionKeys.sensor.substring(0, 64)}...
                </Typography>
              </Grid>
              <Grid item xs={12}>
                <Alert severity="success">
                  ✓ Keys Match: {sessionKeys.match ? 'YES' : 'NO'} | 
                  Forward Secrecy: ENABLED | 
                  Encryption: AES-256 Equivalent
                </Alert>
              </Grid>
            </Grid>
          </Paper>
        )}
      </Container>
    </Box>
  );
}

export default App;
