import React from 'react';
import {
  Paper,
  Box,
  Typography,
  Card,
  CardContent,
  TextField,
  Button,
  Alert,
  Divider,
  List,
  ListItem,
  ListItemIcon,
  ListItemText,
  Avatar,
  Chip
} from '@mui/material';
import {
  Fingerprint,
  Lock,
  Person,
  Sensors,
  CheckCircle,
  FavoriteTwoTone,
  WaterDrop
} from '@mui/icons-material';

function MobileView({ credentials, authenticated, sessionKey }) {
  // Simulate mobile phone UI
  return (
    <Paper elevation={2} sx={{ p: 3 }}>
      <Typography variant="h5" gutterBottom>
        Mobile Application UI (Patient View)
      </Typography>
      <Typography variant="body2" color="text.secondary" gutterBottom>
        This is what the patient sees on their mobile device
      </Typography>

      <Box sx={{ display: 'flex', justifyContent: 'center', mt: 3 }}>
        {/* Phone Mockup */}
        <Box
          sx={{
            width: 360,
            height: 640,
            border: '8px solid #333',
            borderRadius: 6,
            bgcolor: '#fff',
            boxShadow: '0 10px 40px rgba(0,0,0,0.3)',
            overflow: 'hidden',
            display: 'flex',
            flexDirection: 'column'
          }}
        >
          {/* Status Bar */}
          <Box sx={{ bgcolor: '#1976d2', color: 'white', p: 1, textAlign: 'center' }}>
            <Typography variant="caption">12:34 PM</Typography>
            <Typography variant="h6">Health Monitor</Typography>
          </Box>

          {/* Content */}
          <Box sx={{ flex: 1, overflow: 'auto', p: 2 }}>
            {/* User Profile */}
            <Card sx={{ mb: 2 }}>
              <CardContent>
                <Box display="flex" alignItems="center" mb={2}>
                  <Avatar sx={{ bgcolor: 'primary.main', mr: 2, width: 56, height: 56 }}>
                    <Person />
                  </Avatar>
                  <Box>
                    <Typography variant="h6">John Doe</Typography>
                    <Typography variant="caption" color="text.secondary">
                      Patient ID: {credentials.userId}
                    </Typography>
                  </Box>
                </Box>
                
                <Chip
                  label={authenticated ? 'Authenticated' : 'Not Authenticated'}
                  color={authenticated ? 'success' : 'default'}
                  icon={authenticated ? <CheckCircle /> : <Lock />}
                  sx={{ width: '100%' }}
                />
              </CardContent>
            </Card>

            {/* Authentication Form (when not authenticated) */}
            {!authenticated && (
              <Card sx={{ mb: 2 }}>
                <CardContent>
                  <Typography variant="subtitle1" gutterBottom>
                    Login to Access Sensors
                  </Typography>
                  
                  <TextField
                    fullWidth
                    label="Password"
                    type="password"
                    value="••••••••••••"
                    disabled
                    size="small"
                    sx={{ mb: 2 }}
                    InputProps={{
                      startAdornment: <Lock sx={{ mr: 1, fontSize: 20 }} />
                    }}
                  />
                  
                  <Button
                    fullWidth
                    variant="outlined"
                    startIcon={<Fingerprint />}
                    sx={{ mb: 2 }}
                  >
                    Scan Fingerprint
                  </Button>
                  
                  <Alert severity="info" icon={<Sensors />}>
                    Smart device authentication in progress...
                  </Alert>
                </CardContent>
              </Card>
            )}

            {/* Connected Sensors (when authenticated) */}
            {authenticated && (
              <>
                <Card sx={{ mb: 2, bgcolor: '#e8f5e9' }}>
                  <CardContent>
                    <Typography variant="subtitle1" gutterBottom>
                      <CheckCircle color="success" sx={{ verticalAlign: 'middle', mr: 1 }} />
                      Secure Connection Established
                    </Typography>
                    
                    <Typography variant="caption" sx={{ fontFamily: 'monospace', display: 'block', wordBreak: 'break-all' }}>
                      Session Key: {sessionKey?.substring(0, 32)}...
                    </Typography>
                  </CardContent>
                </Card>

                <Card>
                  <CardContent>
                    <Typography variant="subtitle1" gutterBottom>
                      Connected Sensors
                    </Typography>
                    
                    <List>
                      <ListItem>
                        <ListItemIcon>
                          <Avatar sx={{ bgcolor: 'error.main' }}>
                            <FavoriteTwoTone />
                          </Avatar>
                        </ListItemIcon>
                        <ListItemText
                          primary="ECG Monitor"
                          secondary={
                            <>
                              <Typography variant="caption" display="block">
                                Status: Active
                              </Typography>
                              <Typography variant="caption" display="block">
                                Heart Rate: 72 BPM
                              </Typography>
                            </>
                          }
                        />
                        <Chip label="LIVE" color="success" size="small" />
                      </ListItem>
                      
                      <Divider />
                      
                      <ListItem>
                        <ListItemIcon>
                          <Avatar sx={{ bgcolor: 'info.main' }}>
                            <WaterDrop />
                          </Avatar>
                        </ListItemIcon>
                        <ListItemText
                          primary="Blood Pressure"
                          secondary={
                            <>
                              <Typography variant="caption" display="block">
                                Status: Active
                              </Typography>
                              <Typography variant="caption" display="block">
                                BP: 120/80 mmHg
                              </Typography>
                            </>
                          }
                        />
                        <Chip label="LIVE" color="success" size="small" />
                      </ListItem>
                    </List>
                  </CardContent>
                </Card>

                <Alert severity="success" sx={{ mt: 2 }}>
                  🔒 All data is encrypted end-to-end using your session key
                </Alert>
              </>
            )}
          </Box>

          {/* Bottom Navigation */}
          <Box sx={{ borderTop: '1px solid #ddd', p: 1, display: 'flex', justifyContent: 'space-around' }}>
            <Button size="small">Home</Button>
            <Button size="small">Sensors</Button>
            <Button size="small">History</Button>
            <Button size="small">Settings</Button>
          </Box>
        </Box>
      </Box>

      {/* Three-Factor Authentication Explanation */}
      <Box sx={{ mt: 4, p: 3, bgcolor: '#f5f5f5', borderRadius: 2 }}>
        <Typography variant="h6" gutterBottom>
          🔐 Three-Factor Authentication
        </Typography>
        <List>
          <ListItem>
            <ListItemIcon>
              <Lock color="primary" />
            </ListItemIcon>
            <ListItemText
              primary="Factor 1: Password (Knowledge)"
              secondary="Something you know - User enters password"
            />
          </ListItem>
          <ListItem>
            <ListItemIcon>
              <Fingerprint color="primary" />
            </ListItemIcon>
            <ListItemText
              primary="Factor 2: Biometric (Inherence)"
              secondary="Something you are - Fingerprint scan"
            />
          </ListItem>
          <ListItem>
            <ListItemIcon>
              <Person color="primary" />
            </ListItemIcon>
            <ListItemText
              primary="Factor 3: Smart Device (Possession)"
              secondary="Something you have - Mobile device with stored keys"
            />
          </ListItem>
        </List>
      </Box>
    </Paper>
  );
}

export default MobileView;
