import React from 'react';
import {
  Paper,
  Box,
  Typography,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Chip,
  Accordion,
  AccordionSummary,
  AccordionDetails
} from '@mui/material';
import { ExpandMore, Lock, LockOpen } from '@mui/icons-material';

function MessageLog({ messages }) {
  const formatTimestamp = (timestamp) => {
    const date = new Date(timestamp * 1000);
    return date.toLocaleTimeString();
  };

  const formatData = (data) => {
    const formatted = {};
    for (const [key, value] of Object.entries(data)) {
      if (key === 'message') continue;
      if (typeof value === 'object' && value !== null && 'x' in value && 'y' in value) {
        formatted[key] = `(${value.x}, ${value.y})`;
      } else if (typeof value === 'string' && value.length > 50) {
        formatted[key] = value.substring(0, 50) + '...';
      } else {
        formatted[key] = String(value);
      }
    }
    return formatted;
  };

  return (
    <Paper elevation={2} sx={{ p: 3 }}>
      <Typography variant="h5" gutterBottom>
        Protocol Message Log
      </Typography>
      <Typography variant="body2" color="text.secondary" gutterBottom>
        Real-time view of all messages exchanged during protocol execution
      </Typography>

      {messages.length === 0 ? (
        <Box sx={{ textAlign: 'center', py: 4 }}>
          <Typography variant="body1" color="text.secondary">
            No messages logged yet. Start executing the protocol to see messages.
          </Typography>
        </Box>
      ) : (
        <Box sx={{ mt: 2 }}>
          {messages.map((msg, idx) => (
            <Accordion key={idx}>
              <AccordionSummary expandIcon={<ExpandMore />}>
                <Box display="flex" alignItems="center" width="100%" justifyContent="space-between">
                  <Box display="flex" alignItems="center">
                    {msg.encrypted ? <Lock fontSize="small" color="warning" sx={{ mr: 1 }} /> : <LockOpen fontSize="small" color="success" sx={{ mr: 1 }} />}
                    <Typography sx={{ mr: 2 }}>
                      <strong>{msg.sender}</strong> → <strong>{msg.receiver}</strong>
                    </Typography>
                  </Box>
                  <Box>
                    <Chip label={msg.phase} size="small" color="primary" sx={{ mr: 1 }} />
                    <Chip label={msg.step} size="small" color="secondary" sx={{ mr: 1 }} />
                    <Chip label={formatTimestamp(msg.timestamp)} size="small" variant="outlined" />
                  </Box>
                </Box>
              </AccordionSummary>
              <AccordionDetails>
                <Box>
                  <Typography variant="body2" sx={{ mb: 2 }}>
                    {msg.data.message || 'Message details'}
                  </Typography>
                  
                  <TableContainer>
                    <Table size="small">
                      <TableHead>
                        <TableRow>
                          <TableCell><strong>Field</strong></TableCell>
                          <TableCell><strong>Value</strong></TableCell>
                        </TableRow>
                      </TableHead>
                      <TableBody>
                        {Object.entries(formatData(msg.data)).map(([key, value]) => (
                          <TableRow key={key}>
                            <TableCell sx={{ fontWeight: 'bold' }}>{key}</TableCell>
                            <TableCell sx={{ fontFamily: 'monospace', fontSize: '0.85rem' }}>
                              {value}
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </TableContainer>
                  
                  {msg.encrypted && (
                    <Box sx={{ mt: 2, p: 1, bgcolor: '#fff3e0', borderRadius: 1 }}>
                      <Typography variant="caption" color="warning.main">
                        🔒 This message is encrypted using ECC-based cryptography. 
                        Only entities with the correct private keys can decrypt it.
                      </Typography>
                    </Box>
                  )}
                </Box>
              </AccordionDetails>
            </Accordion>
          ))}
        </Box>
      )}
    </Paper>
  );
}

export default MessageLog;
