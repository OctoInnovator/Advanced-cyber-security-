const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const WebSocket = require('ws');
const http = require('http');
const authRoutes = require('./routes/auth');
const securityRoutes = require('./routes/security');
const scanRoutes = require('./routes/scan');
const encryptionRoutes = require('./routes/encryption');
const threatRoutes = require('./routes/threat');

const app = express();
const server = http.createServer(app);
const wss = new WebSocket.Server({ server });

app.use(helmet());
app.use(cors());
app.use(express.json());

app.use('/api/auth', authRoutes);
app.use('/api/security', securityRoutes);
app.use('/api/scan', scanRoutes);
app.use('/api/encryption', encryptionRoutes);
app.use('/api/threat', threatRoutes);

const clients = new Set();

wss.on('connection', (ws) => {
  console.log('New WebSocket client connected');
  clients.add(ws);

  ws.on('close', () => {
    clients.delete(ws);
    console.log('Client disconnected');
  });

  ws.send(JSON.stringify({
    type: 'connection',
    message: 'Connected to CyberShield Security Platform',
    timestamp: new Date().toISOString()
  }));
});

function broadcastThreat(threat) {
  const message = JSON.stringify({
    type: 'threat',
    data: threat,
    timestamp: new Date().toISOString()
  });

  clients.forEach(client => {
    if (client.readyState === WebSocket.OPEN) {
      client.send(message);
    }
  });
}

app.locals.broadcastThreat = broadcastThreat;

app.get('/api/health', (req, res) => {
  res.json({
    status: 'healthy',
    service: 'CyberShield Backend',
    timestamp: new Date().toISOString(),
    websocketClients: clients.size
  });
});

const PORT = process.env.PORT || 3001;
server.listen(PORT, () => {
  console.log(`🛡️  CyberShield Backend running on port ${PORT}`);
  console.log(`🔌 WebSocket server ready`);
});

module.exports = { app, broadcastThreat };
