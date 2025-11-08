const express = require('express');
const router = express.Router();

const threatDatabase = [
  { ip: '192.168.1.100', type: 'Port Scan', severity: 'medium', timestamp: new Date().toISOString() },
  { ip: '10.0.0.50', type: 'Brute Force', severity: 'high', timestamp: new Date().toISOString() },
  { ip: '172.16.0.25', type: 'SQL Injection', severity: 'critical', timestamp: new Date().toISOString() },
];

router.get('/live', (req, res) => {
  try {
    const recentThreats = generateLiveThreats();
    res.json({
      threats: recentThreats,
      total: recentThreats.length,
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    res.status(500).json({ error: 'Failed to fetch threats', details: error.message });
  }
});

router.get('/stats', (req, res) => {
  try {
    const stats = {
      total: threatDatabase.length + Math.floor(Math.random() * 100),
      critical: Math.floor(Math.random() * 10),
      high: Math.floor(Math.random() * 20),
      medium: Math.floor(Math.random() * 30),
      low: Math.floor(Math.random() * 40),
      blocked: Math.floor(Math.random() * 50),
      allowed: Math.floor(Math.random() * 30),
      last24Hours: {
        attacks: Math.floor(Math.random() * 200),
        blocked: Math.floor(Math.random() * 180),
        sources: Math.floor(Math.random() * 50)
      },
      topAttackTypes: [
        { type: 'Port Scan', count: Math.floor(Math.random() * 50) },
        { type: 'Brute Force', count: Math.floor(Math.random() * 40) },
        { type: 'SQL Injection', count: Math.floor(Math.random() * 30) },
        { type: 'XSS', count: Math.floor(Math.random() * 20) },
        { type: 'DDoS', count: Math.floor(Math.random() * 15) }
      ],
      timestamp: new Date().toISOString()
    };

    res.json(stats);
  } catch (error) {
    res.status(500).json({ error: 'Failed to fetch stats', details: error.message });
  }
});

router.post('/analyze-ip', async (req, res) => {
  try {
    const { ip } = req.body;

    if (!ip) {
      return res.status(400).json({ error: 'IP address is required' });
    }

    const isValidIP = /^(\d{1,3}\.){3}\d{1,3}$/.test(ip);
    if (!isValidIP) {
      return res.status(400).json({ error: 'Invalid IP address format' });
    }

    const analysis = analyzeIP(ip);
    res.json(analysis);
  } catch (error) {
    res.status(500).json({ error: 'IP analysis failed', details: error.message });
  }
});

function analyzeIP(ip) {
  const riskScore = Math.floor(Math.random() * 100);
  let riskLevel = 'low';
  let color = '#10b981';

  if (riskScore >= 70) {
    riskLevel = 'critical';
    color = '#ef4444';
  } else if (riskScore >= 50) {
    riskLevel = 'high';
    color = '#f59e0b';
  } else if (riskScore >= 30) {
    riskLevel = 'medium';
    color = '#3b82f6';
  }

  const isPrivate = /^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)/.test(ip);

  return {
    ip,
    riskScore,
    riskLevel,
    color,
    isPrivate,
    isTor: Math.random() > 0.9,
    isProxy: Math.random() > 0.8,
    isVPN: Math.random() > 0.7,
    country: ['US', 'CN', 'RU', 'DE', 'UK', 'FR', 'JP'][Math.floor(Math.random() * 7)],
    city: ['New York', 'Beijing', 'Moscow', 'Berlin', 'London', 'Paris', 'Tokyo'][Math.floor(Math.random() * 7)],
    isp: ['Cloudflare', 'AWS', 'Google Cloud', 'Azure', 'DigitalOcean'][Math.floor(Math.random() * 5)],
    threatHistory: {
      totalIncidents: Math.floor(Math.random() * 50),
      lastSeen: new Date(Date.now() - Math.random() * 86400000 * 30).toISOString(),
      attackTypes: ['Port Scan', 'Brute Force', 'SQL Injection'].filter(() => Math.random() > 0.5)
    },
    reputation: {
      blacklisted: riskScore > 70,
      spamScore: Math.floor(Math.random() * 100),
      malwareScore: Math.floor(Math.random() * 100)
    },
    timestamp: new Date().toISOString()
  };
}

function generateLiveThreats() {
  const threatTypes = [
    'Port Scan', 'Brute Force', 'SQL Injection', 'XSS Attack', 
    'DDoS Attempt', 'Malware Detection', 'Phishing', 'Data Exfiltration'
  ];
  
  const severities = ['low', 'medium', 'high', 'critical'];
  
  const threats = [];
  const count = Math.floor(Math.random() * 5) + 3;

  for (let i = 0; i < count; i++) {
    threats.push({
      id: Math.random().toString(36).substr(2, 9),
      ip: `${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`,
      type: threatTypes[Math.floor(Math.random() * threatTypes.length)],
      severity: severities[Math.floor(Math.random() * severities.length)],
      timestamp: new Date(Date.now() - Math.random() * 3600000).toISOString(),
      blocked: Math.random() > 0.3,
      details: 'Suspicious activity detected from this source'
    });
  }

  return threats.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));
}

setInterval(() => {
  const newThreat = generateLiveThreats()[0];
  threatDatabase.unshift(newThreat);
  if (threatDatabase.length > 100) {
    threatDatabase.pop();
  }
}, 10000);

module.exports = router;
