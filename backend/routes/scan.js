const express = require('express');
const { exec } = require('child_process');
const { promisify } = require('util');
const router = express.Router();

const execAsync = promisify(exec);

router.post('/port', async (req, res) => {
  try {
    const { target, ports = '1-1000' } = req.body;

    if (!target) {
      return res.status(400).json({ error: 'Target is required' });
    }

    const isValidTarget = /^(\d{1,3}\.){3}\d{1,3}$/.test(target) || 
                          /^[a-zA-Z0-9.-]+$/.test(target);

    if (!isValidTarget) {
      return res.status(400).json({ error: 'Invalid target format' });
    }

    const scanResults = await simulatePortScan(target, ports);

    res.json({
      target,
      scanType: 'port',
      results: scanResults,
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    res.status(500).json({ error: 'Scan failed', details: error.message });
  }
});

async function simulatePortScan(target, portRange) {
  const commonPorts = [
    { port: 21, service: 'FTP', status: 'closed', risk: 'medium' },
    { port: 22, service: 'SSH', status: 'open', risk: 'low' },
    { port: 23, service: 'Telnet', status: 'closed', risk: 'high' },
    { port: 80, service: 'HTTP', status: 'open', risk: 'low' },
    { port: 443, service: 'HTTPS', status: 'open', risk: 'low' },
    { port: 3306, service: 'MySQL', status: 'closed', risk: 'medium' },
    { port: 5432, service: 'PostgreSQL', status: 'closed', risk: 'medium' },
    { port: 8080, service: 'HTTP-Alt', status: 'open', risk: 'low' },
    { port: 27017, service: 'MongoDB', status: 'closed', risk: 'high' },
  ];

  const openPorts = commonPorts.filter(p => Math.random() > 0.6);
  
  return {
    openPorts: openPorts.length,
    closedPorts: commonPorts.length - openPorts.length,
    ports: openPorts,
    summary: {
      critical: openPorts.filter(p => p.risk === 'high').length,
      warning: openPorts.filter(p => p.risk === 'medium').length,
      info: openPorts.filter(p => p.risk === 'low').length
    }
  };
}

router.post('/vulnerability', async (req, res) => {
  try {
    const { target } = req.body;

    if (!target) {
      return res.status(400).json({ error: 'Target is required' });
    }

    const vulnerabilities = await simulateVulnerabilityScan(target);

    res.json({
      target,
      scanType: 'vulnerability',
      vulnerabilities,
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    res.status(500).json({ error: 'Vulnerability scan failed', details: error.message });
  }
});

async function simulateVulnerabilityScan(target) {
  const possibleVulnerabilities = [
    {
      id: 'CVE-2024-1234',
      severity: 'high',
      title: 'SQL Injection Vulnerability',
      description: 'Potential SQL injection in login form',
      cvss: 8.5,
      recommendation: 'Use parameterized queries and input validation'
    },
    {
      id: 'CVE-2024-5678',
      severity: 'critical',
      title: 'Remote Code Execution',
      description: 'Unpatched RCE vulnerability in web server',
      cvss: 9.8,
      recommendation: 'Update to latest version immediately'
    },
    {
      id: 'CVE-2024-9012',
      severity: 'medium',
      title: 'Cross-Site Scripting (XSS)',
      description: 'Reflected XSS in search parameter',
      cvss: 6.1,
      recommendation: 'Implement proper output encoding'
    },
    {
      id: 'CVE-2024-3456',
      severity: 'low',
      title: 'Information Disclosure',
      description: 'Server version exposed in headers',
      cvss: 3.7,
      recommendation: 'Remove server version from HTTP headers'
    },
    {
      id: 'CVE-2024-7890',
      severity: 'high',
      title: 'Insecure Deserialization',
      description: 'Unsafe deserialization of user input',
      cvss: 8.1,
      recommendation: 'Validate and sanitize serialized data'
    }
  ];

  const foundVulnerabilities = possibleVulnerabilities.filter(() => Math.random() > 0.5);

  return {
    total: foundVulnerabilities.length,
    critical: foundVulnerabilities.filter(v => v.severity === 'critical').length,
    high: foundVulnerabilities.filter(v => v.severity === 'high').length,
    medium: foundVulnerabilities.filter(v => v.severity === 'medium').length,
    low: foundVulnerabilities.filter(v => v.severity === 'low').length,
    items: foundVulnerabilities
  };
}

module.exports = router;
