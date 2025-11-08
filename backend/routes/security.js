const express = require('express');
const crypto = require('crypto');
const router = express.Router();

router.post('/password-strength', (req, res) => {
  try {
    const { password } = req.body;

    if (!password) {
      return res.status(400).json({ error: 'Password is required' });
    }

    const analysis = analyzePasswordStrength(password);
    res.json(analysis);
  } catch (error) {
    res.status(500).json({ error: 'Analysis failed', details: error.message });
  }
});

function analyzePasswordStrength(password) {
  let score = 0;
  const feedback = [];
  const checks = {
    length: false,
    uppercase: false,
    lowercase: false,
    numbers: false,
    special: false,
    common: true
  };

  if (password.length >= 8) {
    score += 20;
    checks.length = true;
  } else {
    feedback.push('Password should be at least 8 characters long');
  }

  if (password.length >= 12) score += 10;
  if (password.length >= 16) score += 10;

  if (/[A-Z]/.test(password)) {
    score += 15;
    checks.uppercase = true;
  } else {
    feedback.push('Add uppercase letters');
  }

  if (/[a-z]/.test(password)) {
    score += 15;
    checks.lowercase = true;
  } else {
    feedback.push('Add lowercase letters');
  }

  if (/[0-9]/.test(password)) {
    score += 15;
    checks.numbers = true;
  } else {
    feedback.push('Add numbers');
  }

  if (/[^A-Za-z0-9]/.test(password)) {
    score += 15;
    checks.special = true;
  } else {
    feedback.push('Add special characters (!@#$%^&*)');
  }

  const commonPasswords = ['password', '123456', 'qwerty', 'admin', 'letmein', 'welcome'];
  if (commonPasswords.some(common => password.toLowerCase().includes(common))) {
    score -= 30;
    checks.common = false;
    feedback.push('Avoid common passwords');
  }

  const entropy = calculateEntropy(password);
  score = Math.min(100, Math.max(0, score));

  let strength = 'Very Weak';
  let color = '#ef4444';
  
  if (score >= 80) {
    strength = 'Very Strong';
    color = '#10b981';
  } else if (score >= 60) {
    strength = 'Strong';
    color = '#3b82f6';
  } else if (score >= 40) {
    strength = 'Medium';
    color = '#f59e0b';
  } else if (score >= 20) {
    strength = 'Weak';
    color = '#fb923c';
  }

  return {
    score,
    strength,
    color,
    entropy: entropy.toFixed(2),
    checks,
    feedback,
    estimatedCrackTime: estimateCrackTime(entropy)
  };
}

function calculateEntropy(password) {
  let charsetSize = 0;
  if (/[a-z]/.test(password)) charsetSize += 26;
  if (/[A-Z]/.test(password)) charsetSize += 26;
  if (/[0-9]/.test(password)) charsetSize += 10;
  if (/[^A-Za-z0-9]/.test(password)) charsetSize += 32;
  
  return password.length * Math.log2(charsetSize);
}

function estimateCrackTime(entropy) {
  const guessesPerSecond = 1e9;
  const totalGuesses = Math.pow(2, entropy);
  const seconds = totalGuesses / (2 * guessesPerSecond);

  if (seconds < 60) return 'Less than a minute';
  if (seconds < 3600) return `${Math.floor(seconds / 60)} minutes`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} hours`;
  if (seconds < 31536000) return `${Math.floor(seconds / 86400)} days`;
  if (seconds < 31536000 * 100) return `${Math.floor(seconds / 31536000)} years`;
  return 'Centuries';
}

router.post('/hash', (req, res) => {
  try {
    const { text, algorithm = 'sha256' } = req.body;

    if (!text) {
      return res.status(400).json({ error: 'Text is required' });
    }

    const validAlgorithms = ['md5', 'sha1', 'sha256', 'sha512'];
    if (!validAlgorithms.includes(algorithm)) {
      return res.status(400).json({ error: 'Invalid algorithm' });
    }

    const hash = crypto.createHash(algorithm).update(text).digest('hex');

    res.json({
      algorithm,
      hash,
      length: hash.length,
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    res.status(500).json({ error: 'Hashing failed', details: error.message });
  }
});

router.get('/generate-token', (req, res) => {
  try {
    const { length = 32 } = req.query;
    const token = crypto.randomBytes(parseInt(length)).toString('hex');

    res.json({
      token,
      length: token.length,
      bytes: parseInt(length),
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    res.status(500).json({ error: 'Token generation failed', details: error.message });
  }
});

module.exports = router;
