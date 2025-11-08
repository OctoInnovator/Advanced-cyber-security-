const express = require('express');
const crypto = require('crypto');
const router = express.Router();

const ALGORITHM = 'aes-256-gcm';
const KEY_LENGTH = 32;
const IV_LENGTH = 16;
const SALT_LENGTH = 64;
const TAG_LENGTH = 16;

router.post('/encrypt', (req, res) => {
  try {
    const { text, password } = req.body;

    if (!text || !password) {
      return res.status(400).json({ error: 'Text and password are required' });
    }

    const salt = crypto.randomBytes(SALT_LENGTH);
    const key = crypto.pbkdf2Sync(password, salt, 100000, KEY_LENGTH, 'sha512');
    const iv = crypto.randomBytes(IV_LENGTH);

    const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
    
    let encrypted = cipher.update(text, 'utf8', 'hex');
    encrypted += cipher.final('hex');
    
    const authTag = cipher.getAuthTag();

    const result = Buffer.concat([
      salt,
      iv,
      authTag,
      Buffer.from(encrypted, 'hex')
    ]).toString('base64');

    res.json({
      encrypted: result,
      algorithm: ALGORITHM,
      keyDerivation: 'PBKDF2',
      iterations: 100000,
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    res.status(500).json({ error: 'Encryption failed', details: error.message });
  }
});

router.post('/decrypt', (req, res) => {
  try {
    const { encrypted, password } = req.body;

    if (!encrypted || !password) {
      return res.status(400).json({ error: 'Encrypted text and password are required' });
    }

    const data = Buffer.from(encrypted, 'base64');

    const salt = data.subarray(0, SALT_LENGTH);
    const iv = data.subarray(SALT_LENGTH, SALT_LENGTH + IV_LENGTH);
    const authTag = data.subarray(SALT_LENGTH + IV_LENGTH, SALT_LENGTH + IV_LENGTH + TAG_LENGTH);
    const encryptedText = data.subarray(SALT_LENGTH + IV_LENGTH + TAG_LENGTH);

    const key = crypto.pbkdf2Sync(password, salt, 100000, KEY_LENGTH, 'sha512');

    const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
    decipher.setAuthTag(authTag);

    let decrypted = decipher.update(encryptedText, undefined, 'utf8');
    decrypted += decipher.final('utf8');

    res.json({
      decrypted,
      algorithm: ALGORITHM,
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    res.status(500).json({ 
      error: 'Decryption failed', 
      details: 'Invalid password or corrupted data' 
    });
  }
});

router.post('/generate-keypair', (req, res) => {
  try {
    const { modulusLength = 2048 } = req.body;

    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
      modulusLength: parseInt(modulusLength),
      publicKeyEncoding: {
        type: 'spki',
        format: 'pem'
      },
      privateKeyEncoding: {
        type: 'pkcs8',
        format: 'pem'
      }
    });

    res.json({
      publicKey,
      privateKey,
      modulusLength: parseInt(modulusLength),
      algorithm: 'RSA',
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    res.status(500).json({ error: 'Key generation failed', details: error.message });
  }
});

router.post('/sign', (req, res) => {
  try {
    const { message, privateKey } = req.body;

    if (!message || !privateKey) {
      return res.status(400).json({ error: 'Message and private key are required' });
    }

    const sign = crypto.createSign('SHA256');
    sign.update(message);
    sign.end();

    const signature = sign.sign(privateKey, 'base64');

    res.json({
      signature,
      algorithm: 'RSA-SHA256',
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    res.status(500).json({ error: 'Signing failed', details: error.message });
  }
});

router.post('/verify', (req, res) => {
  try {
    const { message, signature, publicKey } = req.body;

    if (!message || !signature || !publicKey) {
      return res.status(400).json({ error: 'Message, signature, and public key are required' });
    }

    const verify = crypto.createVerify('SHA256');
    verify.update(message);
    verify.end();

    const isValid = verify.verify(publicKey, signature, 'base64');

    res.json({
      valid: isValid,
      algorithm: 'RSA-SHA256',
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    res.status(500).json({ error: 'Verification failed', details: error.message });
  }
});

module.exports = router;
