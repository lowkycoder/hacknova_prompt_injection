/**
 * SentinelGuard AI - Layer 5 Cryptographic Storage Pipeline
 * Module: encryption.js
 * Standard: AES-256-GCM with unique 96-bit IV and 128-bit Authentication Tag per record
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

// Algorithm and Cipher Parameter Constants
const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH = 12; // 96 bits standard for AES-GCM
const AUTH_TAG_LENGTH = 16; // 128 bits authentication tag
const DEFAULT_LOG_PATH = path.join(__dirname, 'secure_audit_vault.json');

/**
 * Derives a deterministic 256-bit (32-byte) key using SHA-256 from environment secret
 * @returns {Buffer} 32-byte cryptographic key
 */
const getMasterKey = () => {
  try {
    const secret = process.env.ENCRYPTION_SECRET_KEY || 'SentinelGuard-EAI26-Sovereign-Key-Default-Vault-32B!';
    return crypto.createHash('sha256').update(secret).digest();
  } catch (error) {
    console.error('[CRYPTO ERROR] Failed to derive master key:', error.message);
    throw new Error('Cryptographic Key Derivation Failed');
  }
};

/**
 * Encrypts a plaintext string using AES-256-GCM with a unique IV and authentication tag
 * @param {string} plaintext - Plaintext data to encrypt
 * @param {string|Buffer} [additionalData=null] - Optional Additional Authenticated Data (AAD)
 * @returns {{ ciphertext: string, iv: string, authTag: string }} Hex-encoded encryption tuple
 */
const encryptData = (plaintext, additionalData = null) => {
  try {
    if (plaintext === null || plaintext === undefined) {
      throw new Error('Plaintext payload cannot be null or undefined');
    }

    const key = getMasterKey();
    // Generate a unique cryptographically secure 12-byte IV for every encryption call
    const iv = crypto.randomBytes(IV_LENGTH);
    const cipher = crypto.createCipheriv(ALGORITHM, key, iv);

    if (additionalData) {
      const aadBuffer = Buffer.isBuffer(additionalData)
        ? additionalData
        : Buffer.from(String(additionalData), 'utf8');
      cipher.setAAD(aadBuffer);
    }

    const inputBuffer = Buffer.isBuffer(plaintext)
      ? plaintext
      : Buffer.from(String(plaintext), 'utf8');

    const encrypted = Buffer.concat([cipher.update(inputBuffer), cipher.final()]);
    const authTag = cipher.getAuthTag();

    return {
      ciphertext: encrypted.toString('hex'),
      iv: iv.toString('hex'),
      authTag: authTag.toString('hex')
    };
  } catch (error) {
    console.error('[CRYPTO ERROR] Encryption failed:', error.message);
    throw new Error(`Encryption Failed: ${error.message}`);
  }
};

/**
 * Decrypts an AES-256-GCM ciphertext payload and validates its 16-byte authentication tag
 * @param {{ ciphertext: string, iv: string, authTag: string }} payload - Hex-encoded encryption tuple
 * @param {string|Buffer} [additionalData=null] - Optional Additional Authenticated Data (AAD)
 * @returns {string} Decrypted UTF-8 plaintext string
 */
const decryptData = (payload, additionalData = null) => {
  try {
    if (!payload || !payload.ciphertext || !payload.iv || !payload.authTag) {
      throw new Error('Invalid payload: Missing ciphertext, iv, or authTag');
    }

    const key = getMasterKey();
    const iv = Buffer.from(payload.iv, 'hex');
    const authTag = Buffer.from(payload.authTag, 'hex');
    const ciphertext = Buffer.from(payload.ciphertext, 'hex');

    if (iv.length !== IV_LENGTH) {
      throw new Error(`Invalid IV length: Expected ${IV_LENGTH} bytes, got ${iv.length}`);
    }

    if (authTag.length !== AUTH_TAG_LENGTH) {
      throw new Error(`Invalid Auth Tag length: Expected ${AUTH_TAG_LENGTH} bytes, got ${authTag.length}`);
    }

    const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
    decipher.setAuthTag(authTag);

    if (additionalData) {
      const aadBuffer = Buffer.isBuffer(additionalData)
        ? additionalData
        : Buffer.from(String(additionalData), 'utf8');
      decipher.setAAD(aadBuffer);
    }

    const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return decrypted.toString('utf8');
  } catch (error) {
    console.error('[CRYPTO ERROR] Decryption / Authentication verification failed:', error.message);
    throw new Error(`Decryption Failed: ${error.message}`);
  }
};

/**
 * Encrypts and writes a secure transaction log entry to an atomic JSON audit vault
 * @param {Object} logData - Transaction payload
 * @param {string} logData.prompt - Inbound prompt to encrypt
 * @param {string} [logData.response] - Outbound response to encrypt
 * @param {string} [logData.event] - Audit event type
 * @param {string} [logData.status] - Transaction outcome status
 * @param {string} [logData.ip] - Source IP address
 * @param {number|string} [logData.layer] - Gateway layer responsible
 * @param {Object} [logData.metadata] - Non-sensitive audit metadata
 * @param {string} [logFilePath=DEFAULT_LOG_PATH] - Path to audit JSON file
 * @returns {{ success: boolean, entryId: string, timestamp: string }} Write receipt
 */
const writeSecureAuditLog = (logData, logFilePath = DEFAULT_LOG_PATH) => {
  try {
    const {
      prompt,
      response = null,
      event = 'INSPECTION_EVENT',
      status = 'PROCESSED',
      ip = '127.0.0.1',
      layer = 'GATEWAY',
      metadata = {}
    } = logData;

    const timestamp = new Date().toISOString();
    const aad = `${timestamp}:${ip}`;

    // Encrypt prompt and response with isolated, fresh 12-byte IVs
    const encryptedPrompt = prompt ? encryptData(prompt, aad) : null;
    const encryptedResponse = response ? encryptData(response, aad) : null;

    const vaultEntry = {
      id: crypto.randomUUID(),
      timestamp,
      ip,
      event,
      status,
      layer,
      encryptedPayload: {
        prompt: encryptedPrompt,
        response: encryptedResponse
      },
      metadata
    };

    // Ensure directory exists
    const dir = path.dirname(logFilePath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }

    // Atomic read-modify-write pattern
    let existingLogs = [];
    if (fs.existsSync(logFilePath)) {
      try {
        const fileContent = fs.readFileSync(logFilePath, 'utf8').trim();
        if (fileContent) {
          const parsed = JSON.parse(fileContent);
          if (Array.isArray(parsed)) {
            existingLogs = parsed;
          }
        }
      } catch (parseError) {
        console.warn(`[AUDIT VAULT WARNING] Log file parse failed. Creating new stream: ${parseError.message}`);
        existingLogs = [];
      }
    }

    existingLogs.push(vaultEntry);

    // Atomic write using temporary file to prevent corruption
    const tempFilePath = `${logFilePath}.tmp.${crypto.randomBytes(4).toString('hex')}`;
    fs.writeFileSync(tempFilePath, JSON.stringify(existingLogs, null, 2), 'utf8');
    fs.renameSync(tempFilePath, logFilePath);

    return {
      success: true,
      entryId: vaultEntry.id,
      timestamp: vaultEntry.timestamp
    };
  } catch (error) {
    console.error('[AUDIT VAULT ERROR] Failed to record secure audit log:', error.message);
    throw new Error(`Audit Log Write Failed: ${error.message}`);
  }
};

/**
 * Reads, verifies, and decrypts records stored in the secure audit vault
 * @param {string} [logFilePath=DEFAULT_LOG_PATH] - Path to audit JSON file
 * @returns {Array<Object>} Array of decrypted audit records
 */
const readDecryptedAuditLogs = (logFilePath = DEFAULT_LOG_PATH) => {
  try {
    if (!fs.existsSync(logFilePath)) {
      return [];
    }

    const fileContent = fs.readFileSync(logFilePath, 'utf8').trim();
    if (!fileContent) {
      return [];
    }

    const rawLogs = JSON.parse(fileContent);
    if (!Array.isArray(rawLogs)) {
      return [];
    }

    return rawLogs.map((entry) => {
      let decryptedPrompt = null;
      let decryptedResponse = null;
      const aad = `${entry.timestamp}:${entry.ip}`;

      if (entry.encryptedPayload?.prompt) {
        try {
          decryptedPrompt = decryptData(entry.encryptedPayload.prompt, aad);
        } catch (decryptErr) {
          decryptedPrompt = `[DECRYPTION_AUTH_FAILED: ${decryptErr.message}]`;
        }
      }

      if (entry.encryptedPayload?.response) {
        try {
          decryptedResponse = decryptData(entry.encryptedPayload.response, aad);
        } catch (decryptErr) {
          decryptedResponse = `[DECRYPTION_AUTH_FAILED: ${decryptErr.message}]`;
        }
      }

      return {
        id: entry.id,
        timestamp: entry.timestamp,
        ip: entry.ip,
        event: entry.event,
        status: entry.status,
        layer: entry.layer,
        decryptedPrompt,
        decryptedResponse,
        metadata: entry.metadata
      };
    });
  } catch (error) {
    console.error('[AUDIT VAULT ERROR] Failed to read decrypted audit logs:', error.message);
    throw new Error(`Audit Log Read Failed: ${error.message}`);
  }
};

module.exports = {
  encryptData,
  decryptData,
  writeSecureAuditLog,
  readDecryptedAuditLogs,
  ALGORITHM,
  IV_LENGTH,
  AUTH_TAG_LENGTH
};
