'use strict';
/*
 * TEST-ONLY key material. This seed exists so tests are reproducible and is
 * never used for a real customer. The production private key lives only on the
 * vendor machine (encrypted) and is not in this repository.
 */
const crypto = require('crypto');
const { canonicalPayload } = require('../lib/canonical');
const { encodeKey } = require('../lib/key');

// sha256('miftah test seed, not for production') — 32 bytes, deterministic, test only
const TEST_SEED = crypto.createHash('sha256').update('miftah test seed, not for production').digest();

function testKeypair() {
  const privateKey = crypto.createPrivateKey({
    key: Buffer.concat([
      // PKCS#8 prefix for Ed25519 + raw seed
      Buffer.from('302e020100300506032b657004220420', 'hex'),
      TEST_SEED,
    ]),
    format: 'der',
    type: 'pkcs8',
  });
  const publicKey = crypto.createPublicKey(privateKey);
  return {
    privateKey,
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }),
  };
}

function signPayload(payload, privateKey) {
  const payloadString = canonicalPayload(payload);
  const signature = crypto.sign(null, Buffer.from(payloadString, 'utf8'), privateKey);
  return { key: encodeKey(payloadString, signature), payloadString };
}

module.exports = { TEST_SEED, testKeypair, signPayload };
