'use strict';
/*
 * Issuing side: builds the payload and signs it with the Ed25519 private key.
 * This file is for the vendor machine only. It must never be shipped inside a
 * customer build — customer builds get lib/verify.js and the public key.
 */
const crypto = require('crypto');
const { canonicalPayload } = require('./canonical');
const { encodeKey } = require('./key');

function nowSeconds() {
  return Math.floor(Date.now() / 1000);
}

function generateMasterKeypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return {
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }),
  };
}

/**
 * @param {object} options
 * @param {string|object} options.privateKey   PEM (unencrypted) or KeyObject
 * @param {string} options.product             product code, e.g. nabd-clinic
 * @param {string} [options.client]            customer name
 * @param {string} options.hwid                machine fingerprint, or "*" for a floating license
 * @param {number} [options.days]              subscription length in days (0 = perpetual)
 * @param {string} [options.edition]           pro / basic / ...
 * @param {string} [options.licenseId]         support id, e.g. NB-2026-0007
 * @param {number} [options.iat]               issued-at override (tests)
 * @param {number} [options.exp]               expiry override (tests)
 */
function issueLicense(options) {
  const {
    privateKey, product, client = '', hwid, days = 365, edition = 'pro',
    licenseId = '', iat = nowSeconds(), exp = null,
  } = options || {};
  if (!privateKey) throw new Error('miftah: private key is required');
  if (!product) throw new Error('miftah: product is required');
  if (!hwid) throw new Error('miftah: hwid is required (use "*" for a floating license)');

  const expiry = exp !== null ? Number(exp) : (Number(days) > 0 ? iat + Number(days) * 86400 : 0);

  const payload = {
    v: 2,
    kid: 'm1',
    p: product,
    c: client,
    h: String(hwid).trim().toUpperCase(),
    iat,
    exp: expiry,
    ed: edition,
    id: licenseId,
  };

  const payloadString = canonicalPayload(payload);
  const keyObject = typeof privateKey === 'string'
    ? crypto.createPrivateKey({ key: privateKey, format: 'pem' })
    : privateKey;
  const signature = crypto.sign(null, Buffer.from(payloadString, 'utf8'), keyObject);

  return {
    key: encodeKey(payloadString, signature),
    payload,
    payloadString,
    expiresAt: expiry || null,
  };
}

module.exports = { issueLicense, generateMasterKeypair, nowSeconds };
