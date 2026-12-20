'use strict';
/*
 * License key text format:
 *   MFT1.<base64url(payload utf-8 bytes)>.<base64url(64-byte ed25519 signature)>
 */
const PREFIX = 'MFT1';

function b64u(buf) {
  return Buffer.from(buf).toString('base64url').replace(/=+$/, '');
}

function unb64u(text) {
  const s = String(text).replace(/-/g, '+').replace(/_/g, '/');
  const pad = s.length % 4 === 0 ? '' : '='.repeat(4 - (s.length % 4));
  return Buffer.from(s + pad, 'base64');
}

function encodeKey(payloadString, signature) {
  return [PREFIX, b64u(Buffer.from(payloadString, 'utf8')), b64u(signature)].join('.');
}

/** Split a key as pasted by a customer (whitespace and line wraps tolerated). */
function parseKey(text) {
  if (typeof text !== 'string') return { ok: false, reason: 'not_text' };
  const cleaned = text.replace(/\s+/g, '');
  if (!cleaned) return { ok: false, reason: 'empty' };
  const parts = cleaned.split('.');
  if (parts.length !== 3) return { ok: false, reason: 'parts' };
  if (parts[0].toUpperCase() !== PREFIX) return { ok: false, reason: 'prefix' };
  let payloadBytes;
  let signature;
  try {
    payloadBytes = unb64u(parts[1]);
    signature = unb64u(parts[2]);
  } catch (error) {
    return { ok: false, reason: 'base64' };
  }
  if (!payloadBytes.length || signature.length !== 64) return { ok: false, reason: 'shape' };
  return { ok: true, text: cleaned, payloadBytes, signature };
}

module.exports = { PREFIX, encodeKey, parseKey, b64u, unb64u };
