'use strict';
/*
 * Offline license verification. Pure function: no file system, no clock.
 * The caller supplies the current time so tests can move it.
 */
const crypto = require('crypto');
const { parseKey } = require('./key');
const { message } = require('./messages');

const DEFAULT_WARN_DAYS = 4;        // إشعار كل يوم في آخر ٤ أيام
const DEFAULT_GRACE_SECONDS = 86400; // يوم سماح واحد بعد الانتهاء

function normalizeHwid(value) {
  return String(value || '').replace(/[^0-9A-Za-z]/g, '').toUpperCase();
}

function publicKeyObject(publicKeyPem) {
  if (publicKeyPem && typeof publicKeyPem === 'object' && publicKeyPem.type === 'public') return publicKeyPem;
  return crypto.createPublicKey({ key: publicKeyPem, format: 'pem' });
}

function fail(code, extra = {}) {
  return { ok: false, code, message: message(code, extra.params || {}), ...extra };
}

/**
 * @param {object} options
 * @param {string} options.key          license text
 * @param {string|object} options.publicKey  ed25519 public key (PEM or KeyObject)
 * @param {string} options.product      product code the app expects
 * @param {string} options.hwid         this machine's HWID
 * @param {number} [options.now]        unix seconds (default: real clock)
 * @param {number} [options.clockTolerance]  seconds the clock may lag behind issuance
 * @param {number} [options.warnDays]   warn when this many days are left
 */
function verifyKey(options) {
  const {
    key, publicKey, product, hwid,
    now = Math.floor(Date.now() / 1000),
    clockTolerance = 6 * 3600,
    warnDays = DEFAULT_WARN_DAYS,
    graceSeconds = DEFAULT_GRACE_SECONDS,
  } = options || {};

  if (!key) return fail('ERR_NO_KEY');

  const parsed = parseKey(key);
  if (!parsed.ok) return fail('ERR_MALFORMED', { detail: parsed.reason });

  let publicKeyObj;
  try {
    publicKeyObj = publicKeyObject(publicKey);
  } catch (error) {
    return fail('ERR_NO_PUBLIC_KEY');
  }

  let signatureValid = false;
  try {
    signatureValid = crypto.verify(null, parsed.payloadBytes, publicKeyObj, parsed.signature);
  } catch (error) {
    signatureValid = false;
  }
  if (!signatureValid) return fail('ERR_BAD_SIGNATURE');

  let payload;
  try {
    payload = JSON.parse(parsed.payloadBytes.toString('utf8'));
  } catch (error) {
    return fail('ERR_MALFORMED', { detail: 'payload_json' });
  }
  if (!payload || typeof payload !== 'object') return fail('ERR_MALFORMED', { detail: 'payload_shape' });

  if (payload.v !== 2) return fail('ERR_VERSION', { payload });

  if (product && String(payload.p) !== String(product)) {
    return fail('ERR_WRONG_PRODUCT', { payload, params: { product: payload.p } });
  }

  const floating = String(payload.h || '') === '*';
  if (!floating && !normalizeHwid(payload.h)) return fail('ERR_MALFORMED', { payload, detail: 'hwid_missing' });
  if (!floating && !(normalizeHwid(payload.h) === normalizeHwid(hwid))) {
    return fail('ERR_HWID', { payload });
  }

  const iat = Number(payload.iat) || 0;
  const exp = Number(payload.exp) || 0;

  if (iat && now + clockTolerance < iat) {
    return fail('ERR_NOT_YET', { payload });
  }

  const inGrace = exp > 0 && now > exp && now <= exp + graceSeconds;
  if (exp > 0 && now > exp + graceSeconds) {
    const date = new Date(exp * 1000).toISOString().slice(0, 10);
    return fail('ERR_EXPIRED', { payload, params: { date }, expiredAt: exp });
  }

  if (inGrace) {
    return {
      ok: true,
      code: 'OK_GRACE',
      message: message('OK_GRACE'),
      payload,
      daysLeft: 0,
      graceLeftSeconds: Math.max(0, exp + graceSeconds - now),
      expiresAt: exp,
      client: payload.c || '',
      edition: payload.ed || '',
      licenseId: payload.id || '',
      product: payload.p || '',
      hwid: payload.h || '',
    };
  }

  const daysLeft = exp > 0 ? Math.max(0, Math.ceil((exp - now) / 86400)) : null;
  const warn = daysLeft !== null && daysLeft <= warnDays;
  const code = warn ? 'OK_WARN_EXPIRING' : 'OK';

  return {
    ok: true,
    code,
    message: message(code, { days: daysLeft }),
    payload,
    daysLeft,
    expiresAt: exp || null,
    client: payload.c || '',
    edition: payload.ed || '',
    licenseId: payload.id || '',
    product: payload.p || '',
    hwid: payload.h || '',
  };
}

module.exports = { verifyKey, normalizeHwid, DEFAULT_WARN_DAYS, DEFAULT_GRACE_SECONDS };
