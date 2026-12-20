'use strict';
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const { testKeypair, signPayload } = require('./fixtures');
const { issueLicense } = require('../lib/issue');
const { verifyKey } = require('../lib/verify');

const kp = testKeypair();
const HWID = 'CKYP-XEAG-C8Z5-XG3D';
const NOW = 1797775946; // fixed clock for deterministic cases

function issue(overrides = {}) {
  return issueLicense({
    privateKey: kp.privateKey,
    product: 'nabd-clinic',
    client: 'عيادة النور',
    hwid: HWID,
    days: 365,
    licenseId: 'NB-0001',
    iat: NOW,
    ...overrides,
  });
}

function check(key, overrides = {}) {
  return verifyKey({
    key,
    publicKey: kp.publicKeyPem,
    product: 'nabd-clinic',
    hwid: HWID,
    now: NOW,
    ...overrides,
  });
}

test('valid key passes', () => {
  const result = check(issue().key);
  assert.equal(result.ok, true);
  assert.equal(result.code, 'OK');
  assert.equal(result.client, 'عيادة النور');
  assert.equal(result.daysLeft, 365);
});

test('key still works after being pasted with spaces and newlines', () => {
  const key = issue().key;
  const messy = key.match(/.{1,40}/g).join('\n  ');
  assert.equal(check(messy).ok, true);
});

test('expired key is rejected with the expiry date', () => {
  const key = issue({ days: 30 }).key;
  const result = check(key, { now: NOW + 32 * 86400 });
  assert.equal(result.ok, false);
  assert.equal(result.code, 'ERR_EXPIRED');
  assert.match(result.message, /انتهى الاشتراك/);
});

test('key expiring within the notice window still opens, with a warning', () => {
  const key = issue({ days: 3 }).key;
  const result = check(key);
  assert.equal(result.ok, true);
  assert.equal(result.code, 'OK_WARN_EXPIRING');
  assert.equal(result.daysLeft, 3);
  assert.match(result.message, /للتجديد يرجى التوجه للمطور/);
});

test('one day of grace after expiry: still opens, says it expired', () => {
  const key = issue({ days: 30 }).key;
  const result = check(key, { now: NOW + 30 * 86400 + 3600 }); // ساعة بعد الانتهاء
  assert.equal(result.ok, true);
  assert.equal(result.code, 'OK_GRACE');
  assert.equal(result.daysLeft, 0);
  assert.ok(result.graceLeftSeconds > 0 && result.graceLeftSeconds <= 86400);
  assert.match(result.message, /يوم سماح/);
});

test('grace ends after one day: the app locks', () => {
  const key = issue({ days: 30 }).key;
  const result = check(key, { now: NOW + 30 * 86400 + 86400 + 60 });
  assert.equal(result.ok, false);
  assert.equal(result.code, 'ERR_EXPIRED');
  assert.match(result.message, /للتجديد يرجى التوجه للمطور/);
});

test('tampered payload is rejected (client name edited)', () => {
  const key = issue().key;
  const [, payload, sig] = key.split('.');
  const decoded = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
  decoded.c = 'شركة تانية';
  const forged = Buffer.from(JSON.stringify(decoded), 'utf8').toString('base64url');
  const result = check(`MFT1.${forged}.${sig}`);
  assert.equal(result.ok, false);
  assert.equal(result.code, 'ERR_BAD_SIGNATURE');
});

test('tampered expiry is rejected', () => {
  const key = issue({ days: 5 }).key;
  const [, payload, sig] = key.split('.');
  const decoded = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
  decoded.exp = decoded.exp + 5 * 365 * 86400;
  const forged = Buffer.from(JSON.stringify(decoded), 'utf8').toString('base64url');
  assert.equal(check(`MFT1.${forged}.${sig}`).code, 'ERR_BAD_SIGNATURE');
});

test('flipped byte in the signature is rejected', () => {
  const key = issue().key;
  const [prefix, payload, sig] = key.split('.');
  const bytes = Buffer.from(sig, 'base64url');
  bytes[10] = bytes[10] ^ 0x01;
  assert.equal(check(`${prefix}.${payload}.${bytes.toString('base64url')}`).code, 'ERR_BAD_SIGNATURE');
});

test('a key signed by another private key is rejected', () => {
  const foreign = issueLicense({
    privateKey: crypto.generateKeyPairSync('ed25519').privateKey,
    product: 'nabd-clinic', client: 'x', hwid: HWID, days: 365, iat: NOW,
  });
  assert.equal(check(foreign.key).code, 'ERR_BAD_SIGNATURE');
});

test('key for another product is rejected', () => {
  const key = issue({ product: 'sufra-desktop' }).key;
  const result = check(key);
  assert.equal(result.code, 'ERR_WRONG_PRODUCT');
  assert.match(result.message, /sufra-desktop/);
});

test('key bound to another machine is rejected', () => {
  const key = issue({ hwid: 'AAAA-BBBB-CCCC-DDDD' }).key;
  assert.equal(check(key).code, 'ERR_HWID');
});

test('hwid comparison ignores case and dashes', () => {
  const key = issue({ hwid: 'ckyp xeag c8z5 xg3d' }).key;
  assert.equal(check(key).ok, true);
});

test('floating license ("*") opens on any machine', () => {
  const key = issue({ hwid: '*' }).key;
  assert.equal(check(key, { hwid: 'ZZZZ-YYYY-XXXX-WWWW' }).ok, true);
});

test('key used before its issue date is rejected', () => {
  const key = issue().key;
  assert.equal(check(key, { now: NOW - 30 * 86400 }).code, 'ERR_NOT_YET');
});

test('malformed keys are rejected as malformed, never as valid', () => {
  const good = issue().key;
  const cases = ['', 'hello', 'MFT1.abc', 'MFT2.' + good.split('.').slice(1).join('.'),
    'MFT1.!!!.!!!', 'MFT1..', good.slice(0, 40)];
  for (const value of cases) {
    const result = check(value);
    assert.equal(result.ok, false, `expected rejection for ${JSON.stringify(value)}`);
    assert.ok(['ERR_MALFORMED', 'ERR_NO_KEY'].includes(result.code), `unexpected code ${result.code}`);
  }
});

test('wrong public key rejects a genuine key', () => {
  const other = crypto.generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' });
  assert.equal(check(issue().key, { publicKey: other }).code, 'ERR_BAD_SIGNATURE');
});

test('perpetual license has no expiry and never expires', () => {
  const key = issue({ days: 0 }).key;
  const result = check(key, { now: NOW + 20 * 365 * 86400 });
  assert.equal(result.ok, true);
  assert.equal(result.daysLeft, null);
});

test('canonical payload has fixed field order and no spaces', () => {
  const payload = { v: 2, kid: 'm1', p: 'x', c: '', h: 'A-B', iat: NOW, exp: 0, ed: 'pro', id: '' };
  const { payloadString } = signPayload(payload, kp.privateKey);
  assert.equal(payloadString, '{"v":2,"kid":"m1","p":"x","c":"","h":"A-B","iat":1797775946,"exp":0,"ed":"pro","id":""}');
});
