'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { Miftah } = require('../lib/manager');
const { MemoryStore } = require('../lib/stores');
const { testKeypair } = require('./fixtures');
const { issueLicense } = require('../lib/issue');

const kp = testKeypair();
const HWID = 'CKYP-XEAG-C8Z5-XG3D';
const T0 = 1797775946;
const NOW = 1797775946;

function tmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'miftah-mgr-'));
}

function makeManager(dir, { now = NOW, dbAdapter = null } = {}) {
  return new Miftah({
    product: 'nabd-clinic',
    publicKeyPem: kp.publicKeyPem,
    dataDir: dir,
    buildEpoch: T0 - 86400,
    hwid: HWID,
    now: () => now,
    dbAdapter,
  });
}

function license(overrides = {}) {
  return issueLicense({
    privateKey: kp.privateKey, product: 'nabd-clinic', client: 'عيادة النور',
    hwid: HWID, days: 365, licenseId: 'NB-0001', iat: T0, ...overrides,
  }).key;
}

test('fresh install reports no key and shows the machine id', () => {
  const status = makeManager(tmpDir()).status();
  assert.equal(status.ok, false);
  assert.equal(status.code, 'ERR_NO_KEY');
  assert.equal(status.hwid, HWID);
  assert.match(status.message, /مفتاح تفعيل/);
});

test('activate saves the key and the app opens', () => {
  const dir = tmpDir();
  const app = makeManager(dir);
  const result = app.activate(license());
  assert.equal(result.ok, true);
  assert.equal(result.saved, true);
  assert.ok(fs.existsSync(path.join(dir, 'license.mft')));
  assert.equal(app.status().ok, true);
});

test('the saved key survives a restart', () => {
  const dir = tmpDir();
  makeManager(dir).activate(license());
  const restarted = makeManager(dir);
  const status = restarted.status();
  assert.equal(status.ok, true);
  assert.equal(status.client, 'عيادة النور');
  assert.equal(status.daysLeft, 365);
});

test('an invalid key is never saved', () => {
  const dir = tmpDir();
  const app = makeManager(dir);
  const result = app.activate('MFT1.broken.key');
  assert.equal(result.ok, false);
  assert.equal(fs.existsSync(path.join(dir, 'license.mft')), false);
  assert.equal(app.status().code, 'ERR_NO_KEY');
});

test('expired key refused at activation and at start-up', () => {
  const dir = tmpDir();
  const app = makeManager(dir);
  const expired = license({ days: 10, iat: T0 - 100 * 86400 });
  const result = app.activate(expired);
  assert.equal(result.code, 'ERR_EXPIRED');
  fs.writeFileSync(path.join(dir, 'license.mft'), expired);
  assert.equal(makeManager(dir).status().code, 'ERR_EXPIRED');
});

test('a valid key is refused after the clock is rolled back', () => {
  const dir = tmpDir();
  const first = makeManager(dir);
  assert.equal(first.activate(license()).ok, true);
  // 40 days later the app runs normally...
  const later = makeManager(dir, { now: NOW + 40 * 86400 });
  assert.equal(later.status().ok, true);
  // ...then the clock is set 60 days back.
  const rolled = makeManager(dir, { now: NOW + 40 * 86400 - 60 * 86400 });
  const status = rolled.status();
  assert.equal(status.ok, false);
  assert.equal(status.code, 'ERR_CLOCK');
});

test('database store keeps the guard when the hidden file is deleted', () => {
  const dir = tmpDir();
  let stored = null;
  const dbAdapter = {
    read: () => stored,
    write: (record) => { stored = record; },
  };
  const first = makeManager(dir, { dbAdapter });
  assert.equal(first.activate(license()).ok, true);
  fs.rmSync(path.join(dir, '.miftah-state'), { force: true });
  const rolled = makeManager(dir, { dbAdapter, now: NOW - 20 * 86400 });
  assert.equal(rolled.status().code, 'ERR_CLOCK');
});

test('corrupt license file falls back to "no key", not a crash', () => {
  const dir = tmpDir();
  fs.writeFileSync(path.join(dir, 'license.mft'), 'not-a-key');
  const status = makeManager(dir).status();
  assert.equal(status.ok, false);
  assert.equal(status.code, 'ERR_MALFORMED');
});

test('license.mft may also be a JSON delivery file', () => {
  const dir = tmpDir();
  const key = license();
  fs.writeFileSync(path.join(dir, 'license.mft'), JSON.stringify({ key, client: 'عيادة النور' }));
  assert.equal(makeManager(dir).status().ok, true);
});

test('Miftah.looksLikeKey helps the UI validate pasted text', () => {
  assert.equal(Miftah.looksLikeKey(license()), true);
  assert.equal(Miftah.looksLikeKey('hello'), false);
});
