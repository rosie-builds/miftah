'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { ClockGuard } = require('../lib/clockguard');
const { FileStore, MemoryStore } = require('../lib/stores');

const HWID = 'CKYP-XEAG-C8Z5-XG3D';
const T0 = 1797775946;

function tmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'miftah-guard-'));
}

function guard(overrides = {}) {
  const dir = tmpDir();
  return new ClockGuard({
    hwid: HWID,
    product: 'nabd-clinic',
    stores: [
      new FileStore(path.join(dir, 'state'), 'file'),
      new MemoryStore('db'),
      new MemoryStore('registry'),
    ],
    buildEpoch: T0 - 86400,
    ...overrides,
  });
}

test('first run initialises the record', () => {
  const g = guard();
  const result = g.check(T0);
  assert.equal(result.ok, true);
  assert.equal(result.lastSeen, T0);
});

test('normal restart advances the record', () => {
  const g = guard();
  g.check(T0);
  const later = g.check(T0 + 3 * 86400);
  assert.equal(later.ok, true);
  assert.equal(later.lastSeen, T0 + 3 * 86400);
  assert.equal(later.advanced, true);
});

test('small clock drift inside the tolerance is accepted', () => {
  const g = guard();
  g.check(T0);
  assert.equal(g.check(T0 - 2 * 3600).ok, true); // 2 hours behind: DST / CMOS
});

test('clock moved back by weeks is refused', () => {
  const g = guard();
  g.check(T0);
  const result = g.check(T0 - 30 * 86400);
  assert.equal(result.ok, false);
  assert.equal(result.code, 'ERR_CLOCK');
  assert.ok(result.driftSeconds > 25 * 86400);
});

test('clock set back before the first run is refused by the build date', () => {
  const g = guard(); // buildEpoch = T0 - 1 day, no state yet
  const result = g.check(T0 - 400 * 86400);
  assert.equal(result.ok, false);
  assert.equal(result.code, 'ERR_CLOCK');
});

test('deleting one store does not reset the guard', () => {
  const dir = tmpDir();
  const filePath = path.join(dir, 'state');
  const g = new ClockGuard({
    hwid: HWID, product: 'nabd-clinic', buildEpoch: T0 - 86400,
    stores: [new FileStore(filePath, 'file'), new MemoryStore('db')],
  });
  g.check(T0);
  fs.unlinkSync(filePath); // the customer deletes the hidden file
  const result = g.check(T0 - 20 * 86400);
  assert.equal(result.ok, false, 'memory store must still hold the last seen time');
  assert.equal(result.code, 'ERR_CLOCK');
});

test('a hand-edited state record is detected as tampering', () => {
  const dir = tmpDir();
  const filePath = path.join(dir, 'state');
  const g = new ClockGuard({
    hwid: HWID, product: 'nabd-clinic', buildEpoch: T0 - 86400,
    stores: [new FileStore(filePath, 'file')],
  });
  g.check(T0);
  const record = JSON.parse(fs.readFileSync(filePath, 'utf8'));
  fs.writeFileSync(filePath, JSON.stringify({ ...record, t: T0 - 60 * 86400 }));
  const result = g.check(T0);
  assert.equal(result.ok, false);
  assert.equal(result.code, 'ERR_STATE_TAMPER');
});

test('one tampered store is reported but does not block the app', () => {
  const dir = tmpDir();
  const filePath = path.join(dir, 'state');
  const db = new MemoryStore('db');
  const g = new ClockGuard({
    hwid: HWID, product: 'nabd-clinic', buildEpoch: T0 - 86400,
    stores: [new FileStore(filePath, 'file'), db],
  });
  g.check(T0);
  const record = JSON.parse(fs.readFileSync(filePath, 'utf8'));
  fs.writeFileSync(filePath, JSON.stringify({ ...record, t: 1, n: 0, m: 'deadbeef' }));
  const result = g.check(T0);
  assert.equal(result.ok, true);
  assert.deepEqual(result.tampered, ['file']);
});

test('a record copied from another machine is rejected', () => {
  const dirA = tmpDir();
  const dirB = tmpDir();
  const a = new ClockGuard({ hwid: HWID, product: 'nabd-clinic', buildEpoch: T0 - 86400,
    stores: [new FileStore(path.join(dirA, 'state'), 'file')] });
  a.check(T0 + 60 * 86400);
  const stolen = fs.readFileSync(path.join(dirA, 'state'), 'utf8');
  fs.writeFileSync(path.join(dirB, 'state'), stolen);
  const b = new ClockGuard({ hwid: 'AAAA-BBBB-CCCC-DDDD', product: 'nabd-clinic', buildEpoch: T0 - 86400,
    stores: [new FileStore(path.join(dirB, 'state'), 'file')] });
  const result = b.check(T0);
  assert.equal(result.ok, false);
  assert.equal(result.code, 'ERR_STATE_TAMPER');
});
