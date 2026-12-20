'use strict';
/*
 * Clock rollback guard.
 *
 * The app records the latest time it has ever seen in every configured store
 * (database row, hidden file, Windows registry). On start-up:
 *   - if the system clock is far behind the recorded time  -> refuse to run
 *   - if the system clock is before the build date of the app -> refuse to run
 *   - otherwise the new time is written to every store
 * Records carry an HMAC so editing a store to move the clock back is detected.
 */
const crypto = require('crypto');

const DEFAULT_TOLERANCE_SECONDS = 6 * 3600; // DST / timezone mistakes / CMOS drift
const MAC_SALT = 'miftah-clock-v1';

function macKey(hwid, product) {
  return crypto.createHash('sha256').update([MAC_SALT, product, hwid].join('|')).digest();
}

function sign(record, key) {
  return crypto.createHmac('sha256', key).update(`${record.t}|${record.n}`).digest('hex').slice(0, 32);
}

class ClockGuard {
  constructor(options) {
    const {
      hwid, product, stores,
      toleranceSeconds = DEFAULT_TOLERANCE_SECONDS,
      buildEpoch = 0, // unix seconds of the app build; defeats "clock set back before first run"
      now = () => Math.floor(Date.now() / 1000),
    } = options || {};
    if (!product) throw new Error('miftah: product code is required');
    if (!Array.isArray(stores) || stores.length === 0) throw new Error('miftah: at least one state store is required');
    this.hwid = hwid;
    this.product = product;
    this.stores = stores;
    this.toleranceSeconds = toleranceSeconds;
    this.buildEpoch = Number(buildEpoch) || 0;
    this.now = now;
    this.key = macKey(hwid, product);
  }

  /** Read every store, keep the newest trustworthy time. */
  readState() {
    const valid = [];
    const tampered = [];
    for (const store of this.stores) {
      let record = null;
      try { record = store.read(); } catch (error) { record = null; }
      if (!record || typeof record !== 'object') continue;
      const t = Number(record.t);
      const n = Number(record.n);
      if (!Number.isFinite(t) || t <= 0 || !Number.isFinite(n) || n < 0) {
        tampered.push(store.label);
        continue;
      }
      const expected = sign({ t, n }, this.key);
      if (String(record.m || '') !== expected) {
        tampered.push(store.label);
        continue;
      }
      valid.push({ label: store.label, t, n });
    }
    const newest = valid.reduce((max, item) => (item.t > max ? item.t : max), 0);
    const counter = valid.reduce((max, item) => (item.n > max ? item.n : max), 0);
    return { valid, tampered, lastSeen: newest, counter };
  }

  /**
   * Check the clock and advance the record.
   * @param {number} [at] unix seconds to evaluate (defaults to the real clock)
   */
  check(at) {
    const now = Number.isFinite(at) ? at : this.now();
    const state = this.readState();
    const floor = Math.max(state.lastSeen, this.buildEpoch);

    if (state.tampered.length && !state.valid.length && floor > 0) {
      return {
        ok: false,
        code: 'ERR_STATE_TAMPER',
        lastSeen: state.lastSeen,
        tampered: state.tampered,
      };
    }

    if (floor > 0 && now + this.toleranceSeconds < floor) {
      return {
        ok: false,
        code: 'ERR_CLOCK',
        lastSeen: state.lastSeen,
        buildEpoch: this.buildEpoch,
        driftSeconds: floor - now,
        tampered: state.tampered,
      };
    }

    const next = { t: Math.max(now, state.lastSeen), n: state.counter + 1 };
    const record = { ...next, m: sign(next, this.key) };
    for (const store of this.stores) {
      try { store.write(record); } catch (error) { /* one failing store must not stop the app */ }
    }

    return {
      ok: true,
      code: 'OK',
      lastSeen: next.t,
      advanced: next.t > state.lastSeen,
      tampered: state.tampered,
    };
  }
}

module.exports = { ClockGuard, DEFAULT_TOLERANCE_SECONDS, MAC_SALT };
