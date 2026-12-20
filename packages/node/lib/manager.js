'use strict';
/*
 * The object an Electron app talks to.
 *
 *   const license = new Miftah({
 *     product: 'nabd-clinic',
 *     publicKeyPem,
 *     dataDir,            // where license.mft and the hidden state file live
 *     buildEpoch,         // unix seconds of the release build
 *     dbAdapter,          // optional { read(), write(record) }
 *     now: () => Math.floor(Date.now() / 1000),
 *   });
 *   const status = license.status();      // { ok, code, message, hwid, daysLeft, ... }
 *   license.activate(keyText);            // verify + save, returns the new status
 */
const fs = require('fs');
const path = require('path');
const { verifyKey } = require('./verify');
const { getHwid } = require('./hwid');
const { ClockGuard } = require('./clockguard');
const { FileStore, RegistryStore, DbStore } = require('./stores');
const { message } = require('./messages');
const { parseKey } = require('./key');

class Miftah {
  constructor(options) {
    const {
      product, publicKeyPem, dataDir,
      buildEpoch = 0,
      dbAdapter = null,
      now = () => Math.floor(Date.now() / 1000),
      clockTolerance = 6 * 3600,
      warnDays = 14,
      hwid = null,
    } = options || {};
    if (!product) throw new Error('miftah: product is required');
    if (!dataDir) throw new Error('miftah: dataDir is required');

    this.product = product;
    this.publicKeyPem = publicKeyPem;
    this.dataDir = dataDir;
    this.buildEpoch = buildEpoch;
    this.now = now;
    this.clockTolerance = clockTolerance;
    this.warnDays = warnDays;
    this.hwid = hwid || getHwid();
    this.licenseFile = path.join(dataDir, 'license.mft');
    this.stateFile = path.join(dataDir, '.miftah-state');

    const stores = [
      new FileStore(this.stateFile, 'file'),
      new RegistryStore(product),
    ];
    if (dbAdapter) stores.push(new DbStore(dbAdapter, 'db'));
    this.guard = new ClockGuard({
      hwid: this.hwid, product, stores, buildEpoch, now,
    });
  }

  readLicenseText() {
    try {
      const raw = fs.readFileSync(this.licenseFile, 'utf8').trim();
      if (!raw) return '';
      if (raw.startsWith('{')) {
        try { return String(JSON.parse(raw).key || '').trim(); } catch (error) { return ''; }
      }
      return raw;
    } catch (error) {
      return '';
    }
  }

  saveLicenseText(text) {
    fs.mkdirSync(this.dataDir, { recursive: true });
    fs.writeFileSync(this.licenseFile, text.trim(), { mode: 0o600 });
  }

  /** Verify a key without saving it. */
  checkKey(keyText) {
    return verifyKey({
      key: keyText,
      publicKey: this.publicKeyPem,
      product: this.product,
      hwid: this.hwid,
      now: this.now(),
      clockTolerance: this.clockTolerance,
      warnDays: this.warnDays,
    });
  }

  /** Verify and, only if valid, save it for the next start. */
  activate(keyText) {
    const text = String(keyText || '').trim();
    const result = this.checkKey(text);
    if (!result.ok) return result;
    this.saveLicenseText(text);
    return { ...result, saved: true, status: this.status() };
  }

  /** Full status: clock guard first, then the stored license. */
  status() {
    const clock = this.guard.check();
    const base = {
      hwid: this.hwid,
      product: this.product,
      clock,
      checkedAt: this.now(),
    };

    if (!clock.ok) {
      return {
        ...base, ok: false, code: clock.code,
        message: message(clock.code),
        license: null,
      };
    }

    const keyText = this.readLicenseText();
    if (!keyText) {
      return { ...base, ok: false, code: 'ERR_NO_KEY', message: message('ERR_NO_KEY'), license: null };
    }

    const result = this.checkKey(keyText);
    if (!result.ok) return { ...base, ok: false, code: result.code, message: result.message, license: null };

    return {
      ...base,
      ok: true,
      code: result.code,
      message: result.message,
      daysLeft: result.daysLeft,
      expiresAt: result.expiresAt,
      client: result.client,
      edition: result.edition,
      licenseId: result.licenseId,
      license: result.payload,
    };
  }

  /** Quick boolean for guards: status().ok */
  isLicensed() {
    return this.status().ok;
  }

  /** True when the pasted text looks like a key at all (for UI hints). */
  static looksLikeKey(text) {
    return parseKey(text).ok;
  }
}

module.exports = { Miftah };
