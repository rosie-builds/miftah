#!/usr/bin/env node
'use strict';
/*
 * Builds the license files the Nabd Clinic demo runs against.
 * The signing key never leaves the vendor machine (default: ~/miftah-keys/demo-master.pem,
 * outside this repository). The demo keypair is NOT the production keypair.
 *
 *   MIFTAH_PASSPHRASE=... node demo/make-fixtures.js
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

const root = path.join(__dirname, '..');
const { issueLicense } = require(path.join(root, 'packages/node/lib/issue'));
const { getHwid } = require(path.join(root, 'packages/node/lib/hwid'));
const { canonicalPayload } = require(path.join(root, 'packages/node/lib/canonical'));
const { encodeKey } = require(path.join(root, 'packages/node/lib/key'));

const keyPath = process.env.MIFTAH_DEMO_KEY || path.join(os.homedir(), 'miftah-keys', 'demo-master.pem');
const passphrase = process.env.MIFTAH_PASSPHRASE;
const hwid = process.env.HWID || getHwid();
const outDir = process.argv[2] || path.join(__dirname, 'fixtures');

if (!fs.existsSync(keyPath)) {
  console.error(`private key not found: ${keyPath}`);
  process.exit(1);
}
const privateKey = crypto.createPrivateKey({
  key: fs.readFileSync(keyPath, 'utf8'), format: 'pem', passphrase,
});

fs.mkdirSync(outDir, { recursive: true });
const now = Math.floor(Date.now() / 1000);
const manifest = [];

function write(name, issued, meta) {
  const delivery = {
    key: issued.key,
    product: 'nabd-clinic',
    client: meta.client,
    hwid: issued.payload.h,
    licenseId: meta.licenseId,
    expiresAt: issued.expiresAt ? new Date(issued.expiresAt * 1000).toISOString() : 'perpetual',
    scenario: name,
    note: meta.note,
  };
  const file = path.join(outDir, name + '.mft');
  fs.writeFileSync(file, JSON.stringify(delivery, null, 2) + '\n');
  manifest.push({ file: path.basename(file), ...delivery, key: undefined });
  return issued;
}

const valid = issueLicense({
  privateKey, product: 'nabd-clinic', client: 'عيادة النور', hwid,
  days: 365, edition: 'pro', licenseId: 'NB-2026-0001', iat: now,
});
write('valid', valid, { client: 'عيادة النور', licenseId: 'NB-2026-0001', note: 'ساري سنة — الحالة الطبيعية' });

const expiring = issueLicense({
  privateKey, product: 'nabd-clinic', client: 'عيادة النور', hwid,
  days: 3, edition: 'pro', licenseId: 'NB-2026-0002', iat: now,
});
write('expiring', expiring, { client: 'عيادة النور', licenseId: 'NB-2026-0002', note: 'باقي ٣ أيام — إشعار التجديد اليومي' });

// منتهي من ساعة: داخل يوم السماح — البرنامج بيفتح مع إشعار
const grace = issueLicense({
  privateKey, product: 'nabd-clinic', client: 'عيادة النور', hwid,
  days: 30, edition: 'pro', licenseId: 'NB-2026-0004', iat: now - 30 * 86400 - 3600,
});
write('grace', grace, { client: 'عيادة النور', licenseId: 'NB-2026-0004', note: 'انتهى من ساعة — يوم السماح' });

const expired = issueLicense({
  privateKey, product: 'nabd-clinic', client: 'عيادة النور', hwid,
  days: 365, edition: 'pro', licenseId: 'NB-2025-0009', iat: now - 400 * 86400,
});
write('expired', expired, { client: 'عيادة النور', licenseId: 'NB-2025-0009', note: 'انتهى من 35 يوم' });

const otherMachine = issueLicense({
  privateKey, product: 'nabd-clinic', client: 'عيادة تانية', hwid: 'AAAA-BBBB-CCCC-DDDD',
  days: 365, edition: 'pro', licenseId: 'NB-2026-0003', iat: now,
});
write('other-machine', otherMachine, { client: 'عيادة تانية', licenseId: 'NB-2026-0003', note: 'مفتاح متسجل على جهاز تاني' });

// Tampered: keep the genuine signature, edit the client name inside the payload.
const [, payloadPart, sigPart] = valid.key.split('.');
const payload = JSON.parse(Buffer.from(payloadPart, 'base64url').toString('utf8'));
payload.c = 'عيادة مجانية';
payload.exp = now + 10 * 365 * 86400;
const tamperedKey = encodeKey(canonicalPayload(payload), Buffer.from(sigPart, 'base64url'));
fs.writeFileSync(path.join(outDir, 'tampered.mft'), JSON.stringify({
  key: tamperedKey, product: 'nabd-clinic', client: 'عيادة مجانية', hwid,
  scenario: 'tampered', note: 'اتعدّل في البيانات من غير توقيع جديد',
}, null, 2) + '\n');
manifest.push({ file: 'tampered.mft', scenario: 'tampered', note: 'اتعدّل في البيانات من غير توقيع جديد' });

const wrongProduct = issueLicense({
  privateKey, product: 'sufra-desktop', client: 'عيادة النور', hwid,
  days: 365, edition: 'pro', licenseId: 'SF-2026-0001', iat: now,
});
write('wrong-product', wrongProduct, { client: 'عيادة النور', licenseId: 'SF-2026-0001', note: 'مفتاح نظام تاني (سفرة)' });

fs.writeFileSync(path.join(outDir, 'manifest.json'), JSON.stringify({ hwid, generatedAt: new Date(now * 1000).toISOString(), fixtures: manifest }, null, 2) + '\n');
console.log(`wrote ${manifest.length} fixtures to ${outDir} for HWID ${hwid}`);
