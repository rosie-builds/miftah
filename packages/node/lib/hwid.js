'use strict';
/*
 * Machine fingerprint (HWID).
 * Built from stable identifiers that survive reboots and app re-installs:
 *   Windows: HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid + system volume serial
 *   Linux:   /etc/machine-id (+ /var/lib/dbus/machine-id)
 *   macOS:   IOPlatformUUID
 * The raw identifiers are hashed; only a short display code leaves the machine.
 */
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const { execFileSync } = require('child_process');

const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'; // no I, L, O, U

function run(cmd, args) {
  try {
    return execFileSync(cmd, args, { encoding: 'utf8', timeout: 8000, windowsHide: true }).trim();
  } catch (error) {
    return '';
  }
}

function windowsMachineGuid() {
  const out = run('reg', ['query', 'HKLM\\SOFTWARE\\Microsoft\\Cryptography', '/v', 'MachineGuid']);
  const match = out.match(/MachineGuid\s+REG_SZ\s+([0-9a-fA-F-]{36})/);
  return match ? match[1] : '';
}

function windowsVolumeSerial() {
  const out = run('cmd', ['/c', 'vol', 'C:']);
  const match = out.match(/([0-9A-F]{4}-[0-9A-F]{4})/);
  return match ? match[1] : '';
}

function rawMachineId() {
  const parts = [];
  if (process.platform === 'win32') {
    parts.push(windowsMachineGuid());
    parts.push(windowsVolumeSerial());
    parts.push(os.hostname());
  } else if (process.platform === 'darwin') {
    const out = run('ioreg', ['-rd1', '-c', 'IOPlatformExpertDevice']);
    const match = out.match(/IOPlatformUUID"\s*=\s*"([^"]+)"/);
    parts.push(match ? match[1] : '');
    parts.push(os.hostname());
  } else {
    for (const file of ['/etc/machine-id', '/var/lib/dbus/machine-id']) {
      try { parts.push(fs.readFileSync(file, 'utf8').trim()); break; } catch (error) { /* next */ }
    }
    parts.push(os.hostname());
  }
  const joined = parts.filter(Boolean).join('|');
  if (!joined) throw new Error('miftah: no stable machine identifier found');
  return joined;
}

function base32(bytes, length) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5 && out.length < length) {
      out += CROCKFORD[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  return out;
}

/** HWID for this machine, e.g. 7K3M-9QX2-4BZ8-ND5T */
function getHwid(rawSource) {
  const raw = rawSource || rawMachineId();
  const digest = crypto.createHash('sha256').update('miftah-hwid-v1|' + raw).digest();
  const code = base32(digest, 16);
  return [code.slice(0, 4), code.slice(4, 8), code.slice(8, 12), code.slice(12, 16)].join('-');
}

/** Compare two HWIDs ignoring case, separators and pasted spaces. */
function sameHwid(a, b) {
  const norm = (value) => String(value || '').replace(/[^0-9A-Za-z]/g, '').toUpperCase();
  return norm(a) !== '' && norm(a) === norm(b);
}

module.exports = { getHwid, sameHwid, rawMachineId };
