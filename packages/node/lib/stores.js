'use strict';
/*
 * Where the trusted-time record lives. Several independent stores so that
 * deleting one does not reset the clock guard.
 */
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

class FileStore {
  constructor(filePath, label = 'file') {
    this.filePath = filePath;
    this.label = label;
    this.writable = true;
  }

  read() {
    try {
      return JSON.parse(fs.readFileSync(this.filePath, 'utf8'));
    } catch (error) {
      return null;
    }
  }

  write(record) {
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true });
    const tmp = this.filePath + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(record), { mode: 0o600 });
    fs.renameSync(tmp, this.filePath);
    if (process.platform === 'win32') {
      try {
        execFileSync('attrib', ['+h', '+s', this.filePath], { windowsHide: true, timeout: 4000 });
      } catch (error) { /* attribute is cosmetic */ }
    }
  }
}

class RegistryStore {
  constructor(product, root = 'HKCU\\Software\\Miftah') {
    this.key = root + '\\' + product;
    this.label = 'registry';
    this.writable = process.platform === 'win32';
  }

  read() {
    if (!this.writable) return null;
    try {
      const out = execFileSync('reg', ['query', this.key, '/v', 'state'], {
        encoding: 'utf8', windowsHide: true, timeout: 5000,
      });
      const match = out.match(/state\s+REG_SZ\s+(\{.*\})/);
      return match ? JSON.parse(match[1]) : null;
    } catch (error) {
      return null;
    }
  }

  write(record) {
    if (!this.writable) return;
    try {
      execFileSync('reg', ['add', this.key, '/v', 'state', '/t', 'REG_SZ', '/d', JSON.stringify(record), '/f'], {
        windowsHide: true, timeout: 5000,
      });
    } catch (error) { /* keep going: other stores still hold the truth */ }
  }
}

/** Adapter for the app's own database, e.g. a SQLite table. */
class DbStore {
  constructor(adapter, label = 'db') {
    this.adapter = adapter; // { read(): object|null, write(record): void }
    this.label = label;
    this.writable = Boolean(adapter && adapter.read && adapter.write);
  }

  read() {
    try { return this.adapter.read(); } catch (error) { return null; }
  }

  write(record) {
    try { this.adapter.write(record); } catch (error) { /* other stores still work */ }
  }
}

class MemoryStore {
  constructor(label = 'memory') {
    this.label = label;
    this.value = null;
    this.writable = true;
  }

  read() { return this.value ? JSON.parse(JSON.stringify(this.value)) : null; }
  write(record) { this.value = JSON.parse(JSON.stringify(record)); }
}

module.exports = { FileStore, RegistryStore, DbStore, MemoryStore };
