#!/usr/bin/env node
'use strict';
/*
 * miftah-keygen — vendor-side tool (runs on Windows, macOS, Linux).
 *
 *   node cli.js init   --out keys/master            # once: creates master keypair
 *   node cli.js issue  --key keys/master.pem --product nabd-clinic \
 *                      --client "عيادة النور" --hwid 7K3M-9QX2-4BZ8-ND5T --days 365
 *   node cli.js inspect license.mft
 *   node cli.js verify  license.mft --public keys/master.pub.pem --product nabd-clinic --hwid ...
 *   node cli.js hwid
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const readline = require('readline');

const root = path.join(__dirname, '..', '..');
const { issueLicense, generateMasterKeypair } = require(path.join(root, 'packages/node/lib/issue'));
const { verifyKey } = require(path.join(root, 'packages/node/lib/verify'));
const { parseKey } = require(path.join(root, 'packages/node/lib/key'));
const { getHwid } = require(path.join(root, 'packages/node/lib/hwid'));

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token.startsWith('--')) {
      const key = token.slice(2);
      const next = argv[i + 1];
      if (next === undefined || next.startsWith('--')) { args[key] = true; } else { args[key] = next; i += 1; }
    } else { args._.push(token); }
  }
  return args;
}

function ask(question, { silent = false } = {}) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    if (silent) {
      rl._writeToOutput = function _writeToOutput(string) {
        if (string.includes(question)) rl.output.write(string);
      };
    }
    rl.question(question, (answer) => { rl.close(); process.stdout.write('\n'); resolve(answer); });
  });
}

async function passphrase(prompt) {
  if (process.env.MIFTAH_PASSPHRASE) return process.env.MIFTAH_PASSPHRASE;
  const first = await ask(prompt, { silent: true });
  if (!first) throw new Error('passphrase is required (or set MIFTAH_PASSPHRASE)');
  return first;
}

function loadPrivateKey(file, pass) {
  const pem = fs.readFileSync(file, 'utf8');
  return crypto.createPrivateKey({ key: pem, format: 'pem', passphrase: pass });
}

function fail(text) {
  console.error('✖ ' + text);
  process.exit(1);
}

async function cmdInit(args) {
  const outBase = args.out || 'keys/master';
  if (fs.existsSync(outBase + '.pem')) fail(`${outBase}.pem already exists — refusing to overwrite your master key`);
  const fromEnv = Boolean(process.env.MIFTAH_PASSPHRASE);
  const first = await passphrase('Choose a passphrase for the master private key: ');
  if (!fromEnv) {
    const second = await ask('Repeat the passphrase: ', { silent: true });
    if (first !== second) fail('the two passphrases do not match');
  }

  const { privateKeyPem, publicKeyPem } = generateMasterKeypair();
  const privateKey = crypto.createPrivateKey({ key: privateKeyPem, format: 'pem' });
  const encrypted = privateKey.export({
    type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: first,
  });

  fs.mkdirSync(path.dirname(path.resolve(outBase)), { recursive: true });
  fs.writeFileSync(outBase + '.pem', encrypted, { mode: 0o600 });
  fs.writeFileSync(outBase + '.pub.pem', publicKeyPem);
  console.log('✔ master key created');
  console.log('  private (encrypted, keep offline / in a backup):', outBase + '.pem');
  console.log('  public  (embed in every product):               ', outBase + '.pub.pem');
  console.log('  key id:', crypto.createHash('sha256').update(publicKeyPem).digest('hex').slice(0, 12));
}

async function cmdIssue(args) {
  const keyFile = args.key || 'keys/master.pem';
  if (!fs.existsSync(keyFile)) fail(`private key not found: ${keyFile}`);
  if (!args.product) fail('--product is required (e.g. nabd-clinic)');
  if (!args.hwid) fail('--hwid is required (the code shown in the app; use * for a floating license)');
  const pass = await passphrase('Master key passphrase: ');
  let privateKey;
  try { privateKey = loadPrivateKey(keyFile, pass); } catch (error) { fail('cannot open the private key (wrong passphrase?)'); }

  const days = args.days !== undefined ? Number(args.days) : 365;
  const licenseId = args.id || `LIC-${new Date().toISOString().slice(0, 10).replace(/-/g, '')}-${Math.random().toString(36).slice(2, 6).toUpperCase()}`;

  const issued = issueLicense({
    privateKey,
    product: args.product,
    client: args.client || '',
    hwid: args.hwid,
    days,
    edition: args.edition || 'pro',
    licenseId,
  });

  const outFile = args.out || `${args.product}-${issued.payload.h.replace(/[^0-9A-Za-z*]/g, '')}.mft`;
  const delivery = {
    key: issued.key,
    product: args.product,
    client: args.client || '',
    hwid: issued.payload.h,
    edition: issued.payload.ed,
    licenseId,
    issuedAt: new Date(issued.payload.iat * 1000).toISOString(),
    expiresAt: issued.expiresAt ? new Date(issued.expiresAt * 1000).toISOString() : 'perpetual',
  };
  fs.writeFileSync(outFile, JSON.stringify(delivery, null, 2) + '\n');

  console.log('✔ license issued');
  console.log('  client   :', delivery.client || '—');
  console.log('  product  :', delivery.product);
  console.log('  machine  :', delivery.hwid);
  console.log('  expires  :', delivery.expiresAt);
  console.log('  license  :', licenseId);
  console.log('  file     :', outFile);
  console.log('');
  console.log('Send the customer the key text inside that file (or the file itself).');
}

function cmdInspect(args) {
  const file = args._[1] || args.file;
  if (!file) fail('usage: inspect <license file>');
  const raw = fs.readFileSync(file, 'utf8');
  let text = raw;
  if (raw.trim().startsWith('{')) text = JSON.parse(raw).key;
  const parsed = parseKey(text);
  if (!parsed.ok) fail('this file does not contain a Miftah key');
  const payload = JSON.parse(parsed.payloadBytes.toString('utf8'));
  console.log(JSON.stringify({
    ...payload,
    issuedAt: new Date(payload.iat * 1000).toISOString(),
    expiresAt: payload.exp ? new Date(payload.exp * 1000).toISOString() : 'perpetual',
  }, null, 2));
}

function cmdVerify(args) {
  const file = args._[1] || args.file;
  if (!file) fail('usage: verify <license file> --public master.pub.pem --product X --hwid Y');
  const raw = fs.readFileSync(file, 'utf8');
  const text = raw.trim().startsWith('{') ? JSON.parse(raw).key : raw;
  const result = verifyKey({
    key: text,
    publicKey: fs.readFileSync(args.public, 'utf8'),
    product: args.product,
    hwid: args.hwid || getHwid(),
    now: Math.floor(Date.now() / 1000),
  });
  console.log(JSON.stringify({ ok: result.ok, code: result.code, message: result.message, daysLeft: result.daysLeft, client: result.client }, null, 2));
  process.exit(result.ok ? 0 : 2);
}

(async () => {
  const args = parseArgs(process.argv.slice(2));
  const command = args._[0];
  if (command === 'init') return cmdInit(args);
  if (command === 'issue') return cmdIssue(args);
  if (command === 'inspect') return cmdInspect(args);
  if (command === 'verify') return cmdVerify(args);
  if (command === 'hwid') { console.log(getHwid()); return; }
  console.log(`miftah-keygen

  init     --out keys/master                create the master keypair (once)
  issue    --key keys/master.pem --product <code> --client "<name>" --hwid <code> [--days 365] [--out file.mft]
  inspect  <file.mft>                       show what is inside a license
  verify   <file.mft> --public keys/master.pub.pem --product <code> [--hwid <code>]
  hwid                                      print this machine's code
`);
})();
