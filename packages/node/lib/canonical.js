'use strict';
/*
 * Canonical license payload serialization.
 * The signature is computed over the exact UTF-8 bytes produced here, so every
 * generator (Dart / Node / Rust) must emit the same field order and no spaces.
 */
const FIELD_ORDER = ['v', 'kid', 'p', 'c', 'h', 'iat', 'exp', 'ed', 'id'];

function canonicalPayload(input) {
  const out = {};
  for (const field of FIELD_ORDER) {
    const value = input[field];
    if (value === undefined || value === null) continue;
    out[field] = value;
  }
  return JSON.stringify(out);
}

module.exports = { canonicalPayload, FIELD_ORDER };
