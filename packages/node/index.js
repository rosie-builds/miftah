'use strict';
const { Miftah } = require('./lib/manager');
const { verifyKey, normalizeHwid } = require('./lib/verify');
const { getHwid, sameHwid } = require('./lib/hwid');
const { ClockGuard } = require('./lib/clockguard');
const { FileStore, RegistryStore, DbStore, MemoryStore } = require('./lib/stores');
const { encodeKey, parseKey, PREFIX } = require('./lib/key');
const { canonicalPayload, FIELD_ORDER } = require('./lib/canonical');
const { MESSAGES, message } = require('./lib/messages');

module.exports = {
  Miftah, verifyKey, normalizeHwid, getHwid, sameHwid, ClockGuard,
  FileStore, RegistryStore, DbStore, MemoryStore,
  encodeKey, parseKey, PREFIX, canonicalPayload, FIELD_ORDER,
  MESSAGES, message,
};
