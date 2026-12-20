// Miftah — license issuing and verification in pure Dart.
//
// This is the vendor-side half used by the vendor-app (Flutter). Customer
// builds ship the public key only; the private seed lives encrypted on the
// vendor machine. Behaviour is byte-identical to packages/node and
// packages/rust: the same payload string, the same Ed25519 signature, the same
// status codes (test/miftah_service_test.dart pins this against a Node-issued key).

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

class MiftahResult {
  final bool ok;
  final String code;
  final String message;
  final Map<String, dynamic>? payload;
  final int? daysLeft;
  final int? expiresAt;
  final int? graceLeftSeconds;

  const MiftahResult({
    required this.ok,
    required this.code,
    required this.message,
    this.payload,
    this.daysLeft,
    this.expiresAt,
    this.graceLeftSeconds,
  });

  String get client => (payload?['c'] ?? '').toString();
}

class MiftahService {
  static const String prefix = 'MFT1';
  static const int clockTolerance = 6 * 3600;
  static const int warnDays = 4;          // إشعار كل يوم في آخر ٤ أيام
  static const int graceSeconds = 86400;  // يوم سماح واحد بعد الانتهاء

  /// Field order is part of the format: the signature covers these exact bytes.
  static const List<String> fieldOrder = ['v', 'kid', 'p', 'c', 'h', 'iat', 'exp', 'ed', 'id'];

  static const Map<String, String> _messages = {
    'OK': 'الترخيص ساري',
    'OK_WARN_EXPIRING': 'الاشتراك هينتهي بعد {days} يوم. للتجديد يرجى التوجه للمطور',
    'OK_GRACE': 'انتهى الاشتراك. عندك يوم سماح واحد بس. للتجديد يرجى التوجه للمطور',
    'ERR_NO_KEY': 'مفيش مفتاح تفعيل على الجهاز ده. ابعت رقم الجهاز للمطوّر وهو يبعتلك المفتاح.',
    'ERR_MALFORMED': 'صيغة المفتاح غير صحيحة. تأكد إنك نسخت المفتاح كامل من غير ما ينقص حرف.',
    'ERR_VERSION': 'المفتاح ده بصيغة قديمة مش مدعومة في النسخة الحالية. اطلب مفتاح جديد.',
    'ERR_BAD_SIGNATURE': 'المفتاح غير صالح أو اتعدّل فيه. اطلب مفتاح جديد من المطوّر.',
    'ERR_WRONG_PRODUCT': 'المفتاح ده لنظام تاني ({product}). كل نظام له مفتاحه.',
    'ERR_HWID': 'المفتاح ده مسجّل على جهاز تاني. ابعت رقم الجهاز الحالي للمطوّر.',
    'ERR_EXPIRED': 'انتهى الاشتراك في {date}. للتجديد يرجى التوجه للمطور',
    'ERR_NOT_YET': 'تاريخ الجهاز أقدم من تاريخ إصدار المفتاح. ظبط التاريخ والوقت.',
    'ERR_CLOCK': 'تاريخ الجهاز رجع لورا. ظبط التاريخ والوقت على الجهاز وبعدها افتح البرنامج.',
    'ERR_STATE_TAMPER': 'بيانات الترخيص على الجهاز اتعدّلت. تواصل مع المطوّر.',
  };

  static String messageFor(String code, {Map<String, String> params = const {}}) {
    var text = _messages[code] ?? 'خطأ غير معروف في الترخيص.';
    params.forEach((key, value) => text = text.replaceAll('{$key}', value));
    return text;
  }

  // ── Canonical payload ─────────────────────────────────────────────
  static String canonicalPayload(Map<String, Object?> payload) {
    final parts = <String>[];
    for (final field in fieldOrder) {
      if (!payload.containsKey(field)) continue;
      final value = payload[field];
      if (value == null) continue;
      if (value is int) {
        parts.add('"$field":$value');
      } else {
        parts.add('"$field":"${_escape(value.toString())}"');
      }
    }
    return '{${parts.join(',')}}';
  }

  static String _escape(String value) {
    final buffer = StringBuffer();
    for (final rune in value.runes) {
      switch (rune) {
        case 0x22: buffer.write(r'\"'); break;
        case 0x5C: buffer.write(r'\\'); break;
        case 0x08: buffer.write(r'\b'); break;
        case 0x0C: buffer.write(r'\f'); break;
        case 0x0A: buffer.write(r'\n'); break;
        case 0x0D: buffer.write(r'\r'); break;
        case 0x09: buffer.write(r'\t'); break;
        default:
          if (rune < 0x20) {
            buffer.write('\\u${rune.toRadixString(16).padLeft(4, '0')}');
          } else {
            buffer.writeCharCode(rune);
          }
      }
    }
    return buffer.toString();
  }

  // ── Base64url ─────────────────────────────────────────────────────
  static String _b64u(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

  static Uint8List _unb64u(String text) {
    final normalized = text.replaceAll('-', '+').replaceAll('_', '/');
    final padded = normalized + '=' * ((4 - normalized.length % 4) % 4);
    return base64.decode(padded);
  }

  // ── Issuing ───────────────────────────────────────────────────────
  static Future<Map<String, Object?>> issue({
    required Uint8List seed,
    required String product,
    required String client,
    required String hwid,
    int days = 365,
    String edition = 'pro',
    String licenseId = '',
    int? iat,
    int? exp,
  }) async {
    final issuedAt = iat ?? DateTime.now().millisecondsSinceEpoch ~/ 1000;
    final expiry = exp ?? (days > 0 ? issuedAt + days * 86400 : 0);
    final payload = <String, Object?>{
      'v': 2,
      'kid': 'm1',
      'p': product,
      'c': client,
      'h': hwid.trim().toUpperCase(),
      'iat': issuedAt,
      'exp': expiry,
      'ed': edition,
      'id': licenseId,
    };
    final payloadString = canonicalPayload(payload);
    final algorithm = Ed25519();
    final keyPair = await algorithm.newKeyPairFromSeed(seed);
    final signature = await algorithm.sign(utf8.encode(payloadString), keyPair: keyPair);
    return {
      'key': '$prefix.${_b64u(utf8.encode(payloadString))}.${_b64u(signature.bytes)}',
      'payload': payload,
      'expiresAt': expiry,
      'payloadString': payloadString,
    };
  }

  // ── Verification ──────────────────────────────────────────────────
  static Future<MiftahResult> verify({
    required String key,
    required List<int> publicKeyBytes,
    required String product,
    required String hwid,
    int? now,
  }) async {
    final current = now ?? DateTime.now().millisecondsSinceEpoch ~/ 1000;
    final cleaned = key.replaceAll(RegExp(r'\s+'), '');
    if (cleaned.isEmpty) {
      return MiftahResult(ok: false, code: 'ERR_NO_KEY', message: messageFor('ERR_NO_KEY'));
    }
    final parts = cleaned.split('.');
    if (parts.length != 3 || parts[0].toUpperCase() != prefix) {
      return MiftahResult(ok: false, code: 'ERR_MALFORMED', message: messageFor('ERR_MALFORMED'));
    }
    Uint8List payloadBytes;
    Uint8List signatureBytes;
    try {
      payloadBytes = _unb64u(parts[1]);
      signatureBytes = _unb64u(parts[2]);
    } catch (_) {
      return MiftahResult(ok: false, code: 'ERR_MALFORMED', message: messageFor('ERR_MALFORMED'));
    }
    if (signatureBytes.length != 64 || payloadBytes.isEmpty) {
      return MiftahResult(ok: false, code: 'ERR_MALFORMED', message: messageFor('ERR_MALFORMED'));
    }

    final algorithm = Ed25519();
    final signature = Signature(signatureBytes,
        publicKey: SimplePublicKey(publicKeyBytes, type: KeyPairType.ed25519));
    final valid = await algorithm.verify(payloadBytes, signature: signature);
    if (!valid) {
      return MiftahResult(ok: false, code: 'ERR_BAD_SIGNATURE', message: messageFor('ERR_BAD_SIGNATURE'));
    }

    Map<String, dynamic> payload;
    try {
      payload = jsonDecode(utf8.decode(payloadBytes)) as Map<String, dynamic>;
    } catch (_) {
      return MiftahResult(ok: false, code: 'ERR_MALFORMED', message: messageFor('ERR_MALFORMED'));
    }

    if (payload['v'] != 2) {
      return MiftahResult(ok: false, code: 'ERR_VERSION', message: messageFor('ERR_VERSION'), payload: payload);
    }
    if (product.isNotEmpty && payload['p'] != product) {
      return MiftahResult(
        ok: false,
        code: 'ERR_WRONG_PRODUCT',
        message: messageFor('ERR_WRONG_PRODUCT', params: {'product': '${payload['p']}'}),
        payload: payload,
      );
    }
    final floating = '${payload['h']}' == '*';
    if (!floating && _normalizeHwid('${payload['h']}') != _normalizeHwid(hwid)) {
      return MiftahResult(ok: false, code: 'ERR_HWID', message: messageFor('ERR_HWID'), payload: payload);
    }
    final issuedAt = int.tryParse('${payload['iat']}') ?? 0;
    final expiresAt = int.tryParse('${payload['exp']}') ?? 0;
    if (issuedAt > 0 && current + clockTolerance < issuedAt) {
      return MiftahResult(ok: false, code: 'ERR_NOT_YET', message: messageFor('ERR_NOT_YET'), payload: payload);
    }
    if (expiresAt > 0 && current > expiresAt + graceSeconds) {
      final date = DateTime.fromMillisecondsSinceEpoch(expiresAt * 1000, isUtc: true)
          .toIso8601String()
          .substring(0, 10);
      return MiftahResult(
        ok: false,
        code: 'ERR_EXPIRED',
        message: messageFor('ERR_EXPIRED', params: {'date': date}),
        payload: payload,
        expiresAt: expiresAt,
      );
    }

    if (expiresAt > 0 && current > expiresAt) {
      // داخل يوم السماح: البرنامج بيفتح، ومعاه إشعار واضح.
      return MiftahResult(
        ok: true,
        code: 'OK_GRACE',
        message: messageFor('OK_GRACE'),
        payload: payload,
        daysLeft: 0,
        expiresAt: expiresAt,
        graceLeftSeconds: expiresAt + graceSeconds - current,
      );
    }

    final daysLeft = expiresAt > 0 ? ((expiresAt - current) / 86400).ceil() : null;
    final code = (daysLeft != null && daysLeft <= warnDays) ? 'OK_WARN_EXPIRING' : 'OK';
    return MiftahResult(
      ok: true,
      code: code,
      message: messageFor(code, params: {'days': '$daysLeft'}),
      payload: payload,
      daysLeft: daysLeft,
      expiresAt: expiresAt,
    );
  }

  static String _normalizeHwid(String value) =>
      value.replaceAll(RegExp(r'[^0-9A-Za-z]'), '').toUpperCase();

  // ── Master keys ───────────────────────────────────────────────────
  static Future<Map<String, Uint8List>> generateMasterKey() async {
    final algorithm = Ed25519();
    final keyPair = await algorithm.newKeyPair();
    final seed = await keyPair.extractPrivateKeyBytes();
    final publicKey = await keyPair.extractPublicKey();
    return {
      'seed': Uint8List.fromList(seed),
      'publicKey': Uint8List.fromList(publicKey.bytes),
    };
  }

  static const List<int> _spkiPrefix = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
  ];

  static String publicKeyPem(List<int> publicKeyBytes) {
    if (publicKeyBytes.length != 32) {
      throw ArgumentError('Ed25519 public key must be 32 bytes');
    }
    final der = Uint8List.fromList([..._spkiPrefix, ...publicKeyBytes]);
    final body = base64.encode(der);
    final lines = <String>[];
    for (var i = 0; i < body.length; i += 64) {
      lines.add(body.substring(i, i + 64 > body.length ? body.length : i + 64));
    }
    return '-----BEGIN PUBLIC KEY-----\n${lines.join('\n')}\n-----END PUBLIC KEY-----\n';
  }

  static Uint8List publicKeyFromPem(String pem) {
    final body = pem
        .split('\n')
        .where((line) => !line.trimLeft().startsWith('-----'))
        .join()
        .trim();
    final der = base64.decode(body);
    if (der.length != 44 || !_startsWith(der, _spkiPrefix)) {
      throw const FormatException('not an Ed25519 public key (expected SubjectPublicKeyInfo)');
    }
    return Uint8List.fromList(der.sublist(12));
  }

  /// Reads the 32-byte seed from an unencrypted PKCS#8 PEM
  /// ("-----BEGIN PRIVATE KEY-----", as exported by miftah-keygen / OpenSSL).
  static Uint8List seedFromPem(String pem) {
    if (pem.contains('ENCRYPTED')) {
      throw const FormatException(
          'المفتاح مشفّر بكلمة سر — استورد نسخة غير مشفرة أو ولّد مفتاح جديد من التطبيق');
    }
    final body = pem
        .split('\n')
        .where((line) => !line.trimLeft().startsWith('-----'))
        .join()
        .trim();
    final der = base64.decode(body);
    const pkcs8Prefix = [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
    if (der.length == 32) return Uint8List.fromList(der); // raw seed file
    if (der.length != 48 || !_startsWith(der, pkcs8Prefix)) {
      throw const FormatException('صيغة المفتاح غير معروفة (متوقع PKCS#8 Ed25519)');
    }
    return Uint8List.fromList(der.sublist(16));
  }

  static Future<Uint8List> derivePublicKey(Uint8List seed) async {
    final keyPair = await Ed25519().newKeyPairFromSeed(seed);
    final publicKey = await keyPair.extractPublicKey();
    return Uint8List.fromList(publicKey.bytes);
  }

  static bool _startsWith(List<int> data, List<int> prefix) {
    if (data.length < prefix.length) return false;
    for (var i = 0; i < prefix.length; i++) {
      if (data[i] != prefix[i]) return false;
    }
    return true;
  }

  // ── Encrypted storage on the vendor machine ───────────────────────
  static const String encPrefix = 'MFENC1';

  static Future<String> encryptSeed(Uint8List seed, String passphrase) async {
    final salt = _randomBytes(16);
    final key = await _deriveKey(passphrase, salt);
    final algorithm = AesGcm.with256bits();
    final nonce = algorithm.newNonce();
    final box = await algorithm.encrypt(seed, secretKey: key, nonce: nonce);
    return [
      encPrefix,
      base64.encode(salt),
      base64.encode(nonce),
      base64.encode(box.cipherText),
      base64.encode(box.mac.bytes),
    ].join(':');
  }

  static Future<Uint8List> decryptSeed(String blob, String passphrase) async {
    final parts = blob.split(':');
    if (parts.length != 5 || parts[0] != encPrefix) {
      throw const FormatException('صيغة المفتاح المشفّر غير معروفة');
    }
    final salt = base64.decode(parts[1]);
    final nonce = base64.decode(parts[2]);
    final cipherText = base64.decode(parts[3]);
    final mac = Mac(base64.decode(parts[4]));
    final key = await _deriveKey(passphrase, salt);
    final algorithm = AesGcm.with256bits();
    final clear = await algorithm.decrypt(
      SecretBox(cipherText, nonce: nonce, mac: mac),
      secretKey: key,
    );
    return Uint8List.fromList(clear);
  }

  static Future<SecretKey> _deriveKey(String passphrase, List<int> salt) {
    final pbkdf2 = Pbkdf2(
      macAlgorithm: Hmac.sha256(),
      iterations: 150000,
      bits: 256,
    );
    return pbkdf2.deriveKeyFromPassword(password: passphrase, nonce: salt);
  }

  static Uint8List _randomBytes(int length) {
    final random = Random.secure();
    return Uint8List.fromList(List<int>.generate(length, (_) => random.nextInt(256)));
  }
}
