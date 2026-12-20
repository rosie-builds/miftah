# الإثبات — إيه اللي اشتغل فعلاً

كل الأرقام دي من تشغيل حقيقي على الجهاز، مش من قراءة كود.

## 1. اختبارات المنطق (Node)

```
node --test packages/node/test/*.test.js
# tests 36 / pass 36 / fail 0
```

تغطي: مفتاح سليم، مفتاح فيه مسافات وأسطر، منتهي، قرب ينتهي، تعديل في البيانات، تعديل في التوقيع، بايت متغيّر في التوقيع، توقيع بمفتاح تاني، منتج غلط، جهاز تاني، `*` مفتوح، استخدام قبل تاريخ الإصدار، صيغ تالفة، مفتاح عام غلط، دائم، ترتيب الحقول، وحماية الساعة (٩ حالات) + المدير (١٠ حالات).

## 2. تطابق اللغتين (Rust = Node)

```
cd packages/rust/miftah-verify && cargo test
# 5 tests pass — including "parity: 15 cases matched the Node verifier"
```

`testdata/vectors.json` مولّد من Node، وRust بيقرأ نفس الملف. أي اختلاف في حرف واحد يفشل الاختبار.

## 3. أداة CLI على مفتاح حقيقي

```
$ node cli.js init --out keys/master          → ✔ master key created (AES-256-CBC)
$ node cli.js issue --product nabd-clinic …   → ✔ license issued (expires 2027-12-20)
$ node cli.js verify … --hwid CKYP-…          → ok, 365 يوم
$ node cli.js verify … --hwid AAAA-…          → ERR_HWID
$ miftah-check (Rust) نفس الملف               → ok / ERR_HWID / ERR_EXPIRED
```

## 4. التطبيق الحقيقي: نبض (Electron)

`scripts/license-demo.js` بيشغّل **نفس بوابة الترخيص** اللي في `electron/main.js`، كل حالة من مجلد بيانات فاضي:

| الحالة | المتوقع | النتيجة | صورة |
|---|---|---|---|
| مفيش مفتاح | ERR_NO_KEY | ✅ | `01-license-no-key.png` |
| لصق مفتاح سليم | OK + البرنامج يفتح | ✅ | `02-license-before-activation.png` + `02-app-unlocked.png` |
| منتهي | ERR_EXPIRED | ✅ | `03-license-expired.png` |
| متعدّل فيه | ERR_BAD_SIGNATURE | ✅ | `04-license-tampered.png` |
| جهاز تاني | ERR_HWID | ✅ | `05-license-other-machine.png` |
| منتج تاني | ERR_WRONG_PRODUCT | ✅ | `06-license-wrong-product.png` |
| رجوع الساعة ٦٠ يوم | ERR_CLOCK | ✅ | `07-license-clock-rollback.png` |
| مسح ملف الحالة | لسه شغال (قاعدة البيانات فاكرة) | ✅ | `08-app-unlocked-state-file-deleted.png` |
| قرب ينتهي (٩ أيام) | OK_WARN_EXPIRING + يفتح | ✅ | `09-app-unlocked-expiring.png` |

**9/9 passed** — وملف `results.json` فيه نص الرسالة العربية اللي ظهرت في كل حالة.

## 5. اختبار التكامل مع قاعدة بيانات نبض الحقيقية

```
ELECTRON_RUN_AS_NODE=1 electron scripts/license-smoke.js
# 10 checks passed
```
منها: صف `license_state` بيتكتب فعلًا في `clinic.db`، والمفتاح بيفضل بعد إعادة التشغيل، ومسح الملف المخفي مش بيفتح الباب.

## 6. تطابق Dart (vendor-app) مع Node

```
flutter test
# 11 tests passed
```
أهمهم: مفتاح مولّد بـ Dart طلع **نفس المفتاح بالحرف** اللي Node طلّعه من نفس البذرة (نفس التوقيع بالبايت)، وDart بيتحقق من مفتاح Node.

## 7. vendor-app

```
flutter analyze   → No issues found (٧ تحذيرات قديمة مش من الشغل الجديد)
flutter test      → 11 passed
```
اتضاف: نوع ترخيص Ed25519، توليد/استيراد مفتاح رئيسي، تخزين مشفّر بكلمة سر، عرض المفتاح العام للنسخ، توليد مفتاح للعميل بكلمة سر، وترقية قاعدة البيانات لنسخة ٥.
