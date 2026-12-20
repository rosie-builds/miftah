# Demo — نبض (n abd-clinic)

`nabd-clinic-license.patch` هو الفرق بالكامل بين نبض الأصلي والنسخة اللي فيها بوابة الترخيص:

```
electron/miftah/            مكتبة التحقق (منسوخة من packages/node — بدون كود التوليد)
electron/license/gate.js    البوابة: بتفحص قبل ما تفتح نافذة العيادة، وبتعيد الفحص كل ٣٠ دقيقة
electron/license/license.html  شاشة التفعيل العربية (رقم الجهاز + لصق المفتاح + رسائل الأخطاء)
electron/license/state-store.js  تخزين وقت الحالة في قاعدة البيانات
electron/license/config.js  كود المنتج + تاريخ البناء
scripts/license-demo.js     ٩ حالات حقيقية + صور
scripts/license-smoke.js    ١٠ فحوصات تكامل مع قاعدة البيانات
```

## التشغيل

```bash
# 1. ملفات ترخيص للتجربة (المفتاح الخاص بره الريبو)
MIFTAH_PASSPHRASE=... HWID=<رقم الجهاز> node demo/make-fixtures.js

# 2. في نسخة نبض
LICENSE_FIXTURES=<repo>/demo/fixtures xvfb-run -a ./node_modules/.bin/electron scripts/license-demo.js
ELECTRON_RUN_AS_NODE=1 ./node_modules/.bin/electron scripts/license-smoke.js
```

الصور والنتائج في `docs/evidence/nabd/`.
