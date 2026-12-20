# حالة الشغل — vendor-app (آخر تحديث: 2026-12-20 16:38)

## خلص واتشيك
- نظام الترخيص الموحّد (Node 36/36، Rust 5/5 مع تطابق، Dart 11/11) + تجربة نبض 9/9 + تكامل 10/10.
- vendor-app: Ed25519 افتراضي، اختيار المدة الكامل (أيام/شهور تقويمية/تاريخ/دائم) — 16/16 اختبار.
- flavor: `BUILD_FLAVOR=customer` (الافتراضي vendor) + `BuildConfig` (العلامة + ثوابت دورة الانتهاء).
- حماية: منع حذف نظام عليه عملاء.
- workflow ثلاث منصات: `.github/workflows/build-all.yml` (متجربش).

## فاضل بالترتيب
1. بند ١ باقي: أيقونة/لون للنظام + حذف من داخل شاشة النظام + تأكيد مزدوج.
2. بند ٣: جاردات `BuildConfig.isVendor` في home/system_detail/add_client + شاشة تفعيل للعميل.
3. بند ٤: `BuildConfig.brandLine` في شاشة التفعيل + «حول» + هيدر.
4. بند ٢: مانيفست تحديث موقّع Ed25519 + sha256 + زر إعدادات + جرس.
5. بند ٥: دورة الانتهاء (٤ أيام إشعار + يوم سماح + رسالة التجديد) في Node/Rust/Dart + الـ vectors.
6. سكرينشوتس: بناء لينكس GTK + xvfb + صور.

## افتراضات محمد (ماشي عليها)
365 يوم افتراضي، قفل التطبيق بكلمة سر عند الفتح (بخيار تعطيل)، ECDSA/HMAC تحت «متقدم».

## مسارات
- الريبو: `~/work/miftah` (git، 56+ ملف) — zip في `/downloads/miftah-license-repo.zip`
- التطبيق: `~/work/vendor-app` — patch في `miftah/demo/vendor-app-ed25519.patch`
- نبض: `~/work/nabd-clinic` — patch في `miftah/demo/nabd-clinic-license.patch`
- أدوات: Flutter في `~/flutter`، Rust في `~/.cargo`، Node 22
