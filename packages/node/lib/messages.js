'use strict';
/*
 * Status codes and the Arabic text shown to the customer.
 * Every message says what happened and what to do next.
 */
const MESSAGES = {
  OK: 'الترخيص ساري',
  OK_WARN_EXPIRING: 'الاشتراك هينتهي بعد {days} يوم. للتجديد يرجى التوجه للمطور',
  OK_GRACE: 'انتهى الاشتراك. عندك يوم سماح واحد بس. للتجديد يرجى التوجه للمطور',
  ERR_NO_KEY: 'مفيش مفتاح تفعيل على الجهاز ده. ابعت رقم الجهاز للمطوّر وهو يبعتلك المفتاح.',
  ERR_MALFORMED: 'صيغة المفتاح غير صحيحة. تأكد إنك نسخت المفتاح كامل من غير ما ينقص حرف.',
  ERR_VERSION: 'المفتاح ده بصيغة قديمة مش مدعومة في النسخة الحالية. اطلب مفتاح جديد.',
  ERR_BAD_SIGNATURE: 'المفتاح غير صالح أو اتعدّل فيه. اطلب مفتاح جديد من المطوّر.',
  ERR_WRONG_PRODUCT: 'المفتاح ده لنظام تاني ({product}). كل نظام له مفتاحه.',
  ERR_HWID: 'المفتاح ده مسجّل على جهاز تاني. ابعت رقم الجهاز الحالي للمطوّر.',
  ERR_EXPIRED: 'انتهى الاشتراك في {date}. للتجديد يرجى التوجه للمطور',
  ERR_NOT_YET: 'تاريخ الجهاز أقدم من تاريخ إصدار المفتاح. ظبط التاريخ والوقت.',
  ERR_CLOCK: 'تاريخ الجهاز رجع لورا. ظبط التاريخ والوقت على الجهاز وبعدها افتح البرنامج.',
  ERR_STATE_TAMPER: 'بيانات الترخيص على الجهاز اتعدّلت. تواصل مع المطوّر.',
  ERR_NO_PUBLIC_KEY: 'النسخة دي من البرنامج مش متظبطة للترخيص. تواصل مع المطوّر.',
  ERR_IO: 'مش قادر أقرا بيانات الترخيص. تواصل مع المطوّر.',
};

function message(code, params = {}) {
  let text = MESSAGES[code] || 'خطأ غير معروف في الترخيص.';
  for (const [key, value] of Object.entries(params)) {
    text = text.split('{' + key + '}').join(String(value));
  }
  return text;
}

module.exports = { MESSAGES, message };
