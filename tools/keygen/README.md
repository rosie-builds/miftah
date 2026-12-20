# miftah-keygen

البديل السطري للواجهة (vendor-app). بيشتغل على ويندوز لو Node.js متسطّب.

```bat
node cli.js init --out keys\master
node cli.js issue --key keys\master.pem --product nabd-clinic --client "عيادة النور" --hwid 7K3M-9QX2-4BZ8-ND5T --days 365
node cli.js inspect nabd-clinic-7K3M9QX24BZ8ND5T.mft
```
أو من نفس المجلد: `miftah-keygen.bat issue --key keys\master.pem ...`

- المفتاح الخاص بيتخزن مشفّر بـ passphrase (AES-256-CBC / PKCS#8). من غيره محدش يقدر يولّد مفاتيح.
- `MIFTAH_PASSPHRASE` environment variable بيخليك تشغّل الأداة من غير ما تكتب الباسورد كل مرة (مش مستحسن على جهاز مشترك).
