// Сурагчдын жагсаалтыг шифрлэсэн файл үүсгэнэ (Багшийн хяналт → «Сурагчдын жагсаалт»-аар Firebase-д оруулна). Нэр, мэйл ил бичигдэхгүй: бичлэг бүр зөвхөн өөрийн мэйлээр тайлагдана.
//   pdftotext -layout жагсаалт.pdf list.txt && node tools/build-students.js list.txt suragchid.json
// Эх жагсаалт, үүсгэсэн файлын алийг нь ч энэ нийтийн repo-д бүү оруул.
const fs = require('fs'), { subtle } = require('crypto').webcrypto;
const crypto = require('crypto');
const ITER = 300000, enc = new TextEncoder();
(async () => {
    const rows = [], bad = [];
    let expected = 0;
    fs.readFileSync(process.argv[2], 'utf8').split('\n').forEach(l => {
        l = l.replace(/\f/g, '').trim();
        const h = l.match(/^Нийт (\d+) сурагч/); if (h) expected += +h[1];
        if (!l.includes('@')) return;
        const m = l.match(/^\d+\s{2,}(\S.*?)\s{2,}(\S.*?)\s{2,}(\S+)\s+(\S+@\S+)$/);
        if (m) rows.push({ last: m[1], first: m[2], cls: m[3], email: m[4].toLowerCase() }); else bad.push(l);
    });
    if (bad.length || rows.length !== expected || new Set(rows.map(r => r.email)).size !== rows.length)
        throw new Error(`Жагсаалт таарахгүй байна: ${rows.length} / ${expected}, уншигдаагүй ${bad.length}`);
    const salt = crypto.randomBytes(16).toString('hex');
    const list = await Promise.all(rows.map(async r => {
        const base = await subtle.importKey('raw', enc.encode(r.email), 'PBKDF2', false, ['deriveBits']);
        const bits = Buffer.from(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(salt), iterations: ITER }, base, 512));
        const key = await subtle.importKey('raw', bits.subarray(32), 'AES-GCM', false, ['encrypt']);
        const text = Buffer.alloc(128, 32);
        Buffer.from([r.last, r.first, r.cls].join('|')).copy(text);
        // Түлхүүр бүр нэг л удаа ашиглагддаг тул тогтмол iv аюулгүй
        return [bits.subarray(0, 12).toString('base64'), Buffer.from(await subtle.encrypt({ name: 'AES-GCM', iv: new Uint8Array(12) }, key, text)).toString('base64')];
    }));
    list.sort((a, b) => a[0] < b[0] ? -1 : 1);
    // h: Firestore-ийн дүрэм сурагчийг шалгах хэш (зөвхөн багш уншина)
    fs.writeFileSync(process.argv[3], JSON.stringify({ salt, iter: ITER, list: Object.fromEntries(list), h: rows.map(r => crypto.createHash('sha256').update(r.email).digest('hex')).sort() }));
    console.log(rows.length + ' сурагч бичигдлээ');
})().catch(e => { console.error(e.message); process.exit(1); });
