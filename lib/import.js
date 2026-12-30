// バックアップの読み取り。このアプリ、WinAuth、Chrome 拡張 Authenticator の形式を中身から判別する。DOM に依存しない。
// WinAuth: 1行1件の otpauth:// を並べたテキスト。または、それを入れた ZIP（パスワードは従来の ZipCrypto 方式）
// Authenticator: 同様のテキスト。または JSON（暗号化は crypto-js の AES。鍵の作り方が版によって異なる）
import { cleanLabel, normalizeAccount, parseOtpauth } from './otp.js';
import { unseal } from './vault.js';
import { normalizeVault } from './records.js';
import { argon2id } from './argon2.js';

export const MAX_FILE = 5 * 1024 * 1024; // 細工されたファイルで固まらないための上限（展開後も同じ）
const MAX_KEYS = 10;

const WRONG_PASSWORD = 'パスワードが違います';
const UNKNOWN = '対応していない形式か、データが壊れています';
const utf8 = (text) => new TextEncoder().encode(text);
const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);

function requirePassword(password) {
  if (!password) throw new Error('このファイルは暗号化されています。保存時のパスワードを入力してください');
}

// ---- 1件ずつの変換 ----
// 拡張機能は16進数の秘密鍵も扱う。Base32 と両方に読めるときは、拡張機能と同じく Base32 とみなす
function hexToBase32(secret, force = false) {
  let hex = String(secret).replace(/\s/g, '');
  if (!/^[0-9a-f]+$/i.test(hex) || (!force && /^[a-z2-7]+$/i.test(hex))) return secret;
  if (hex.length % 2) hex = hex.endsWith('0') ? hex.slice(0, -1) : `${hex}0`;
  const bits = [...hex].map((c) => parseInt(c, 16).toString(2).padStart(4, '0')).join('');
  return (bits.match(/.{1,5}/g) ?? [])
    .map((b) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[parseInt(b.padEnd(5, '0'), 2)]).join('');
}

// 計算方法が標準と違うものは、誤ったコードを表示しないよう取り込まない
function rejectSpecial(issuer, digits) {
  if (/^steam$/i.test(issuer) && Number(digits) === 5) throw new Error('Steam 独自の方式には未対応です');
  if (/^trion$/i.test(issuer)) throw new Error('Trion 独自の方式には未対応です');
}

function fromLine(line) {
  const uri = line
    // ラベルに ? がそのまま入っていても読めるようにする
    .replace(/^(otpauth:\/\/[a-z]+\/)(.*)(\?secret=.*)$/i, (_, head, label, rest) => head + label.replaceAll('?', '%3F') + rest)
    .replace(/([?&]secret=)([^&]*)/i, (_, key, secret) => key + hexToBase32(secret));
  const params = new URLSearchParams(uri.slice(uri.indexOf('?') + 1));
  rejectSpecial(params.get('issuer') ?? '', params.get('digits'));
  return parseOtpauth(uri);
}

function lineLabel(line, number) {
  const path = /^otpauth:\/\/[a-z]+\/([^?]*)/i.exec(line)?.[1] ?? '';
  let label = path;
  try {
    label = decodeURIComponent(path);
  } catch {
    // 変換できなければ元の文字のまま示す
  }
  return cleanLabel(label) || `${number}行目`;
}

function fromEntry(entry) {
  let type = entry.type;
  let secret = String(entry.secret ?? '');
  const old = /^(blz|bliz|stm)-(.*)$/.exec(secret); // 古い版が種類を表していた接頭辞
  if (old) [type, secret] = [old[1] === 'stm' ? 'steam' : 'battle', old[2]];
  if (type === 'steam') throw new Error('Steam 独自の方式には未対応です');
  if (type === 'hotp' || type === 'hhex') throw new Error('時刻ベース（TOTP）以外の方式には未対応です');
  return normalizeAccount({
    issuer: String(entry.issuer ?? '').split('::')[0], // :: の後ろは、拡張機能が使うサイトの照合用
    name: entry.account,
    secret: hexToBase32(secret, type === 'hex'),
    algorithm: entry.algorithm || undefined,
    digits: type === 'battle' ? 8 : entry.digits || undefined,
    period: type === 'battle' ? 30 : entry.period || undefined,
  });
}

// 読めないものがあっても、残りは取り込めるようにする
function collect(items, convert, label) {
  const accounts = [];
  const skipped = [];
  items.forEach((item, i) => {
    try {
      accounts.push(convert(item));
    } catch (e) {
      skipped.push({ label: label(item, i), reason: e.message });
    }
  });
  return { accounts, skipped };
}

function readLines(text) {
  const lines = text.split(/\r?\n/).map((line, i) => ({ line: line.trim(), number: i + 1 }))
    .filter(({ line }) => line && !line.startsWith('#'));
  if (!lines.some(({ line }) => /^otpauth/i.test(line))) throw new Error(UNKNOWN);
  return collect(lines, ({ line }) => fromLine(line), ({ line, number }) => lineLabel(line, number));
}

// ---- Authenticator の JSON ----
export function md5(input) {
  const length = ((input.length + 8 >> 6) + 1) * 64;
  const padded = new Uint8Array(length);
  padded.set(input);
  padded[input.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setBigUint64(length - 8, BigInt(input.length) * 8n, true);
  const shifts = [[7, 12, 17, 22], [5, 9, 14, 20], [4, 11, 16, 23], [6, 10, 15, 21]];
  const state = Uint32Array.of(0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476);
  for (let at = 0; at < length; at += 64) {
    let [a, b, c, d] = state;
    for (let i = 0; i < 64; i++) {
      const round = i >> 4;
      const f = [(b & c) | (~b & d), (d & b) | (~d & c), b ^ c ^ d, c ^ (b | ~d)][round];
      const g = [i, 5 * i + 1, 3 * i + 5, 7 * i][round] % 16;
      const sum = (a + f + Math.floor(Math.abs(Math.sin(i + 1)) * 2 ** 32) + view.getUint32(at + g * 4, true)) | 0;
      const shift = shifts[round][i % 4];
      [a, d, c, b] = [d, c, b, (b + ((sum << shift) | (sum >>> (32 - shift)))) | 0];
    }
    [a, b, c, d].forEach((value, i) => { state[i] += value; });
  }
  const out = new DataView(new ArrayBuffer(16));
  state.forEach((word, i) => out.setUint32(i * 4, word, true));
  return new Uint8Array(out.buffer);
}

// crypto-js の AES.encrypt(文字列, パスワード) を復号する（OpenSSL 互換の形式）。失敗したら例外
async function decryptCryptoJs(text, passphrase) {
  const box = Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
  if (new TextDecoder().decode(box.subarray(0, 8)) !== 'Salted__') throw new Error(UNKNOWN);
  const seed = [...utf8(passphrase), ...box.subarray(8, 16)];
  const derived = [];
  for (let block = []; derived.length < 48;) {
    block = md5(Uint8Array.from([...block, ...seed]));
    derived.push(...block);
  }
  const bytes = Uint8Array.from(derived);
  const key = await crypto.subtle.importKey('raw', bytes.subarray(0, 32), 'AES-CBC', false, ['decrypt']);
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-CBC', iv: bytes.subarray(32) }, key, box.subarray(16)));
}
const decryptText = async (text, passphrase) => (
  new TextDecoder('utf-8', { fatal: true }).decode(await decryptCryptoJs(text, passphrase))
);

function deriveV3(password, key) {
  if (typeof key.salt !== 'string') throw new Error(UNKNOWN);
  const hash = argon2id(utf8(password), utf8(key.salt), { passes: 2, memory: 19 * 1024, length: 32 });
  return btoa(String.fromCharCode(...hash)).replace(/=+$/, '');
}

async function readExtension(data, password) {
  const { key, enc, hash, ...rest } = data;
  const oldKey = isObject(key) ? key.enc : enc; // 第2版の鍵。直下に置かれたファイルもある
  const keys = new Map();
  const entries = [];
  for (const [id, item] of Object.entries(rest)) {
    if (!isObject(item)) continue;
    if (item.dataType === 'Key') keys.set(item.id, item);
    else if (item.dataType === 'EncOTPStorage' || 'secret' in item) entries.push({ id, ...item });
  }
  if (!entries.length) throw new Error(UNKNOWN);
  if (keys.size > MAX_KEYS) throw new Error(UNKNOWN);
  entries.sort((a, b) => (Number(a.index) || 0) - (Number(b.index) || 0));

  const encrypted = entries.some((e) => e.dataType === 'EncOTPStorage' || e.encrypted);
  if (encrypted) requirePassword(password);
  const phrases = new Map(); // 鍵の導出は重いので、鍵ごとに1回だけ行う
  const opened = [];
  for (const entry of entries) {
    try {
      if (entry.dataType === 'EncOTPStorage') {
        const { keyId } = entry;
        if (!keys.has(keyId)) throw new Error(UNKNOWN);
        if (!phrases.has(keyId)) phrases.set(keyId, deriveV3(password, keys.get(keyId)));
        opened.push(JSON.parse(await decryptText(entry.data, phrases.get(keyId))));
      } else if (entry.encrypted) {
        if (!phrases.has('')) {
          const raw = oldKey && await decryptCryptoJs(oldKey, password);
          phrases.set('', raw ? [...raw].map((b) => b.toString(16).padStart(2, '0')).join('') : password);
        }
        const secret = await decryptText(entry.secret, phrases.get(''));
        if (!/^((blz|bliz|stm)-)?[a-z0-9\s=-]+$/i.test(secret)) throw new Error(WRONG_PASSWORD);
        opened.push({ ...entry, secret });
      } else {
        opened.push(entry);
      }
    } catch {
      opened.push(null);
    }
  }
  if (opened.every((entry) => entry === null)) throw new Error(WRONG_PASSWORD);
  const label = (entry, i) => (
    cleanLabel([entry?.issuer, entry?.account].filter(Boolean).join(' ')) || `${i + 1}件目`
  );
  return {
    encrypted,
    ...collect(opened, (entry) => {
      if (!isObject(entry)) throw new Error('復号できませんでした');
      return fromEntry(entry);
    }, label),
  };
}

// ---- ZIP ----
const CRC_TABLE = Uint32Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let i = 0; i < 8; i++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c;
});
const crcStep = (crc, byte) => CRC_TABLE[(crc ^ byte) & 0xff] ^ (crc >>> 8);
const crc32 = (bytes) => ~bytes.reduce(crcStep, -1) >>> 0;

function decryptZip(data, password) {
  let [a, b, c] = [0x12345678, 0x23456789, 0x34567890];
  const update = (byte) => {
    a = crcStep(a, byte);
    b = (Math.imul(b + (a & 0xff), 134775813) + 1) | 0;
    c = crcStep(c, b >>> 24);
  };
  utf8(password).forEach(update);
  return data.map((byte) => {
    const t = (c | 2) & 0xffff;
    const plain = byte ^ ((Math.imul(t, t ^ 1) >>> 8) & 0xff);
    update(plain);
    return plain;
  }).subarray(12); // 先頭12バイトは乱数
}

async function inflate(data) {
  const reader = new Blob([data]).stream().pipeThrough(new DecompressionStream('deflate-raw')).getReader();
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > MAX_FILE) {
      await reader.cancel();
      throw new Error('ファイルが大きすぎます');
    }
    chunks.push(value);
  }
  return new Uint8Array(await new Blob(chunks).arrayBuffer());
}

function zipEntries(bytes) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let end = bytes.length - 22;
  while (end >= 0 && view.getUint32(end, true) !== 0x06054b50) end--;
  if (end < 0) throw new Error(UNKNOWN);
  const entries = [];
  let at = view.getUint32(end + 16, true);
  for (let i = view.getUint16(end + 10, true); i > 0; i--) {
    if (view.getUint32(at, true) !== 0x02014b50) throw new Error(UNKNOWN);
    const nameLength = view.getUint16(at + 28, true);
    const local = view.getUint32(at + 42, true);
    const start = local + 30 + view.getUint16(local + 26, true) + view.getUint16(local + 28, true);
    entries.push({
      name: new TextDecoder().decode(bytes.subarray(at + 46, at + 46 + nameLength)),
      encrypted: (view.getUint16(at + 8, true) & 1) === 1,
      method: view.getUint16(at + 10, true),
      crc: view.getUint32(at + 16, true),
      data: bytes.subarray(start, start + view.getUint32(at + 20, true)),
    });
    at += 46 + nameLength + view.getUint16(at + 30, true) + view.getUint16(at + 32, true);
  }
  return entries;
}

async function readZip(bytes, password) {
  let entry;
  try {
    entry = zipEntries(bytes).find(({ name }) => /\.txt$/i.test(name));
  } catch {
    throw new Error(UNKNOWN); // 範囲外の読み取りなど
  }
  if (!entry) throw new Error('ZIP の中に WinAuth のテキストファイルが見つかりません');
  const { encrypted, method, crc } = entry;
  if (method !== 0 && method !== 8) throw new Error('この ZIP の圧縮・暗号化方式には未対応です');
  if (encrypted) requirePassword(password);
  const data = encrypted ? decryptZip(entry.data, password) : entry.data;
  let plain = data;
  if (method === 8) {
    plain = await inflate(data).catch((e) => {
      throw e instanceof TypeError ? new Error(encrypted ? WRONG_PASSWORD : UNKNOWN) : e;
    });
  }
  if (crc32(plain) !== crc) throw new Error(encrypted ? WRONG_PASSWORD : UNKNOWN);
  return { encrypted, ...readLines(new TextDecoder().decode(plain)) };
}

// ---- 入口 ----
// 戻り値の skipped は取り込めなかったものの { label, reason }、encrypted は元のファイルが暗号化されていたか
export async function readBackup(bytes, password) {
  if (bytes.length > MAX_FILE) throw new Error('ファイルが大きすぎます');
  if (bytes[0] === 0x50 && bytes[1] === 0x4b) return readZip(bytes, password);
  const text = new TextDecoder().decode(bytes);
  if (/^\s*-----BEGIN PGP/.test(text)) {
    throw new Error('PGP で暗号化したファイルには未対応です。WinAuth でパスワード付きの ZIP として書き出してください');
  }
  if (/<WinAuth[\s>]/.test(text.slice(0, 1000))) {
    throw new Error('WinAuth の設定ファイルは読めません。WinAuth の「Export」で書き出したファイルを選んでください');
  }
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    return { encrypted: false, ...readLines(text) };
  }
  if (!isObject(data)) throw new Error(UNKNOWN);
  if (!('format' in data)) return readExtension(data, password);
  requirePassword(password);
  // このアプリのバックアップに不正な項目があれば、1件も取り込まない
  const { accounts } = await normalizeVault(await unseal(password, text));
  return { encrypted: true, accounts, skipped: [] };
}
