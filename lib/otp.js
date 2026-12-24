// TOTP (RFC 6238) と otpauth:// URI の処理。DOM に依存しない。
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const MAX_LABEL = 200;
const MAX_SECRET = 1024;
const ALGORITHMS = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' };

export function cleanSecret(text) {
  return String(text).toUpperCase().replace(/[\s-]/g, '').replace(/=+$/, '');
}

export function decodeBase32(text) {
  const clean = cleanSecret(text);
  const out = [];
  let buffer = 0;
  let bits = 0;
  for (const char of clean) {
    const value = ALPHABET.indexOf(char);
    if (value < 0) throw new Error('秘密鍵に使えない文字が含まれています（A〜Z と 2〜7 のみ）');
    buffer = ((buffer << 5) | value) & 0xfff;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((buffer >> bits) & 0xff);
    }
  }
  if (!out.length) throw new Error('秘密鍵を入力してください');
  return new Uint8Array(out);
}

// 制御文字・不可視文字・文字の並びを反転させる文字を除く（細工された QR によるサービス名の偽装対策）
export function cleanLabel(value) {
  return String(value ?? '').replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').trim().slice(0, MAX_LABEL);
}

// QR・手入力・バックアップのどこから来たデータも、必ずここで検証する。
export function normalizeAccount(input) {
  if (input === null || typeof input !== 'object') throw new Error('アカウントのデータが正しくありません');
  const secret = cleanSecret(input.secret ?? '');
  if (secret.length > MAX_SECRET) throw new Error('秘密鍵が長すぎます');
  decodeBase32(secret);
  const algorithm = String(input.algorithm ?? 'SHA1').toUpperCase().replace('-', '');
  if (!Object.hasOwn(ALGORITHMS, algorithm)) throw new Error(`未対応のアルゴリズムです: ${algorithm}`);
  const digits = Number(input.digits ?? 6);
  if (![6, 7, 8].includes(digits)) throw new Error('桁数は 6〜8 のみ対応しています');
  const period = Number(input.period ?? 30);
  if (!Number.isInteger(period) || period < 1 || period > 3600) throw new Error('更新間隔が正しくありません');
  const issuer = cleanLabel(input.issuer);
  const name = cleanLabel(input.name);
  if (!issuer && !name) throw new Error('サービス名かアカウント名を入力してください');
  return { issuer, name, secret, algorithm, digits, period };
}

export function parseOtpauth(uri) {
  const text = String(uri).trim();
  if (/^otpauth-migration:/i.test(text)) {
    throw new Error('Google Authenticator の一括エクスポート用 QR には未対応です。各サービスの設定画面の QR を使ってください');
  }
  const match = /^otpauth:\/\/([a-z]+)\/([^?]*)\?(.*)$/i.exec(text);
  if (!match) throw new Error('認証アプリ用の QR コードではありません');
  if (match[1].toLowerCase() !== 'totp') throw new Error('時刻ベース（TOTP）以外の方式には未対応です');
  let label;
  try {
    label = decodeURIComponent(match[2]);
  } catch {
    label = match[2];
  }
  const params = new URLSearchParams(match[3]);
  const colon = label.indexOf(':');
  return normalizeAccount({
    issuer: params.get('issuer') || (colon >= 0 ? label.slice(0, colon) : ''),
    name: colon >= 0 ? label.slice(colon + 1) : label,
    secret: params.get('secret') ?? '',
    algorithm: params.get('algorithm') ?? undefined,
    digits: params.get('digits') ?? undefined,
    period: params.get('period') ?? undefined,
  });
}

export function counterAt(period, now = Date.now()) {
  return Math.floor(now / 1000 / period);
}

export async function generateCode({ secret, algorithm, digits }, counter) {
  const key = await crypto.subtle.importKey(
    'raw', decodeBase32(secret), { name: 'HMAC', hash: ALGORITHMS[algorithm] }, false, ['sign'],
  );
  const message = new DataView(new ArrayBuffer(8));
  message.setBigUint64(0, BigInt(counter));
  const mac = new DataView(await crypto.subtle.sign('HMAC', key, message.buffer));
  const offset = mac.getUint8(mac.byteLength - 1) & 0xf;
  const number = mac.getUint32(offset) & 0x7fffffff;
  return String(number % 10 ** digits).padStart(digits, '0');
}
