// アカウント一覧の暗号化。PBKDF2-SHA256 で鍵を導出し AES-256-GCM で封をする。
// 端末内の保存データとバックアップファイルは同じ形式。
const ITERATIONS = 600_000;
const MAX_ITERATIONS = 5_000_000; // 細工されたファイルで固まらないための上限

const toBase64 = (bytes) => {
  let text = '';
  for (const byte of new Uint8Array(bytes)) text += String.fromCharCode(byte);
  return btoa(text);
};
const fromBase64 = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));

async function deriveKey(password, salt, iterations) {
  const material = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(password.normalize('NFKC')), 'PBKDF2', false, ['deriveKey'],
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'],
  );
}

export async function createLock(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return {
    key: await deriveKey(password, salt, ITERATIONS),
    salt: toBase64(salt),
    iterations: ITERATIONS,
  };
}

export async function seal(lock, accounts) {
  const iv = crypto.getRandomValues(new Uint8Array(12)); // 毎回新しい IV を使う
  const data = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv }, lock.key, new TextEncoder().encode(JSON.stringify(accounts)),
  );
  return JSON.stringify({
    format: 'mfa-vault', version: 1,
    iterations: lock.iterations, salt: lock.salt,
    iv: toBase64(iv), data: toBase64(data),
  });
}

export async function unseal(password, text) {
  let box, salt, iv, data;
  try {
    box = JSON.parse(text);
    if (box.format !== 'mfa-vault' || box.version !== 1) throw 0;
    if (!Number.isInteger(box.iterations) || box.iterations < 1 || box.iterations > MAX_ITERATIONS) throw 0;
    [salt, iv, data] = [box.salt, box.iv, box.data].map(fromBase64);
  } catch {
    throw new Error('バックアップ形式が正しくないか、データが壊れています');
  }
  const key = await deriveKey(password, salt, box.iterations);
  let plain;
  try {
    plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, data);
  } catch {
    throw new Error('パスワードが違います');
  }
  const accounts = JSON.parse(new TextDecoder().decode(plain));
  if (!Array.isArray(accounts)) throw new Error('バックアップの内容が正しくありません');
  return { lock: { key, salt: box.salt, iterations: box.iterations }, accounts };
}
