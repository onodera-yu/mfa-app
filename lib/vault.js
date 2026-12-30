// 登録データの暗号化。PBKDF2-SHA256 で鍵を導出し AES-256-GCM で封をする。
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

export async function seal(lock, vault) {
  const iv = crypto.getRandomValues(new Uint8Array(12)); // 毎回新しい IV を使う
  const data = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv }, lock.key, new TextEncoder().encode(JSON.stringify(vault)),
  );
  return JSON.stringify({
    format: 'mfa-vault', version: 2,
    iterations: lock.iterations, salt: lock.salt,
    iv: toBase64(iv), data: toBase64(data),
  });
}

function parseBox(text) {
  try {
    const box = JSON.parse(text);
    if (box.format !== 'mfa-vault' || ![1, 2].includes(box.version)) throw 0;
    if (!Number.isInteger(box.iterations) || box.iterations < 1 || box.iterations > MAX_ITERATIONS) throw 0;
    const [saltBytes, iv, data] = [box.salt, box.iv, box.data].map(fromBase64);
    return { salt: box.salt, iterations: box.iterations, saltBytes, iv, data };
  } catch {
    throw new Error('バックアップ形式が正しくないか、データが壊れています');
  }
}

// 封をしたときの鍵の目印。同じなら、手元の鍵で開ける
export const saltOf = (text) => parseBox(text).salt;

async function open(key, { iv, data }) {
  let plain;
  try {
    plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, data);
  } catch {
    throw new Error('パスワードが違います');
  }
  const content = JSON.parse(new TextDecoder().decode(plain));
  // version 1 はアカウントの配列だけを持つ
  const { accounts, deleted } = Array.isArray(content) ? { accounts: content, deleted: [] } : content ?? {};
  if (!Array.isArray(accounts) || !Array.isArray(deleted)) throw new Error('バックアップの内容が正しくありません');
  return { accounts, deleted };
}

export async function unseal(password, text) {
  const box = parseBox(text);
  const key = await deriveKey(password, box.saltBytes, box.iterations);
  return { lock: { key, salt: box.salt, iterations: box.iterations }, ...await open(key, box) };
}

export const unsealWith = (lock, text) => open(lock.key, parseBox(text));
