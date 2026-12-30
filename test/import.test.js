import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readBackup, md5, MAX_FILE } from '../lib/import.js';
import { argon2id, blake2b } from '../lib/argon2.js';
import { createLock, seal } from '../lib/vault.js';
import { WINAUTH_TEXT, WINAUTH_ZIP, AUTHENTICATOR } from './fixtures.js';

const SECRET = 'JBSWY3DPEHPK3PXP';
const SHA1 = { algorithm: 'SHA1', digits: 6, period: 30 };
const bytes = (text) => new TextEncoder().encode(text);
const hex = (data) => Buffer.from(data).toString('hex');
const read = (data, password = '') => readBackup(bytes(typeof data === 'string' ? data : JSON.stringify(data)), password);
const zip = () => new Uint8Array(Buffer.from(WINAUTH_ZIP.base64, 'base64'));

test('MD5 と BLAKE2b が Node.js の実装と一致する', () => {
  for (const length of [0, 1, 55, 56, 63, 64, 65, 127, 128, 129, 300]) {
    const data = new Uint8Array(length).fill(length);
    assert.equal(hex(md5(data)), createHash('md5').update(data).digest('hex'));
    assert.equal(hex(blake2b(data)), createHash('blake2b512').update(data).digest('hex'));
  }
});

test('Argon2id が参照実装のテスト値に一致する', () => {
  const hash = argon2id(bytes('password'), bytes('somesalt'), { passes: 2, memory: 65536, length: 32 });
  assert.equal(hex(hash), '09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7');
});

const winauth = {
  accounts: [
    { issuer: 'Git Hub', name: 'taro (work)', secret: SECRET, ...SHA1 },
    { issuer: 'BattleNet', name: 'Battle.net', secret: 'GEZDGNBVGY3TQOJQ', ...SHA1, digits: 8 },
  ],
  skipped: [
    { label: 'Steam:alice', reason: 'Steam 独自の方式には未対応です' },
    { label: 'Trion:Rift', reason: 'Trion 独自の方式には未対応です' },
    { label: 'Old:bob', reason: '時刻ベース（TOTP）以外の方式には未対応です' },
  ],
};

test('WinAuth: テキストとパスワード付き ZIP を読み、標準と違う方式は除く', async () => {
  assert.deepEqual(await read(WINAUTH_TEXT), { encrypted: false, ...winauth });
  assert.deepEqual(await readBackup(zip(), WINAUTH_ZIP.password), { encrypted: true, ...winauth });
  await assert.rejects(readBackup(zip(), 'wrong'), /パスワードが違います/);
  await assert.rejects(readBackup(zip(), ''), /パスワードを入力/);
  await assert.rejects(read('-----BEGIN PGP MESSAGE-----'), /PGP/);
  await assert.rejects(read('<?xml version="1.0"?>\n<WinAuth version="3.5">'), /Export/);
});

test('Authenticator: 3世代の暗号化 JSON を読む', async () => {
  const { password, v1, v2, v3 } = AUTHENTICATOR;
  const github = { issuer: 'GitHub', name: 'taro', secret: SECRET, ...SHA1 };
  for (const data of [v1, v2]) assert.deepEqual(await read(data, password), { encrypted: true, accounts: [github], skipped: [] });
  assert.deepEqual(await read(v3, password), {
    encrypted: true, skipped: [],
    accounts: [{ issuer: '例', name: '花子', secret: 'GEZDGNBVGY3TQOJQ', algorithm: 'SHA256', digits: 8, period: 60 }, github],
  });
  for (const data of [v1, v2, v3]) {
    await assert.rejects(read(data, 'wrong'), /パスワードが違います/);
    await assert.rejects(read(data), /パスワードを入力/);
  }
});

test('Authenticator: 暗号化なしの JSON とテキスト、16進数の秘密鍵を読む', async () => {
  const entry = (index, extra) => ({ encrypted: false, hash: 'x', index, type: 'totp', secret: SECRET, issuer: `s${index}`, ...extra });
  const { accounts, skipped, encrypted } = await read({
    b: entry(1, { type: 'hex', secret: '48656c6c6f21deadbeef' }),
    a: entry(0, { account: 'a', digits: 7 }),
    c: entry(2, { type: 'battle' }),
    d: entry(3, { type: 'steam' }),
    e: entry(4, { type: 'hotp', counter: 1 }),
    f: entry(5, { algorithm: 'GOST3411_2012_256' }),
  });
  assert.equal(encrypted, false);
  assert.deepEqual(accounts.map((a) => [a.issuer, a.secret, a.digits]), [['s0', SECRET, 7], ['s1', SECRET, 6], ['s2', SECRET, 8]]);
  assert.deepEqual(skipped.map((s) => s.label), ['s3', 's4', 's5']);
  const line = await read('otpauth://totp/Foo:a?b?secret=48656c6c6f21deadbeef&issuer=Foo\r\n');
  assert.deepEqual(line.accounts, [{ issuer: 'Foo', name: 'a?b', secret: SECRET, ...SHA1 }]);
});

test('このアプリのバックアップは、不正な項目があれば全体を拒否する', async () => {
  const lock = await createLock('correct horse');
  const good = { issuer: 'ok', name: '', secret: SECRET, ...SHA1 };
  const [{ id, updatedAt: _, ...rest }] = (await read(await seal(lock, [good]), 'correct horse')).accounts;
  assert.deepEqual(rest, good);
  assert.match(id, /^[0-9a-f]{32}$/);
  await assert.rejects(read(await seal(lock, [good, { ...good, period: -1 }]), 'correct horse'), /間隔/);
});

test('攻撃: 壊れたファイルや細工されたファイルを、わかるエラーで拒否する', async () => {
  for (const data of ['', 'hello', '[]', '1', 'null', '{}', '{"a":null}', '{"a":{"secret":null}}', 'PK', 'PK\u0003\u0004']) {
    const result = await read(data, 'x').catch((e) => e);
    assert.ok(result instanceof Error ? /形式|壊れて/.test(result.message) : !result.accounts.length, data);
  }
  await assert.rejects(readBackup(new Uint8Array(MAX_FILE + 1), 'x'), /大きすぎ/);
  for (let i = 0; i < zip().length; i++) {
    const broken = zip();
    broken[i] ^= 0xff;
    const result = await readBackup(broken, WINAUTH_ZIP.password).catch((e) => e);
    // 日時など読み取りに使わない部分の破損では成功してよい。誤った内容を返さないこと
    if (result instanceof Error) assert.match(result.message, /[ぁ-ん]/);
    else assert.deepEqual(result.accounts, winauth.accounts);
  }
});
