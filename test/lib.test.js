import test from 'node:test';
import assert from 'node:assert/strict';
import { decodeBase32, generateCode, counterAt, parseOtpauth, normalizeAccount } from '../lib/otp.js';
import { createLock, seal, unseal } from '../lib/vault.js';

// RFC 6238 Appendix B の鍵を Base32 にしたもの
const base32 = (text) => {
  const bits = [...text].map((c) => c.charCodeAt(0).toString(2).padStart(8, '0')).join('');
  return bits.match(/.{1,5}/g).map((b) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[parseInt(b.padEnd(5, '0'), 2)]).join('');
};
const seed = (length) => base32('1234567890'.repeat(7).slice(0, length));

test('RFC 6238 の公式テストベクタに一致する', async () => {
  const expected = {
    59: ['94287082', '46119246', '90693936'],
    1111111109: ['07081804', '68084774', '25091201'],
    1111111111: ['14050471', '67062674', '99943326'],
    1234567890: ['89005924', '91819424', '93441116'],
    2000000000: ['69279037', '90698825', '38618901'],
    20000000000: ['65353130', '77737706', '47863826'],
  };
  const kinds = [['SHA1', 20], ['SHA256', 32], ['SHA512', 64]];
  for (const [seconds, codes] of Object.entries(expected)) {
    for (const [i, [algorithm, length]] of kinds.entries()) {
      const code = await generateCode({ secret: seed(length), algorithm, digits: 8 }, counterAt(30, seconds * 1000));
      assert.equal(code, codes[i], `${algorithm} @ ${seconds}`);
    }
  }
});

test('Base32: 空白・小文字を許容し、不正な文字は拒否する', () => {
  assert.equal(new TextDecoder().decode(decodeBase32('mzxw 6ytb-oi======')), 'foobar');
  assert.throws(() => decodeBase32('ABC1'), /使えない文字/);
  assert.throws(() => decodeBase32(''), /入力/);
});

test('otpauth URI を解析する', () => {
  assert.deepEqual(parseOtpauth('otpauth://totp/Acme%20Co:taro%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Acme%20Co&algorithm=SHA256&digits=8&period=60'), {
    issuer: 'Acme Co', name: 'taro@example.com', secret: 'JBSWY3DPEHPK3PXP', algorithm: 'SHA256', digits: 8, period: 60,
  });
  assert.deepEqual(parseOtpauth('otpauth://totp/taro?secret=JBSWY3DPEHPK3PXP'), {
    issuer: '', name: 'taro', secret: 'JBSWY3DPEHPK3PXP', algorithm: 'SHA1', digits: 6, period: 30,
  });
  assert.throws(() => parseOtpauth('https://example.com'), /認証アプリ用/);
  assert.throws(() => parseOtpauth('otpauth://hotp/a?secret=JBSWY3DPEHPK3PXP&counter=1'), /TOTP/);
  assert.throws(() => parseOtpauth('otpauth-migration://offline?data=x'), /未対応/);
  assert.throws(() => normalizeAccount({ name: 'a', secret: 'JBSWY3DPEHPK3PXP', period: 0 }), /間隔/);
});

test('暗号化: 往復でき、平文を含まず、誤ったパスワードと改ざんを拒否する', async () => {
  const accounts = [{ issuer: '例', name: 'taro', secret: 'JBSWY3DPEHPK3PXP' }];
  const lock = await createLock('correct horse');
  const text = await seal(lock, accounts);
  assert.ok(!text.includes('JBSWY3DPEHPK3PXP'));
  assert.notEqual(text, await seal(lock, accounts));
  assert.deepEqual((await unseal('correct horse', text)).accounts, accounts);
  await assert.rejects(unseal('wrong', text), /パスワード/);
  const box = JSON.parse(text);
  box.data = (box.data[0] === 'A' ? 'B' : 'A') + box.data.slice(1);
  await assert.rejects(unseal('correct horse', JSON.stringify(box)), /パスワード/);
  await assert.rejects(unseal('x', '{}'), /形式/);
  await assert.rejects(unseal('x', JSON.stringify({ ...box, iterations: 1e12 })), /形式/);
});

test('細工されたラベルから不可視文字を除き、長さを制限する', () => {
  const secret = 'JBSWY3DPEHPK3PXP';
  assert.equal(normalizeAccount({ issuer: 'Goo\u200bgle\u202e\u0000', secret }).issuer, 'Google');
  assert.equal(normalizeAccount({ issuer: 'a'.repeat(9999), secret }).issuer.length, 200);
  assert.throws(() => normalizeAccount({ issuer: '\u202e\u200b', secret }), /入力/);
  assert.throws(() => normalizeAccount({ name: 'a', secret: 'A'.repeat(1025) }), /長すぎ/);
  for (const bad of [null, 1, 'x']) assert.throws(() => normalizeAccount(bad), /正しくありません/);
  for (const algorithm of ['__proto__', 'constructor', 'MD5']) {
    assert.throws(() => normalizeAccount({ name: 'a', secret, algorithm }), /未対応/);
  }
});

test('復号できても一覧でないデータは拒否する', async () => {
  const text = await seal(await createLock('correct horse'), { map: 1 });
  await assert.rejects(unseal('correct horse', text), /内容/);
});
