import test from 'node:test';
import assert from 'node:assert/strict';
import { normalizeVault, addAccounts, updateAccount, removeAccount, mergeVaults } from '../lib/records.js';
import { normalizeAccount } from '../lib/otp.js';
import { createLock, seal, unseal, unsealWith, saltOf } from '../lib/vault.js';

const SECRET = 'JBSWY3DPEHPK3PXP';
const account = (issuer, name = 'taro') => normalizeAccount({ issuer, name, secret: SECRET });
const empty = { accounts: [], deleted: [] };
const names = (vault) => vault.accounts.map((a) => a.issuer);
const make = (...issuers) => addAccounts(empty, issuers.map((i) => account(i)), 100);

test('旧形式のデータは、どの端末で移行しても同じ ID になる', async () => {
  const old = { accounts: [account('A'), account('B')], deleted: [] };
  const [one, two] = [await normalizeVault(old), await normalizeVault(old)];
  assert.deepEqual(one, two);
  assert.deepEqual(names(mergeVaults(one, two)), ['A', 'B']);
  const lock = await createLock('correct horse');
  const box = { ...JSON.parse(await seal(lock, old.accounts)), version: 1 };
  assert.deepEqual(await normalizeVault(await unseal('correct horse', JSON.stringify(box))), one);
});

test('手元の鍵で、同じ鍵のデータだけを開ける', async () => {
  const lock = await createLock('correct horse');
  const vault = await make('A');
  const text = await seal(lock, vault);
  assert.equal(saltOf(text), lock.salt);
  assert.deepEqual(await unsealWith(lock, text), vault);
  await assert.rejects(unsealWith(await createLock('correct horse'), text), /パスワード/);
});

test('統合: 双方の追加・編集・削除を反映し、統合の向きによらず内容が一致する', async () => {
  const base = await make('A', 'B', 'C');
  const one = await addAccounts(removeAccount(base, base.accounts[0], 200), [account('D')], 200);
  const two = await addAccounts(updateAccount(base, base.accounts[1], { issuer: 'B2' }, 200), [account('E')], 200);
  const merged = mergeVaults(one, two);
  assert.deepEqual(names(merged), ['B2', 'C', 'D', 'E']);
  assert.equal(merged.deleted.length, 1);
  const byId = (v) => [...v.accounts, ...v.deleted].sort((a, b) => (a.id < b.id ? -1 : 1));
  assert.deepEqual(byId(mergeVaults(two, one)), byId(merged));
  assert.deepEqual(mergeVaults(merged, one), merged); // 何度統合しても変わらない
});

test('統合: 編集と削除が重なったら新しいほうを採る', async () => {
  const base = await make('A');
  const [a] = base.accounts;
  const edited = updateAccount(base, a, { issuer: 'A2' }, 300);
  assert.deepEqual(names(mergeVaults(edited, removeAccount(base, a, 200))), ['A2']);
  assert.deepEqual(names(mergeVaults(edited, removeAccount(base, a, 400))), []);
  assert.deepEqual(names(mergeVaults(removeAccount(base, a, 300), edited)), ['A2']);
});

test('時計が遅れた端末の変更も、直前の内容より新しく扱う', async () => {
  const base = await make('A');
  assert.deepEqual(names(mergeVaults(base, updateAccount(base, base.accounts[0], { issuer: 'A2' }, 5))), ['A2']);
  const removed = removeAccount(base, base.accounts[0], 5);
  assert.deepEqual(names(mergeVaults(base, removed)), []);
  const revived = await addAccounts(removed, [account('A')], 5);
  assert.deepEqual(names(mergeVaults(removed, revived)), ['A']);
  assert.equal(revived.deleted.length, 0);
});

test('追加: 登録済みは増やさず、名前を変えた後の同じ QR は別の登録にする', async () => {
  const base = await make('A');
  assert.equal((await addAccounts(base, [account('A')])).accounts.length, 1);
  const renamed = updateAccount(base, base.accounts[0], { issuer: 'X' });
  assert.equal((await addAccounts(renamed, base.accounts)).accounts.length, 1); // バックアップからの復元
  const both = await addAccounts(renamed, [account('A')]);
  assert.deepEqual(names(both), ['X', 'A']);
  assert.notEqual(both.accounts[0].id, both.accounts[1].id);
});

test('不正な項目を拒否し、不正な ID や日時は使わない', async () => {
  await assert.rejects(normalizeVault({ accounts: [{ issuer: 'A', secret: '!' }], deleted: [] }), /秘密鍵/);
  const vault = await normalizeVault({
    accounts: [{ ...account('A'), id: '__proto__', updatedAt: 'x' }], deleted: [null, { id: 'x' }],
  });
  assert.match(vault.accounts[0].id, /^[0-9a-f]{32}$/);
  assert.equal(vault.accounts[0].updatedAt, 0);
  assert.deepEqual(vault.deleted, []);
});
