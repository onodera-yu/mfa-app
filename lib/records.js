// 登録の追加・編集・削除の記録と、2つの端末の内容の統合。DOM に依存しない。
// vault = { accounts: [{ id, updatedAt, ... }], deleted: [{ id, deletedAt }] }
import { normalizeAccount } from './otp.js';

const isId = (value) => typeof value === 'string' && /^[0-9a-f]{32}$/.test(value);
const toTime = (value) => (Number.isSafeInteger(value) && value > 0 ? value : 0);
const toHex = (bytes) => [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');

export const sameAccount = (a, b) => a.secret === b.secret && a.issuer === b.issuer && a.name === b.name;

// 内容から決まる ID。別々の端末で同じ QR を登録しても、統合したときに重複しない
async function contentId({ secret, issuer, name }) {
  const text = new TextEncoder().encode(JSON.stringify([secret, issuer, name]));
  return toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', text)).subarray(0, 16));
}

// 復号したデータを検証する。ID のない旧形式には ID を付ける（日時は 0 とし、以後の変更を優先する）
export async function normalizeVault({ accounts, deleted }) {
  const seen = new Set();
  const result = { accounts: [], deleted: [] };
  for (const raw of accounts) {
    const account = normalizeAccount(raw);
    const id = isId(raw.id) ? raw.id : await contentId(account);
    if (seen.has(id)) continue;
    seen.add(id);
    result.accounts.push({ id, updatedAt: toTime(raw.updatedAt), ...account });
  }
  for (const raw of deleted) {
    if (!isId(raw?.id) || seen.has(raw.id)) continue;
    seen.add(raw.id);
    result.deleted.push({ id: raw.id, deletedAt: toTime(raw.deletedAt) });
  }
  return result;
}

// 登録済みのものを除いて追加する。以前に削除したものも、改めて追加すれば復活する
export async function addAccounts(vault, list, now = Date.now()) {
  const accounts = [...vault.accounts];
  let { deleted } = vault;
  for (const item of list) {
    if (accounts.some((a) => sameAccount(a, item) || (item.id && a.id === item.id))) continue;
    let id = item.id ?? await contentId(item);
    // 登録後に名前を変えたものと ID が重なる場合は、別の登録として扱う
    if (accounts.some((a) => a.id === id)) id = toHex(crypto.getRandomValues(new Uint8Array(16)));
    const removedAt = deleted.find((d) => d.id === id)?.deletedAt ?? 0;
    deleted = deleted.filter((d) => d.id !== id);
    accounts.push({ ...item, id, updatedAt: Math.max(now, removedAt + 1) });
  }
  return { accounts, deleted };
}

// 端末の時計が遅れていても、直前の変更より必ず新しい日時にする
const after = (account, now) => Math.max(now, account.updatedAt + 1);

export function updateAccount(vault, account, changes, now = Date.now()) {
  const next = { id: account.id, updatedAt: after(account, now), ...normalizeAccount({ ...account, ...changes }) };
  return { ...vault, accounts: vault.accounts.map((a) => (a.id === account.id ? next : a)) };
}

export function removeAccount(vault, account, now = Date.now()) {
  return {
    accounts: vault.accounts.filter((a) => a.id !== account.id),
    deleted: [...vault.deleted, { id: account.id, deletedAt: after(account, now) }],
  };
}

// 登録ごとに新しいほうを採用する。どの端末で統合しても同じ結果になるよう、並びは remote を基準にする
export function mergeVaults(remote, local) {
  const best = new Map();
  for (const vault of [remote, local]) {
    const records = [
      ...vault.accounts.map((value) => ({ value, at: value.updatedAt, alive: true })),
      ...vault.deleted.map((value) => ({ value, at: value.deletedAt, alive: false })),
    ];
    for (const record of records) {
      const current = best.get(record.value.id);
      if (!current || wins(record, current)) best.set(record.value.id, record);
    }
  }
  const pick = (alive) => [...best.values()].filter((r) => r.alive === alive).map((r) => r.value);
  return { accounts: pick(true), deleted: pick(false) };
}

function wins(a, b) {
  if (a.at !== b.at) return a.at > b.at;
  if (a.alive !== b.alive) return a.alive; // 同時なら、失うと困る登録のほうを残す
  return JSON.stringify(a.value) > JSON.stringify(b.value);
}
