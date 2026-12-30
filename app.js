import { normalizeAccount, parseOtpauth, generateCode, counterAt } from './lib/otp.js';
import { createLock, seal, unseal, unsealWith, saltOf } from './lib/vault.js';
import { normalizeVault, addAccounts, updateAccount, removeAccount, sameAccount, mergeVaults } from './lib/records.js';
import { readBackup, MAX_FILE } from './lib/import.js';
import { ONEDRIVE } from './lib/config.js';

const STORAGE_KEY = 'mfa-vault';
const CLOUD_KEY = 'mfa-cloud'; // 同期の状態だけを保存する（秘密は含まない）
const SORT_KEY = 'mfa-sort'; // 並べ替えの種類だけを保存する（秘密は含まない）
const HIDDEN_LOCK_MS = 60_000;
const IDLE_LOCK_MS = 5 * 60_000;
const MIN_PASSWORD = 12;

const $ = (id) => document.getElementById(id);
const el = (tag, className, text = '') => Object.assign(document.createElement(tag), { className, textContent: text });

let session = null; // { lock, accounts, deleted } ロック解除中のみ存在
let rows = [];
let editing = null;

// ---- 共通 ----
let toastTimer;
function toast(message) {
  const box = $('toast');
  box.textContent = message;
  if (box.showPopover) {
    box.popover = 'manual';
    if (box.matches(':popover-open')) box.hidePopover();
    box.showPopover();
  }
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    box.textContent = '';
    if (box.matches?.('[popover]')) box.hidePopover();
  }, 2500);
}

// 送信中の二重実行を防ぎ、例外をフォーム内のエラー欄に出す
function onSubmit(form, handler) {
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const button = form.querySelector('button:not([type=button])');
    const error = form.querySelector('.error');
    if (button.disabled) return;
    button.disabled = true;
    error.textContent = '';
    try {
      await handler(form.elements);
    } catch (e) {
      error.textContent = e.message;
    } finally {
      button.disabled = false;
    }
  });
}

function checkNewPassword(password, confirm) {
  if (password.length < MIN_PASSWORD) throw new Error(`パスワードは${MIN_PASSWORD}文字以上にしてください`);
  if (new Set(password).size < 5) throw new Error('同じ文字の繰り返しが多く、推測されやすいパスワードです');
  if (password !== confirm) throw new Error('確認用のパスワードが一致しません');
}

// 保存に成功してから画面側の状態を差し替える
async function save({ accounts, deleted }, lock = session?.lock) {
  const current = session;
  if (!current) throw new Error('ロックされています');
  const before = current.accounts;
  const text = await seal(lock, { accounts, deleted });
  if (current.accounts !== before) throw new Error('別の変更と重なりました。もう一度お試しください');
  if (session !== current) throw new Error('ロックされたため保存を中止しました');
  try {
    localStorage.setItem(STORAGE_KEY, text);
  } catch {
    throw new Error('端末に保存できませんでした。空き容量やブラウザの設定を確認してください');
  }
  Object.assign(current, { lock, accounts, deleted });
  if (cloud) setCloud({ ...cloud, dirty: true });
  render();
}

// ---- ロック画面 ----
function showGate() {
  const isNew = localStorage.getItem(STORAGE_KEY) === null;
  $('gate-title').textContent = isNew ? 'はじめに' : 'ロック中';
  $('gate-note').textContent = isNew
    ? `秘密鍵を暗号化するパスワードを決めてください（${MIN_PASSWORD}文字以上）。忘れると復元できません。`
    : 'マスターパスワードを入力してください。';
  $('gate-submit').textContent = isNew ? 'はじめる' : 'ロック解除';
  $('gate-confirm-row').hidden = !isNew;
  $('gate-confirm').required = isNew;
  $('gate-password').autocomplete = isNew ? 'new-password' : 'current-password';
  $('reset').hidden = isNew;
  $('gate-sync').hidden = isNew || !cloud || !!token;
  $('gate-form').reset();
  $('gate-error').textContent = '';
  $('home').hidden = true;
  $('gate').hidden = false;
  $('gate-password').focus();
}

function lock() {
  session = null;
  editing = null;
  rows = [];
  $('list').replaceChildren();
  $('search').value = '';
  $('filter').replaceChildren(); // 選択肢にサービス名が残らないようにする
  $('toast').textContent = '';
  for (const dialog of document.querySelectorAll('dialog')) {
    dialog.close();
    for (const form of dialog.querySelectorAll('form')) form.reset();
    for (const message of dialog.querySelectorAll('.error, .result')) message.textContent = '';
  }
  stopScan();
  showGate();
}

onSubmit($('gate-form'), async () => {
  const password = $('gate-password').value;
  const stored = localStorage.getItem(STORAGE_KEY);
  if (stored === null) {
    checkNewPassword(password, $('gate-confirm').value);
    const newLock = await createLock(password);
    const text = await seal(newLock, { accounts: [], deleted: [] });
    // 別タブが先に作成していたら上書きしない
    if (localStorage.getItem(STORAGE_KEY) !== null) return showGate();
    localStorage.setItem(STORAGE_KEY, text);
    session = { lock: newLock, accounts: [], deleted: [] };
    if (cloud) setCloud({ dirty: true }); // 以前の同期の記録は、新しいデータには当てはまらない
    navigator.storage?.persist?.();
  } else {
    const opened = await unseal(password, stored);
    const vault = await normalizeVault(opened);
    if (localStorage.getItem(STORAGE_KEY) !== stored) return showGate();
    session = { lock: opened.lock, ...vault };
  }
  $('gate-form').reset();
  $('gate').hidden = true;
  $('home').hidden = false;
  touch();
  render();
  showCloud();
  // ログイン画面から戻った直後なら、続けて同期する
  if (syncOnUnlock) {
    syncOnUnlock = false;
    reportSync(runSync(password)); // 通信の完了は待たない
  }
});

$('reset').addEventListener('click', () => {
  if (!confirm('パスワードは復元できません。この端末の登録をすべて削除して最初からやり直しますか？')) return;
  localStorage.removeItem(STORAGE_KEY);
  setCloud(null);
  showGate();
});

// ---- 自動ロック ----
let idleSince = Date.now();
let hiddenSince = null;
const touch = () => { idleSince = Date.now(); };
for (const type of ['pointerdown', 'keydown', 'input']) addEventListener(type, touch, { passive: true });

function lockIfStale() {
  if (!session) return;
  const now = Date.now();
  if (now - idleSince > IDLE_LOCK_MS || (hiddenSince && now - hiddenSince > HIDDEN_LOCK_MS)) lock();
}
document.addEventListener('visibilitychange', () => {
  if (document.hidden) {
    hiddenSince = Date.now();
  } else {
    lockIfStale();
    hiddenSince = null;
  }
});
// 別タブで変更されたら、古い内容で上書きしないようロックして読み直す
addEventListener('storage', (event) => {
  if (event.key === STORAGE_KEY || event.key === null) lock();
});
$('lock').addEventListener('click', lock);

// ---- 一覧 ----
const { compare } = new Intl.Collator('ja', { numeric: true, sensitivity: 'base' });
const byIssuer = (a, b) => compare(a.issuer || a.name, b.issuer || b.name) || compare(a.name, b.name);
const byName = (a, b) => compare(a.name || a.issuer, b.name || b.issuer) || compare(a.issuer, b.issuer);
// 表示順だけを変え、保存データの並び（登録順）は変えない
const SORTS = {
  added: (list) => list,
  newest: (list) => [...list].reverse(),
  issuer: (list) => [...list].sort(byIssuer),
  name: (list) => [...list].sort(byName),
};

// サービスの選択肢を登録内容に合わせる。値は「すべて」の空文字と区別するため = を付ける
function updateFilter(accounts) {
  const filter = $('filter');
  const selected = filter.value;
  const issuers = [...new Set(accounts.map((a) => a.issuer))].sort((a, b) => !a - !b || compare(a, b));
  const options = issuers.map((issuer) => new Option(issuer || '（サービス名なし）', `=${issuer}`));
  filter.replaceChildren(new Option('全サービス', ''), ...options);
  filter.hidden = issuers.length < 2;
  // 選んでいたサービスがなくなったら「すべて」に戻す
  filter.value = !filter.hidden && options.some((o) => o.value === selected) ? selected : '';
  return filter.value;
}

function render() {
  const query = $('search').value.trim().toLowerCase();
  const { accounts } = session;
  const service = updateFilter(accounts);
  const shown = SORTS[$('sort').value](accounts.filter((a) => (
    (!service || service === `=${a.issuer}`) && `${a.issuer} ${a.name}`.toLowerCase().includes(query)
  )));
  rows = shown.map((account) => {
    const item = el('li', '');
    const copy = el('button', 'copy');
    const who = el('span', 'who');
    if (account.issuer) who.append(el('b', '', account.issuer));
    if (account.name) who.append(el('span', '', account.name));
    const code = el('span', 'code');
    copy.append(who, code);
    const left = el('span', 'left');
    left.setAttribute('aria-hidden', 'true');
    const edit = el('button', 'edit', '編集');
    edit.setAttribute('aria-label', `${account.issuer || account.name} を編集`);
    const bar = el('span', 'bar');
    item.append(copy, left, edit, bar);
    const row = { account, item, code, left, bar, counter: null, value: '' };
    copy.addEventListener('click', () => copyCode(row));
    edit.addEventListener('click', () => openEdit(account));
    return row;
  });
  $('list').replaceChildren(...rows.map((row) => row.item));
  $('controls').hidden = accounts.length < 2 && !query;
  $('empty').textContent = shown.length ? ''
    : accounts.length ? '一致するアカウントはありません。'
    : 'まだ登録がありません。「追加」から、各サービスの2段階認証の設定画面に出る QR コードを読み取ってください。';
  tick();
}

async function copyCode(row) {
  if (!row.value) return;
  try {
    await navigator.clipboard.writeText(row.value);
    toast('コードをコピーしました');
  } catch {
    toast('コピーできませんでした');
  }
}

function tick() {
  lockIfStale();
  const now = Date.now();
  for (const row of rows) {
    const { period } = row.account;
    const counter = counterAt(period, now);
    const remaining = period - (now / 1000) % period;
    row.left.textContent = Math.ceil(remaining);
    row.bar.style.transform = `scaleX(${remaining / period})`;
    row.item.classList.toggle('soon', remaining <= 5);
    if (row.counter === counter) continue;
    row.counter = counter;
    row.value = '';
    generateCode(row.account, counter).then((value) => {
      if (row.counter !== counter) return;
      row.value = value;
      const half = Math.ceil(value.length / 2);
      row.code.replaceChildren(el('span', '', value.slice(0, half)), el('span', '', value.slice(half)));
    });
  }
}
setInterval(tick, 250);
$('search').addEventListener('input', render);
$('filter').addEventListener('change', render);
$('sort').addEventListener('change', () => {
  try {
    localStorage.setItem(SORT_KEY, $('sort').value);
  } catch {
    // 保存できなくても、今回の並べ替えには影響しない
  }
  render();
});
const savedSort = localStorage.getItem(SORT_KEY);
if (Object.hasOwn(SORTS, savedSort)) $('sort').value = savedSort;

// ---- 追加 ----
const addError = $('add-form').querySelector('.error');

async function addAccount(account) {
  if (!session) return;
  if (session.accounts.some((a) => sameAccount(a, account))) throw new Error('このアカウントは登録済みです');
  await save(await addAccounts(session, [account]));
  $('add-dialog').close();
  toast(`${account.issuer || account.name} を追加しました`);
}

$('open-add').addEventListener('click', () => {
  $('add-form').reset();
  addError.textContent = '';
  $('add-dialog').showModal();
});
onSubmit($('add-form'), (fields) => {
  const secret = fields.secret.value;
  // 秘密鍵の欄に otpauth:// の URI を貼り付けた場合も受け付ける
  if (/^\s*otpauth/i.test(secret)) return addAccount(parseOtpauth(secret));
  return addAccount(normalizeAccount({
    issuer: fields.issuer.value, name: fields.name.value, secret,
    algorithm: fields.algorithm.value, digits: fields.digits.value, period: fields.period.value,
  }));
});

// ---- QR 読み取り（ライブラリは初回利用時だけ読み込む） ----
async function loadQr() {
  try {
    await import('./vendor/jsQR.js');
  } catch {
    throw new Error('QR 読み取り機能を読み込めませんでした');
  }
  return globalThis.jsQR;
}

const canvas = document.createElement('canvas');
function readQr(jsQR, source, width, height, maxSize) {
  const scale = Math.min(1, maxSize / Math.max(width, height));
  canvas.width = Math.round(width * scale);
  canvas.height = Math.round(height * scale);
  const context = canvas.getContext('2d', { willReadFrequently: true });
  context.fillStyle = '#fff'; // 透過 PNG 対策
  context.fillRect(0, 0, canvas.width, canvas.height);
  context.drawImage(source, 0, 0, canvas.width, canvas.height);
  const { data } = context.getImageData(0, 0, canvas.width, canvas.height);
  return jsQR(data, canvas.width, canvas.height)?.data;
}

// 映像の取り込み元。ボタンの id と対応する
const SOURCES = {
  scan: {
    label: 'カメラで読み取る', stopLabel: 'カメラを止める', maxSize: 800,
    denied: 'カメラの使用が許可されていません', missing: 'カメラが見つかりません',
    open: () => navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } }),
  },
  'scan-screen': {
    label: '画面から読み取る', stopLabel: '画面の共有を止める', maxSize: 2560, // 画面内の小さな QR も読めるよう大きめにする
    denied: '画面の共有がキャンセルされたか、許可されていません', missing: '共有できる画面が見つかりません',
    open: () => {
      const options = { video: true, audio: false };
      // 共有したタブやウィンドウに切り替わらず、この画面に留まる（対応ブラウザのみ）
      if (globalThis.CaptureController?.prototype.setFocusBehavior) {
        options.controller = new CaptureController();
        options.controller.setFocusBehavior('no-focus-change');
      }
      return navigator.mediaDevices.getDisplayMedia(options);
    },
  },
};

let scanning = null; // { id, stream } 読み取り中のみ存在
const stopTracks = (stream) => stream?.getTracks().forEach((track) => track.stop());
function stopScan() {
  stopTracks(scanning?.stream);
  scanning = null;
  $('video').srcObject = null;
  $('video').hidden = true;
  for (const [id, { label }] of Object.entries(SOURCES)) $(id).textContent = label;
  canvas.width = canvas.height = 0;
}

async function startScan(id) {
  const source = SOURCES[id];
  const current = scanning = { id, stream: null };
  addError.textContent = '';
  $(id).textContent = source.stopLabel;
  try {
    if (!navigator.mediaDevices) throw new Error('このブラウザではカメラを使えません');
    const [jsQR, stream] = await Promise.all([
      loadQr(),
      source.open().then((s) => {
        current.stream = s;
        if (scanning !== current) stopTracks(s); // 許可を待つ間に中止された
        return s;
      }),
    ]);
    if (scanning !== current) return;
    // ブラウザ側の「共有を停止」などで映像が終わったとき
    stream.getVideoTracks()[0].addEventListener('ended', () => { if (scanning === current) stopScan(); });
    const video = $('video');
    video.classList.toggle('screen', id === 'scan-screen');
    video.srcObject = stream;
    video.hidden = false;
    await video.play();
    while (scanning === current) {
      // カメラの読み取り中は無操作とみなさない。画面の共有は、止め忘れても自動ロックで終わるようにする
      if (id === 'scan') touch();
      const text = video.videoWidth && readQr(jsQR, video, video.videoWidth, video.videoHeight, source.maxSize);
      if (text) {
        stopScan();
        await addAccount(parseOtpauth(text));
        return;
      }
      await new Promise((resolve) => setTimeout(resolve, 150));
    }
  } catch (e) {
    stopTracks(current.stream);
    if (scanning && scanning !== current) return;
    const cancelled = !scanning && e.name === 'AbortError';
    stopScan();
    if (cancelled) return;
    addError.textContent = e.name === 'NotAllowedError' ? source.denied
      : e.name === 'NotFoundError' ? source.missing : e.message;
  }
}
for (const id of Object.keys(SOURCES)) {
  $(id).addEventListener('click', () => {
    const active = scanning?.id;
    stopScan();
    if (active !== id) startScan(id);
  });
}
// スマホなど、画面の共有に対応しないブラウザではボタンを出さない
$('scan-screen').hidden = !navigator.mediaDevices?.getDisplayMedia;
$('add-dialog').addEventListener('close', () => {
  stopScan();
  $('add-form').reset();
});

$('pick-image').addEventListener('click', () => $('image-file').click());
$('image-file').addEventListener('change', async (event) => {
  const [file] = event.target.files;
  if (!file) return;
  stopScan();
  addError.textContent = '';
  const url = URL.createObjectURL(file);
  try {
    const image = new Image();
    image.src = url;
    await image.decode().catch(() => { throw new Error('画像を開けませんでした'); });
    const jsQR = await loadQr();
    const text = readQr(jsQR, image, image.naturalWidth, image.naturalHeight, 1600);
    if (!text) throw new Error('画像から QR コードを読み取れませんでした');
    await addAccount(parseOtpauth(text));
  } catch (e) {
    addError.textContent = e.message;
  } finally {
    URL.revokeObjectURL(url);
    event.target.value = '';
    canvas.width = canvas.height = 0;
  }
});

// ---- 編集・削除 ----
function openEdit(account) {
  editing = account;
  const form = $('edit-form');
  form.querySelector('.error').textContent = '';
  form.elements.issuer.value = account.issuer;
  form.elements.name.value = account.name;
  $('edit-dialog').showModal();
}
onSubmit($('edit-form'), async (fields) => {
  await save(updateAccount(session, editing, { issuer: fields.issuer.value, name: fields.name.value }));
  $('edit-dialog').close();
});
$('delete').addEventListener('click', async () => {
  const label = editing.issuer || editing.name;
  if (!confirm(`${label} を削除しますか？\n先にサービス側で2段階認証を解除しないと、ログインできなくなることがあります。`)) return;
  try {
    await save(removeAccount(session, editing));
    $('edit-dialog').close();
    toast(`${label} を削除しました`);
  } catch (e) {
    $('edit-form').querySelector('.error').textContent = e.message;
  }
});

// ---- 設定 ----
$('open-settings').addEventListener('click', () => {
  for (const form of $('settings-dialog').querySelectorAll('form')) {
    form.reset();
    form.querySelector('.error').textContent = '';
  }
  $('import-result').textContent = '';
  $('settings-dialog').showModal();
});

$('export').addEventListener('click', () => {
  const url = URL.createObjectURL(new Blob([localStorage.getItem(STORAGE_KEY)], { type: 'application/json' }));
  const now = new Date();
  const date = [now.getFullYear(), now.getMonth() + 1, now.getDate()].map((n) => String(n).padStart(2, '0')).join('-');
  Object.assign(document.createElement('a'), { href: url, download: `mfa-backup-${date}.json` }).click();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
});

onSubmit($('import-form'), async (fields) => {
  $('import-result').textContent = '';
  const [file] = fields.file.files;
  if (file.size > MAX_FILE) throw new Error('ファイルが大きすぎます');
  const { accounts, skipped, encrypted } = await readBackup(new Uint8Array(await file.arrayBuffer()), fields.password.value);
  if (!session) return;
  const next = await addAccounts(session, accounts);
  if (!session) return;
  const added = next.accounts.length - session.accounts.length;
  if (added) await save(next);
  const summary = added ? `${added}件を追加しました` : '新しく追加されるアカウントはありませんでした';
  const notes = [];
  if (skipped.length) {
    notes.push(`次の${skipped.length}件は取り込めませんでした。`, ...skipped.map((s) => `・${s.label}: ${s.reason}`));
  }
  if (!encrypted) notes.push('読み込んだファイルは暗号化されていません。確認が済んだら削除してください。');
  $('import-form').reset();
  if (!notes.length) {
    $('settings-dialog').close();
    toast(summary);
    return;
  }
  // 読み落とすと困る内容なので、閉じるまで表示する
  $('import-result').textContent = [summary, ...notes].join('\n');
});

onSubmit($('password-form'), async (fields) => {
  checkNewPassword(fields.next.value, fields.confirm.value);
  const next = fields.next.value;
  await unseal(fields.current.value, localStorage.getItem(STORAGE_KEY)).catch(() => {
    throw new Error('現在のパスワードが違います');
  });
  const newLock = await createLock(next);
  if (!session) return;
  await save(session, newLock);
  $('settings-dialog').close();
  toast('パスワードを変更しました。バックアップも取り直してください');
});

for (const button of document.querySelectorAll('[data-close]')) {
  button.addEventListener('click', () => button.closest('dialog').close());
}
$('settings-dialog').addEventListener('close', () => {
  for (const form of $('settings-dialog').querySelectorAll('form')) form.reset();
});

// ---- 保存先と同期 ----
// cloud = { eTag, salt, lastSync, dirty }: 最後に同期したファイルの版と鍵の目印、日時、未同期の変更の有無
const APP_URL = new URL('./', location.href).href;
const cloudAvailable = ONEDRIVE.urls.includes(APP_URL);
let cloud = loadCloud();
let token = null; // メモリにだけ置く
let syncOnUnlock = false;
let syncing = false;

function loadCloud() {
  if (!cloudAvailable) return null;
  try {
    return JSON.parse(localStorage.getItem(CLOUD_KEY));
  } catch {
    return null; // 壊れていたら、つないでいない状態に戻す
  }
}
addEventListener('storage', (event) => {
  if (event.key !== CLOUD_KEY && event.key !== null) return;
  cloud = loadCloud(); // 別タブでの同期や変更に合わせる
  showCloud();
});

function setCloud(next) {
  cloud = next;
  try {
    if (next) localStorage.setItem(CLOUD_KEY, JSON.stringify(next));
    else localStorage.removeItem(CLOUD_KEY);
  } catch {
    // 記録できなくても、次回の同期で全体を統合し直すだけで済む
  }
  if (!next) token = null;
  showCloud();
}

function showCloud() {
  const last = cloud?.lastSync
    ? `最終同期: ${new Date(cloud.lastSync).toLocaleString('ja', { dateStyle: 'medium', timeStyle: 'short' })}`
    : 'まだ同期していません';
  const status = cloud ? `OneDrive ${last}${cloud.dirty ? '（未同期の変更があります）' : ''}` : '';
  $('sync-status').textContent = $('storage-status').textContent = status;
  $('sync-bar').hidden = !cloud;
  $('sync').classList.toggle('primary', !!cloud?.dirty);
  $('storage-section').hidden = !cloudAvailable;
  $('storage').value = cloud ? 'onedrive' : 'local';
}

// 通信用のコードは、使うときだけ読み込む
const loadDrive = () => import('./lib/onedrive.js');
async function login() {
  await (await loadDrive()).startLogin(ONEDRIVE.clientId, APP_URL);
}

class PasswordNeeded extends Error {}

// 取得 → 統合 → 保存。先に端末へ保存するので、途中で失敗しても登録は失われない
async function sync(password) {
  const drive = await loadDrive();
  const current = session;
  const check = () => { if (!current || session !== current) throw new Error('ロックされたため同期を中止しました'); };
  const same = (a, b) => JSON.stringify([a.accounts, a.deleted]) === JSON.stringify([b.accounts, b.deleted]);
  for (let attempt = 0; attempt < 3; attempt++) {
    const file = await drive.findFile(token);
    check();
    let changed = !file || cloud.dirty;
    // 前回の同期から更新されていなければ、その内容はすでに端末にある
    if (file && file.eTag !== cloud.eTag) {
      const text = await drive.download(file);
      check();
      const salt = saltOf(text);
      let { lock } = current;
      let content;
      if (salt === lock.salt) {
        content = await unsealWith(lock, text);
      } else {
        if (!password) throw new PasswordNeeded();
        const opened = await unseal(password, text).catch((e) => {
          throw e.message === 'パスワードが違います' ? new PasswordNeeded(e.message) : e;
        });
        content = opened;
        // OneDrive 側が前回の鍵のままなら、この端末でパスワードを変えている。それ以外は OneDrive 側に揃える
        if (salt !== cloud.salt) lock = opened.lock;
      }
      const remote = await normalizeVault(content);
      check();
      const merged = mergeVaults(remote, current);
      const adopted = lock !== current.lock;
      if (adopted || !same(merged, current)) await save(merged, lock);
      changed = salt !== current.lock.salt || !same(merged, remote);
    }
    const { accounts, deleted, lock } = current;
    let eTag = file?.eTag;
    if (changed) {
      const text = await seal(lock, { accounts, deleted });
      check();
      eTag = await drive.upload(token, text, file?.eTag);
      if (!eTag) continue; // 他の端末が先に更新したので、読み直して統合する
    }
    if (!cloud) return;
    // 送信中に変更があれば、未同期のまま残す
    setCloud({ eTag, salt: lock.salt, lastSync: Date.now(), dirty: current.accounts !== accounts || current.lock !== lock });
    return;
  }
  throw new Error('他の端末の更新と重なりました。もう一度同期してください');
}

async function runSync(password) {
  if (syncing || !session || !cloud) return;
  const { isValid } = await loadDrive();
  if (!isValid(token)) return login();
  syncing = true;
  $('sync').disabled = true;
  try {
    await sync(password);
    if ($('sync-dialog').open) $('sync-dialog').close();
    toast('同期しました');
  } catch (e) {
    if (!session) return;
    if (e instanceof PasswordNeeded && !$('sync-dialog').open) {
      $('sync-form').reset();
      $('sync-form').querySelector('.error').textContent = '';
      $('sync-dialog').showModal();
    } else if ($('sync-dialog').open) {
      throw e;
    } else {
      $('sync-status').textContent = `同期できませんでした: ${e.message}`;
    }
  } finally {
    syncing = false;
    $('sync').disabled = false;
  }
}

const reportSync = (promise) => promise.catch((e) => { $('sync-status').textContent = e.message; });
$('sync').addEventListener('click', () => reportSync(runSync()));
$('gate-sync').addEventListener('click', () => login().catch((e) => { $('gate-error').textContent = e.message; }));
onSubmit($('sync-form'), (fields) => runSync(fields.password.value));
$('sync-dialog').addEventListener('close', () => $('sync-form').reset());

$('storage').addEventListener('change', () => {
  const wanted = $('storage').value;
  showCloud(); // 切り替えが済むまで、表示は今の保存先のままにする
  if (wanted === 'local') {
    if (cloud && confirm('OneDrive との同期をやめますか？\nOneDrive のファイルは残ります。不要なら OneDrive で削除してください。')) setCloud(null);
  } else if (confirm('Microsoft のログイン画面に移動します。戻ったら、もう一度マスターパスワードを入力してください。')) {
    login().catch((e) => { $('storage-status').textContent = e.message; });
  }
});

// Microsoft のログイン画面から戻ったとき
async function resumeLogin() {
  if (!cloudAvailable || !location.hash.includes('state=')) return;
  $('gate-submit').disabled = true;
  try {
    token = await (await loadDrive()).finishLogin(ONEDRIVE.clientId, APP_URL);
    if (!token) return;
    if (!cloud) setCloud({ dirty: true });
    syncOnUnlock = true;
    $('gate-sync').hidden = true;
    $('gate-note').textContent = 'OneDrive に接続しました。マスターパスワードを入力すると同期します。';
  } catch (e) {
    $('gate-error').textContent = e.message;
  } finally {
    $('gate-submit').disabled = false;
  }
}

// ---- 起動 ----
function refuse(title, note) {
  $('gate-form').hidden = true;
  $('reset').hidden = true;
  $('gate-sync').hidden = true;
  $('gate-title').textContent = title;
  $('gate-note').textContent = note;
}

showGate();
showCloud();
if (window.top !== window.self) {
  // 他サイトに埋め込まれ、重ねた画面で操作を誘導される攻撃（クリックジャッキング）を防ぐ
  refuse('埋め込み表示では使えません', 'アドレスバーでこのアプリの URL を確認し、直接開いてください。');
} else if (!globalThis.crypto?.subtle) {
  refuse('この接続では使えません', '暗号化機能を使うため、https:// または http://localhost で開いてください。');
} else {
  resumeLogin();
}

// CSP の Trusted Types で、許可するスクリプト URL を sw.js だけに限る
const policy = window.trustedTypes?.createPolicy('sw', {
  createScriptURL: (url) => {
    if (url !== 'sw.js') throw new TypeError('許可されていないスクリプトです');
    return url;
  },
});
navigator.serviceWorker?.register(policy ? policy.createScriptURL('sw.js') : 'sw.js').catch(() => {});
