// 実ブラウザで画面を操作するテスト。各テストは独立したブラウザ環境で並行して動く。
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFile, writeFile, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, extname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';
import QRCode from 'qrcode';
import { createLock, seal } from '../lib/vault.js';
import { generateCode, counterAt } from '../lib/otp.js';
import { WINAUTH_ZIP, AUTHENTICATOR } from './fixtures.js';

const ROOT = fileURLToPath(new URL('../', import.meta.url));
const TYPES = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.png': 'image/png', '.webmanifest': 'application/manifest+json' };
const PASSWORD = 'test-password-1';
const SECRET = 'JBSWY3DPEHPK3PXP';
let browser, dir, qrPng;

async function serve() {
  const server = createServer(async (req, res) => {
    const path = new URL(req.url, 'http://x').pathname;
    if (path === '/frame-test') {
      res.setHeader('content-type', 'text/html');
      return res.end('<iframe src="/" width="400" height="700"></iframe>');
    }
    try {
      const file = path === '/' ? 'index.html' : path.slice(1);
      const body = await readFile(join(ROOT, file));
      res.setHeader('content-type', TYPES[extname(file)] ?? 'text/plain');
      res.end(body);
    } catch {
      res.statusCode = 404;
      res.end();
    }
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const close = () => new Promise((resolve) => { server.close(resolve); server.closeAllConnections(); });
  return { url: `http://localhost:${server.address().port}/`, close };
}

// QR を映し続ける擬似カメラ映像
function cameraVideo(text) {
  const [W, H, M] = [640, 480, 8];
  const { size, data } = QRCode.create(text).modules;
  const luma = Buffer.alloc(W * H, 235);
  const [ox, oy] = [(W - size * M) >> 1, (H - size * M) >> 1];
  for (let y = 0; y < size * M; y++) {
    for (let x = 0; x < size * M; x++) {
      if (data[Math.floor(y / M) * size + Math.floor(x / M)]) luma[(oy + y) * W + ox + x] = 16;
    }
  }
  const frame = Buffer.concat([Buffer.from('FRAME\n'), luma, Buffer.alloc(W * H / 2, 128)]);
  return Buffer.concat([Buffer.from(`YUV4MPEG2 W${W} H${H} F10:1 Ip A1:1 C420\n`), ...Array(10).fill(frame)]);
}

// 新しい端末を1台用意し、ページのエラーと外部通信がないことも最後に確認する
async function device(fn, { path = '' } = {}) {
  const server = await serve();
  const context = await browser.newContext({ permissions: ['clipboard-read', 'clipboard-write', 'camera'] });
  context.setDefaultTimeout(10_000);
  const problems = [];
  context.on('request', (r) => { if (!/^(blob:|data:)/.test(r.url()) && !r.url().startsWith(server.url)) problems.push(`外部通信 ${r.url()}`); });
  const open = async (p = '') => {
    const page = await context.newPage();
    page.on('pageerror', (e) => problems.push(e.message));
    page.on('console', (m) => { if (m.type() === 'error') problems.push(m.text()); });
    page.on('dialog', (d) => d.accept());
    await page.goto(server.url + p);
    return page;
  };
  try {
    await fn(await open(path), { context, server, open });
    assert.deepEqual(problems, []);
  } finally {
    await context.close();
    await server.close();
  }
}

async function setup(page, password = PASSWORD) {
  await page.fill('#gate-password', password);
  await page.fill('#gate-confirm', password);
  await page.click('#gate-submit');
  await page.waitForSelector('#home:not([hidden])');
}
async function unlock(page, password = PASSWORD) {
  await page.fill('#gate-password', password);
  await page.click('#gate-submit');
}
async function add(page, issuer, name = 'taro', secret = SECRET) {
  await page.click('#open-add');
  await page.fill('#add-form [name=issuer]', issuer);
  await page.fill('#add-form [name=name]', name);
  await page.fill('#add-form [name=secret]', secret);
  await page.click('#add-form .primary');
}
const count = (page, n) => page.waitForFunction((x) => document.querySelectorAll('#list li').length === x, n);
const locked = (page) => page.waitForSelector('#gate:not([hidden])');
async function restore(page, accounts, password = 'backup-password') {
  const text = await seal(await createLock(password), accounts);
  await page.click('#open-settings');
  await page.setInputFiles('#import-form [name=file]', { name: 'b.json', mimeType: 'application/json', buffer: Buffer.from(text) });
  await page.fill('#import-form [name=password]', password);
  await page.click('#import-form button');
}

describe('画面操作', { concurrency: 4, timeout: 90_000 }, () => {
  before(async () => {
    dir = await mkdtemp(join(tmpdir(), 'mfa-e2e-'));
    const video = join(dir, 'camera.y4m');
    await writeFile(video, cameraVideo('otpauth://totp/AWS:admin?secret=GEZDGNBVGY3TQOJQ&issuer=AWS&digits=8&period=60'));
    qrPng = { name: 'qr.png', mimeType: 'image/png', buffer: await QRCode.toBuffer(`otpauth://totp/GitHub:taro?secret=${SECRET}&issuer=GitHub`, { width: 400 }) };
    browser = await chromium.launch({
      args: ['--use-fake-ui-for-media-stream', '--use-fake-device-for-media-stream', `--use-file-for-fake-video-capture=${video}`],
    });
  });
  after(async () => {
    await browser?.close();
    await rm(dir, { recursive: true, force: true });
  });

  test('弱いパスワードと確認の不一致を拒否する', () => device(async (page) => {
    for (const [a, b, message] of [['short', 'short', '12文字以上'], ['aaaaaaaaaaaaa', 'aaaaaaaaaaaaa', '推測されやすい'], [PASSWORD, 'other-password', '一致しません']]) {
      await page.fill('#gate-password', a);
      await page.fill('#gate-confirm', b);
      await page.click('#gate-submit');
      await page.locator('#gate-error', { hasText: message }).waitFor();
    }
  }));

  test('QR 画像とカメラから登録し、重複は拒否する', () => device(async (page) => {
    await setup(page);
    await page.click('#open-add');
    await page.setInputFiles('#image-file', qrPng);
    await count(page, 1);
    await page.click('#open-add');
    await page.click('#scan');
    await count(page, 2);
    assert.equal(await page.evaluate(() => document.querySelector('#video').srcObject), null);
    await page.click('#open-add');
    await page.setInputFiles('#image-file', qrPng);
    await page.getByText('登録済み').waitFor();
  }));

  test('画面の共有から登録でき、共有を止めると読み取りも終わる', () => device(async (page) => {
    // 共有する画面の選択はブラウザの外側の UI なので、画面の映像だけを差し替える
    await page.evaluate(async (bytes) => {
      const qr = await createImageBitmap(new Blob([new Uint8Array(bytes)]));
      navigator.mediaDevices.getDisplayMedia = async () => {
        if (window.shareMode === 'deny') throw new DOMException('', 'NotAllowedError');
        const canvas = Object.assign(document.createElement('canvas'), { width: 2560, height: 1440 });
        const context = canvas.getContext('2d');
        const draw = () => {
          context.fillStyle = '#fff';
          context.fillRect(0, 0, 2560, 1440);
          if (window.shareMode === 'qr') context.drawImage(qr, 1900, 300, 160, 160);
        };
        draw();
        setInterval(draw, 100);
        return (window.shared = canvas.captureStream(10));
      };
    }, [...qrPng.buffer]);
    const mode = (value) => page.evaluate((v) => { window.shareMode = v; }, value);
    const ended = () => page.waitForFunction(() => window.shared.getTracks().every((t) => t.readyState === 'ended')
      && document.querySelector('#video').srcObject === null);
    await setup(page);
    await page.click('#open-add');
    await mode('deny');
    await page.click('#scan-screen');
    await page.getByText('画面の共有がキャンセルされた').waitFor();
    await mode('blank');
    await page.click('#scan-screen');
    await page.waitForSelector('#video:not([hidden])');
    await page.click('#scan-screen');
    await ended();
    await page.click('#scan-screen');
    await page.waitForSelector('#video:not([hidden])');
    // ブラウザ側の「共有を停止」に相当
    await page.evaluate(() => { const [t] = window.shared.getTracks(); t.stop(); t.dispatchEvent(new Event('ended')); });
    await ended();
    await page.getByRole('button', { name: '画面から読み取る' }).waitFor();
    await mode('qr');
    await page.click('#scan-screen');
    await count(page, 1);
    await ended();
  }));

  test('画面の共有に対応しないブラウザではボタンを出さない', () => device(async (page, { context, open }) => {
    await context.addInitScript(() => { delete MediaDevices.prototype.getDisplayMedia; });
    const other = await open();
    await setup(other);
    await other.click('#open-add');
    assert.equal(await other.locator('#scan').isVisible(), true);
    assert.equal(await other.locator('#scan-screen').isVisible(), false);
  }));

  test('正しいコードを表示・コピーし、編集・検索・削除できる', () => device(async (page) => {
    await setup(page);
    await add(page, 'GitHub', 'taro', 'bad1');
    await page.getByText('使えない文字').waitFor();
    await page.fill('#add-form [name=secret]', SECRET);
    await page.click('#add-form .primary');
    await page.waitForFunction(() => /^\d{6}$/.test(document.querySelector('.code')?.textContent));
    const from = counterAt(30);
    await page.click('.copy');
    await page.getByText('コピーしました').waitFor();
    const copied = await page.evaluate(() => navigator.clipboard.readText());
    // 更新の瞬間に重なっても失敗しないよう、直前と直後の時間枠を許す
    const valid = await Promise.all([from - 1, from, from + 1].map((n) => generateCode({ secret: SECRET, algorithm: 'SHA1', digits: 6 }, n)));
    assert.ok(valid.includes(copied));
    await add(page, 'AWS');
    await count(page, 2);
    await page.fill('#search', 'aws');
    await count(page, 1);
    await page.click('.edit');
    await page.fill('#edit-form [name=name]', 'root');
    await page.click('#edit-form .primary');
    await page.getByText('root').waitFor();
    await page.click('.edit');
    await page.click('#delete');
    await count(page, 0);
    await page.fill('#search', '');
    await count(page, 1);
  }));

  test('並べ替えと絞り込みができ、並べ替えだけが次回も残る', () => device(async (page) => {
    const names = () => page.locator('.who').allTextContents();
    await setup(page);
    await add(page, 'GitHub', 'zoe');
    await count(page, 1);
    assert.equal(await page.locator('#controls').isVisible(), false);
    await page.click('#lock');
    await unlock(page);
    await count(page, 1);
    await restore(page, [['aws', 'user10'], ['GitHub', 'bob'], ['', 'carol'], ['AWS', 'user2']]
      .map(([issuer, name]) => ({ issuer, name, secret: SECRET })));
    await count(page, 5);
    const added = ['GitHubzoe', 'awsuser10', 'GitHubbob', 'carol', 'AWSuser2'];
    assert.deepEqual(await names(), added);
    await page.selectOption('#sort', 'newest');
    assert.deepEqual(await names(), added.toReversed());
    await page.selectOption('#sort', 'name');
    assert.deepEqual(await names(), ['GitHubbob', 'carol', 'AWSuser2', 'awsuser10', 'GitHubzoe']);
    await page.selectOption('#sort', 'issuer');
    assert.deepEqual(await names(), ['AWSuser2', 'awsuser10', 'carol', 'GitHubbob', 'GitHubzoe']);
    await page.selectOption('#filter', '（サービス名なし）');
    assert.deepEqual(await names(), ['carol']);
    await page.selectOption('#filter', 'GitHub');
    assert.deepEqual(await names(), ['GitHubbob', 'GitHubzoe']);
    await page.fill('#search', 'zoe');
    assert.deepEqual(await names(), ['GitHubzoe']);
    await page.fill('#search', '');
    // 絞り込み中のサービスが改名でなくなったら、すべての表示に戻る
    for (const name of ['bob', 'zoe']) {
      await page.locator('#list li', { hasText: name }).locator('.edit').click();
      await page.fill('#edit-form [name=issuer]', 'GitLab');
      await page.click('#edit-form .primary');
      await page.locator('#edit-dialog').waitFor({ state: 'hidden' });
    }
    await count(page, 5);
    assert.equal(await page.inputValue('#filter'), '');
    await page.selectOption('#filter', 'GitLab');
    await page.reload();
    await unlock(page);
    await count(page, 5);
    assert.equal(await page.inputValue('#sort'), 'issuer');
    assert.equal(await page.inputValue('#filter'), '');
  }));

  test('画面の幅に応じて列数が変わり、横にはみ出さない', () => device(async (page) => {
    await setup(page);
    await restore(page, Array.from({ length: 8 }, (_, i) => (
      { issuer: `Service${i}${'x'.repeat(100)}`, name: 'taro', secret: SECRET, digits: 8 })));
    await count(page, 8);
    for (const [width, columns] of [[320, 1], [390, 1], [768, 2], [1024, 3], [1440, 4]]) {
      await page.setViewportSize({ width, height: 800 });
      const result = await page.evaluate(() => ({
        columns: new Set([...document.querySelectorAll('#list li')].map((li) => li.offsetLeft)).size,
        overflow: document.documentElement.scrollWidth > innerWidth,
      }));
      assert.deepEqual(result, { columns, overflow: false }, `${width}px`);
    }
  }));

  test('長いサービス名とアカウント名を、行を分けてすべて表示する', () => device(async (page) => {
    await setup(page);
    await restore(page, [
      { issuer: 'Example Corporation Production Console', name: 'very.long.account.name@subdomain.example.co.jp', secret: SECRET },
      { issuer: 'x'.repeat(80), name: 'とても長いアカウント名'.repeat(6), secret: SECRET, digits: 8 },
      { issuer: 'GitHub', name: 'taro', secret: SECRET },
    ]);
    await count(page, 3);
    for (const width of [320, 390, 1024]) {
      await page.setViewportSize({ width, height: 800 });
      const result = await page.evaluate(() => [...document.querySelectorAll('.copy')].map((copy) => {
        const box = copy.getBoundingClientRect();
        const [issuer, name] = [...copy.querySelectorAll('.who > *')].map((e) => {
          const range = document.createRange();
          range.selectNodeContents(e);
          return range.getBoundingClientRect();
        });
        return {
          stacked: name.top >= issuer.bottom - 1,
          visible: [issuer, name].every((r) => r.left >= box.left && r.right <= box.right + 1 && r.top >= box.top && r.bottom <= box.bottom),
        };
      }));
      assert.deepEqual(result, Array(3).fill({ stacked: true, visible: true }), `${width}px`);
    }
  }));

  test('保存データとロック後の画面に秘密が残らない', () => device(async (page) => {
    await setup(page);
    await add(page, 'MyBank', 'alice');
    await add(page, 'GitHub', 'taro'); // 絞り込みの選択肢を出しておく
    await count(page, 2);
    const stored = await page.evaluate(() => JSON.stringify({ ...localStorage }) + JSON.stringify({ ...sessionStorage }) + document.cookie);
    for (const word of [SECRET, 'MyBank', 'alice', PASSWORD]) assert.ok(!stored.includes(word), word);
    await page.click('#open-add');
    await page.fill('#add-form [name=secret]', SECRET);
    await page.evaluate(() => document.querySelector('#lock').click());
    await locked(page);
    const left = await page.evaluate(() => document.body.innerHTML + [...document.querySelectorAll('input')].map((i) => i.value).join());
    for (const word of [SECRET, 'MyBank', 'alice', PASSWORD]) assert.ok(!left.includes(word), word);
    await unlock(page, 'wrong-password');
    await page.locator('#gate-error', { hasText: 'パスワードが違います' }).waitFor();
  }));

  test('バックアップを保存し、パスワード変更後もオフラインで開ける', () => device(async (page, { context, server }) => {
    await setup(page);
    await add(page, 'GitHub');
    await count(page, 1);
    await page.click('#open-settings');
    const [download] = await Promise.all([page.waitForEvent('download'), page.click('#export')]);
    assert.ok(!(await readFile(await download.path(), 'utf8')).includes('GitHub'));
    await page.fill('#password-form [name=current]', PASSWORD);
    await page.fill('#password-form [name=next]', 'changed-password');
    await page.fill('#password-form [name=confirm]', 'changed-password');
    await page.click('#password-form button');
    await page.getByText('変更しました').waitFor();
    await page.evaluate(() => navigator.serviceWorker.ready);
    await page.waitForFunction(async () => (await navigator.serviceWorker.getRegistration()).active?.state === 'activated');
    await server.close();
    await context.setOffline(true);
    await page.reload();
    await unlock(page, PASSWORD);
    await page.locator('#gate-error', { hasText: 'パスワードが違います' }).waitFor();
    await unlock(page, 'changed-password');
    await count(page, 1);
    await page.click('#open-add');
    await page.setInputFiles('#image-file', qrPng);
    await page.getByText('登録済み').waitFor(); // オフラインでも QR を読めている
  }));

  test('放置と別タブでの変更でロックする', () => device(async (page, { open }) => {
    await setup(page);
    await add(page, 'GitHub');
    await count(page, 1);
    const other = await open();
    await unlock(other);
    await count(other, 1);
    await add(other, 'AWS');
    await count(other, 2);
    await locked(page);
    await other.evaluate(() => { const now = Date.now; Date.now = () => now() + 301_000; });
    await locked(other);
  }));

  test('WinAuth と Authenticator のバックアップを取り込める', () => device(async (page) => {
    const load = async (name, buffer, password) => {
      await page.setInputFiles('#import-form [name=file]', { name, mimeType: 'application/octet-stream', buffer });
      await page.fill('#import-form [name=password]', password);
      await page.click('#import-form button');
    };
    await setup(page);
    await page.click('#open-settings');
    const zip = Buffer.from(WINAUTH_ZIP.base64, 'base64');
    await load('winauth.zip', zip, '');
    await page.getByText('暗号化されています').waitFor();
    await load('winauth.zip', zip, 'wrong');
    await page.locator('#import-form .error', { hasText: 'パスワードが違います' }).waitFor();
    await load('winauth.zip', zip, WINAUTH_ZIP.password);
    // 取り込めなかったものは、閉じるまで表示する
    await page.locator('#import-result', { hasText: 'Steam:alice' }).waitFor();
    await count(page, 2);
    await load('authenticator.txt', Buffer.from(`otpauth://totp/Plain:taro?secret=${SECRET}&issuer=Plain`), '');
    await page.locator('#import-result', { hasText: '削除してください' }).waitFor();
    await count(page, 3);
    await load('authenticator.json', Buffer.from(JSON.stringify(AUTHENTICATOR.v3)), AUTHENTICATOR.password);
    await page.locator('#settings-dialog').waitFor({ state: 'hidden' });
    await count(page, 5);
    // ロックすると、取り込み結果に出たアカウント名も消える
    await page.click('#open-settings');
    await load('winauth.zip', zip, WINAUTH_ZIP.password);
    await page.locator('#import-result', { hasText: 'Steam:alice' }).waitFor();
    await count(page, 5);
    await page.evaluate(() => document.querySelector('#lock').click());
    await locked(page);
    assert.ok(!(await page.evaluate(() => document.body.innerHTML)).includes('alice'));
  }));

  test('攻撃: バックアップ内の HTML やスクリプトは文字として扱う', () => device(async (page) => {
    await setup(page);
    const html = '<img src=x onerror="window.hacked=1"><script>window.hacked=1</script>';
    await restore(page, [{ issuer: html, name: html, secret: SECRET }]);
    await count(page, 1);
    assert.equal(await page.locator('.who b').textContent(), html);
    assert.equal(await page.locator('#list img, #list script').count(), 0);
    assert.equal(await page.evaluate(() => window.hacked), undefined);
  }));

  test('攻撃: 不正な項目を含むバックアップは1件も取り込まない', () => device(async (page) => {
    await setup(page);
    await restore(page, [{ issuer: 'ok', secret: SECRET }, { issuer: 'bad', secret: SECRET, period: -1 }]);
    await page.getByText('更新間隔が正しくありません').waitFor();
    await count(page, 0);
  }));

  test('攻撃: 他ページへの埋め込みでは入力欄を出さない', () => device(async (page) => {
    const frame = page.frameLocator('iframe');
    await frame.getByText('埋め込み表示では使えません').waitFor();
    assert.equal(await frame.locator('#gate-form').isVisible(), false);
  }, { path: 'frame-test' }));

  test('攻撃: CSP がコード注入と外部送信を止める', async () => {
    const server = await serve();
    const page = await browser.newPage();
    try {
      await page.goto(server.url);
      const result = await page.evaluate(async () => {
        const blocked = async (fn) => { try { await fn(); return false; } catch { return true; } };
        const inline = document.createElement('script');
        const html = await blocked(() => { document.createElement('div').innerHTML = '<b>x</b>'; });
        const script = await blocked(() => { inline.textContent = 'window.hacked=1'; document.head.append(inline); });
        const violation = new Promise((resolve) => document.addEventListener('securitypolicyviolation', (e) => {
          if (e.effectiveDirective === 'connect-src') resolve(true);
        }));
        const timeout = new Promise((resolve) => setTimeout(resolve, 3000, false));
        const send = await blocked(() => fetch('https://example.com/'));
        return { html, script: script || !window.hacked, send, violation: await Promise.race([violation, timeout]) };
      });
      assert.deepEqual(result, { html: true, script: true, send: true, violation: true });
    } finally {
      await page.close();
      await server.close();
    }
  });
});
