// OneDrive を模したサーバーを相手に、複数の端末での同期を実ブラウザで確認する。
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { chromium } from 'playwright';
import { serve, setup, unlock, add, count, locked, PASSWORD } from './helpers.js';

let browser;
const HOST = 'https://my.microsoftpersonalcontent.com';
const hash = (text) => createHash('sha256').update(text).digest('base64url');

// 1つのファイルだけを持つ OneDrive とログイン画面
function fakeDrive() {
  const drive = {
    text: null, version: 0, uploads: 0, deny: false, badState: false, host: HOST, beforeUpload: null, challenge: '',
    async handle(route) {
      const request = route.request();
      const url = new URL(request.url());
      const cors = { 'access-control-allow-origin': '*', 'access-control-allow-headers': '*, authorization, if-match', 'access-control-allow-methods': '*' };
      const send = (status, body) => route.fulfill({ status, headers: cors, contentType: 'application/json', body: JSON.stringify(body) });
      if (request.method() === 'OPTIONS') return route.fulfill({ status: 204, headers: cors });
      if (url.pathname.endsWith('/authorize')) {
        const q = url.searchParams;
        assert.equal(q.get('scope'), 'https://graph.microsoft.com/Files.ReadWrite.AppFolder');
        drive.challenge = q.get('code_challenge');
        const result = new URLSearchParams({ state: drive.badState ? 'forged' : q.get('state'), ...(drive.deny ? { error: 'access_denied' } : { code: 'c' }) });
        return route.fulfill({ status: 302, headers: { location: `${q.get('redirect_uri')}#${result}` } });
      }
      if (url.pathname.endsWith('/token')) {
        const q = new URLSearchParams(request.postData());
        assert.equal(hash(q.get('code_verifier')), drive.challenge);
        return send(200, { access_token: 'secret-token', expires_in: 3600 });
      }
      if (url.origin === HOST) {
        assert.equal(request.headers().authorization, undefined);
        return route.fulfill({ status: 200, headers: cors, body: drive.text });
      }
      assert.equal(request.headers().authorization, 'Bearer secret-token');
      if (request.method() === 'PUT') {
        await drive.beforeUpload?.();
        const match = request.headers()['if-match'];
        if (match ? match !== `v${drive.version}` : drive.text !== null) return send(match ? 412 : 409, {});
        drive.text = request.postData();
        drive.version++;
        drive.uploads++;
        return send(200, { eTag: `v${drive.version}` });
      }
      if (drive.text === null) return send(404, {});
      return send(200, { eTag: `v${drive.version}`, size: drive.text.length, '@microsoft.graph.downloadUrl': `${drive.host}/file?tempauth=x` });
    },
  };
  return drive;
}

async function scenario(fn) {
  const server = await serve();
  const drive = fakeDrive();
  const contexts = [];
  const problems = [];
  const device = async () => {
    const context = await browser.newContext({ serviceWorkers: 'block' });
    contexts.push(context);
    context.setDefaultTimeout(10_000);
    await context.route(/^https:/, (route) => drive.handle(route).catch((e) => { problems.push(e.message); return route.abort(); }));
    await context.route('**/lib/config.js', (route) => route.fulfill({
      contentType: 'text/javascript', body: `export const ONEDRIVE = { clientId: 'test', urls: ['${server.url}'] };`,
    }));
    const page = await context.newPage();
    page.on('pageerror', (e) => problems.push(e.message));
    page.on('dialog', (d) => d.accept());
    await page.goto(server.url);
    return page;
  };
  try {
    await fn({ device, drive, server });
    assert.deepEqual(problems, []);
  } finally {
    await Promise.all(contexts.map((c) => c.close()));
    await server.close();
  }
}

const synced = (page) => page.waitForFunction(() => /最終同期/.test(document.querySelector('#sync-status').textContent)
  && !/未同期/.test(document.querySelector('#sync-status').textContent) && !document.querySelector('#sync').disabled);
async function connect(page, password = PASSWORD) {
  await page.click('#open-settings');
  await page.selectOption('#storage', 'onedrive');
  await page.getByText('OneDrive に接続しました').waitFor();
  await unlock(page, password);
}
async function sync(page) {
  await page.evaluate(() => { document.querySelector('#toast').textContent = ''; });
  await page.click('#sync');
  await page.locator('#toast', { hasText: '同期しました' }).waitFor();
}
const issuers = (page) => page.locator('.who b').allTextContents();
async function edit(page, issuer, action) {
  await page.getByLabel(`${issuer} を編集`).click();
  await action();
  await page.waitForFunction(() => !document.querySelector('#edit-dialog').open);
}

describe('OneDrive との同期', { concurrency: 4, timeout: 90_000 }, () => {
  before(async () => { browser = await chromium.launch(); });
  after(() => browser?.close());

  test('2台の追加・編集・削除が両方に反映され、送るのは暗号文だけ', () => scenario(async ({ device, drive }) => {
    const [one, two] = [await device(), await device()];
    await setup(one);
    await add(one, 'GitHub');
    await add(one, 'AWS');
    await count(one, 2);
    await connect(one);
    await synced(one);
    for (const word of ['GitHub', 'JBSWY3DPEHPK3PXP', PASSWORD]) assert.ok(!drive.text.includes(word));

    await setup(two);
    await add(two, 'Google');
    await count(two, 1);
    await connect(two); // 同じパスワードなら、改めて聞かれない
    await synced(two);
    assert.deepEqual(await issuers(two), ['GitHub', 'AWS', 'Google']);

    await edit(two, 'GitHub', async () => { await two.fill('#edit-form [name=issuer]', 'GitHub2'); await two.click('#edit-form .primary'); });
    await edit(two, 'AWS', () => two.click('#delete'));
    await two.getByText('未同期の変更があります').first().waitFor();
    await sync(two);
    await sync(one);
    assert.deepEqual(await issuers(one), ['GitHub2', 'Google']);

    const { uploads } = drive;
    await sync(one);
    await sync(two);
    assert.equal(drive.uploads, uploads); // 変更がなければ送らない
    const stored = await one.evaluate(() => JSON.stringify({ ...localStorage, ...sessionStorage }) + location.href);
    assert.ok(!/secret-token|code=/.test(stored));
    await one.reload();
    await locked(one);
    await one.click('#gate-sync');
    await one.getByText('OneDrive に接続しました').waitFor();
    await unlock(one);
    await count(one, 2);
    await synced(one);
    assert.deepEqual(await issuers(one), ['GitHub2', 'Google']);
  }));

  test('マスターパスワードの違いと変更に対応する', () => scenario(async ({ device }) => {
    const [one, two] = [await device(), await device()];
    await setup(one);
    await add(one, 'GitHub');
    await count(one, 1);
    await connect(one);
    await synced(one);
    await setup(two, 'other-password');
    await add(two, 'Google');
    await count(two, 1);
    await connect(two, 'other-password');
    await two.waitForSelector('#sync-dialog[open]');
    await two.fill('#sync-form [name=password]', 'wrong-password');
    await two.click('#sync-form .primary');
    await two.locator('#sync-form .error', { hasText: 'パスワードが違います' }).waitFor();
    await two.fill('#sync-form [name=password]', PASSWORD);
    await two.click('#sync-form .primary');
    await synced(two);
    await count(two, 2);
    await two.click('#lock');
    await unlock(two); // OneDrive 側のパスワードに揃う
    await count(two, 2);

    // 1台目でパスワードを変え、2台目も変更を送った後に同期する
    const change = async (page) => {
      await page.click('#open-settings');
      await page.fill('#password-form [name=current]', PASSWORD);
      await page.fill('#password-form [name=next]', 'changed-password');
      await page.fill('#password-form [name=confirm]', 'changed-password');
      await page.click('#password-form button');
      await page.getByText('変更しました').waitFor();
    };
    await change(one);
    await add(two, 'AWS');
    await count(two, 3);
    await sync(two);
    await one.click('#sync');
    await one.waitForSelector('#sync-dialog[open]');
    await one.fill('#sync-form [name=password]', PASSWORD);
    await one.click('#sync-form .primary');
    await synced(one);
    await count(one, 3);
    await one.click('#lock');
    await unlock(one, 'changed-password'); // 変更後のパスワードが保たれる
    await count(one, 3);
    await two.click('#sync');
    await two.waitForSelector('#sync-dialog[open]');
    await two.fill('#sync-form [name=password]', 'changed-password');
    await two.click('#sync-form .primary');
    await two.waitForFunction(() => !document.querySelector('#sync-dialog').open);
    await two.click('#lock');
    await unlock(two, 'changed-password');
    await count(two, 3);
  }));

  test('送信の直前に他の端末が更新しても、上書きせずに統合する', () => scenario(async ({ device, drive }) => {
    const [one, two] = [await device(), await device()];
    for (const page of [one, two]) {
      await setup(page);
      await connect(page);
      await synced(page);
    }
    await add(one, 'GitHub');
    await count(one, 1);
    await add(two, 'Google');
    await count(two, 1);
    drive.beforeUpload = async () => { drive.beforeUpload = null; await sync(two); };
    await sync(one);
    assert.deepEqual((await issuers(one)).sort(), ['GitHub', 'Google']);
    await sync(two);
    assert.deepEqual((await issuers(two)).sort(), ['GitHub', 'Google']);
  }));

  test('失敗や中止をしても端末の登録は残り、やめるとファイルを残して切り離す', () => scenario(async ({ device, drive }) => {
    const page = await device();
    await setup(page);
    await add(page, 'GitHub');
    await count(page, 1);
    const start = async (message) => {
      await page.click('#open-settings');
      await page.selectOption('#storage', 'onedrive');
      await page.locator('#gate-error', { hasText: message }).waitFor();
      assert.equal(await page.evaluate(() => localStorage.getItem('mfa-cloud')), null);
      await unlock(page);
      await count(page, 1);
    };
    drive.deny = true;
    await start('キャンセル');
    drive.deny = false;
    drive.badState = true; // 他人が用意したログイン結果
    await start('やり直して');
    drive.badState = false;
    await connect(page);
    await synced(page);

    const good = drive.text;
    const fails = async (message) => {
      drive.version++;
      await page.click('#sync');
      await page.locator('#sync-status', { hasText: message }).waitFor();
      assert.deepEqual(await issuers(page), ['GitHub']);
    };
    drive.text = 'broken';
    await fails('壊れています');
    drive.host = 'https://evil.example';
    await fails('許可していない通信先');
    drive.host = HOST;
    drive.text = good;
    await sync(page);

    await page.click('#open-settings');
    await page.selectOption('#storage', 'local');
    await page.waitForFunction(() => localStorage.getItem('mfa-cloud') === null);
    assert.equal(await page.locator('#sync').isVisible(), false);
    assert.ok(drive.text);
  }));

  test('登録していない URL で開いたときは、保存先の項目を出さない', async () => {
    const server = await serve();
    const page = await browser.newPage();
    try {
      await page.goto(server.url);
      await setup(page);
      await page.click('#open-settings');
      assert.equal(await page.locator('#storage-section').isVisible(), false);
      assert.equal(await page.locator('#sync').isVisible(), false);
    } finally {
      await page.close();
      await server.close();
    }
  });
});
