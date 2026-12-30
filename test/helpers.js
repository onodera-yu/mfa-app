// 実ブラウザを使うテストの共通部分
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { join, extname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('../', import.meta.url));
const TYPES = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.png': 'image/png', '.webmanifest': 'application/manifest+json' };
export const PASSWORD = 'test-password-1';
export const SECRET = 'JBSWY3DPEHPK3PXP';

export async function serve() {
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

export async function setup(page, password = PASSWORD) {
  await page.fill('#gate-password', password);
  await page.fill('#gate-confirm', password);
  await page.click('#gate-submit');
  await page.waitForSelector('#home:not([hidden])');
}
export async function unlock(page, password = PASSWORD) {
  await page.fill('#gate-password', password);
  await page.click('#gate-submit');
}
export async function add(page, issuer, name = 'taro', secret = SECRET) {
  await page.click('#open-add');
  await page.fill('#add-form [name=issuer]', issuer);
  await page.fill('#add-form [name=name]', name);
  await page.fill('#add-form [name=secret]', secret);
  await page.click('#add-form .primary');
}
export const count = (page, n) => page.waitForFunction((x) => document.querySelectorAll('#list li').length === x, n);
export const locked = (page) => page.waitForSelector('#gate:not([hidden])');
