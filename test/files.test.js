import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';

const root = new URL('../', import.meta.url);
const read = (path) => readFileSync(new URL(path, root), 'utf8');

test('同梱の jsQR が npm の公式配布物と一致する', () => {
  assert.equal(read('vendor/jsQR.js'), read('node_modules/jsqr/dist/jsQR.js'));
});

test('オフライン用の一覧に配信ファイルの漏れがない', () => {
  const list = read('sw.js').match(/FILES = \[([^\]]*)\]/)[1];
  const cached = [...list.matchAll(/'([^']+)'/g)].map((m) => m[1]).sort();
  const inside = (dir, pattern) => readdirSync(new URL(dir, root)).filter((f) => pattern.test(f)).map((f) => dir + f);
  assert.deepEqual(cached, [
    './', 'app.js', 'style.css', 'manifest.webmanifest',
    ...inside('lib/', /\.js$/), ...inside('vendor/', /\.js$/), ...inside('icons/', /\.(png|svg)$/),
  ].sort());
});

test('危険な DOM 操作や外部 URL への通信を含まない', () => {
  for (const file of ['app.js', 'sw.js', ...readdirSync(new URL('lib/', root)).map((f) => `lib/${f}`)]) {
    assert.doesNotMatch(read(file), /innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function|Math\.random|XMLHttpRequest|sendBeacon/, file);
  }
  assert.doesNotMatch(read('index.html'), /(src|href)="(https?:)?\/\/|unsafe-inline|unsafe-eval| on\w+=/);
});
