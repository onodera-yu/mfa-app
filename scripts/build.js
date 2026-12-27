// 公開するファイルだけを dist/ に集める（変換はしない）。
import { cpSync, mkdirSync, rmSync } from 'node:fs';

const root = new URL('../', import.meta.url);
const dist = new URL('dist/', root);
const PUBLISH = ['index.html', 'app.js', 'style.css', 'sw.js', 'manifest.webmanifest', '_headers', 'icons', 'lib', 'vendor'];

rmSync(dist, { recursive: true, force: true });
mkdirSync(dist);
for (const name of PUBLISH) cpSync(new URL(name, root), new URL(name, dist), { recursive: true });
