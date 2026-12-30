// OneDrive のアプリ専用フォルダにある1つのファイルを読み書きする。扱うのは暗号化済みのデータだけ。
// 認証は PKCE。アクセストークンはメモリにだけ置き、端末には保存しない。
const AUTH = 'https://login.microsoftonline.com/consumers/oauth2/v2.0';
const FILE = 'https://graph.microsoft.com/v1.0/me/drive/special/approot:/mfa-vault.json';
const SCOPE = 'https://graph.microsoft.com/Files.ReadWrite.AppFolder';
const PENDING = 'mfa-onedrive-login';
const MAX_SIZE = 5_000_000;
// index.html の CSP（connect-src）と揃える
const DOWNLOAD_HOSTS = /^(my\.microsoftpersonalcontent\.com|([a-z0-9-]+\.)+1drv\.com)$/;

const toBase64Url = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)))
  .replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
const randomText = () => toBase64Url(crypto.getRandomValues(new Uint8Array(32)));

async function request(url, options) {
  try {
    return await fetch(url, { cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer', ...options });
  } catch {
    throw new Error('OneDrive に接続できませんでした。通信状態を確認してください');
  }
}

// Microsoft のログイン画面へ移動する
export async function startLogin(clientId, redirectUri) {
  const [state, verifier] = [randomText(), randomText()];
  const challenge = toBase64Url(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)));
  sessionStorage.setItem(PENDING, JSON.stringify({ state, verifier }));
  location.assign(`${AUTH}/authorize?${new URLSearchParams({
    client_id: clientId, redirect_uri: redirectUri, scope: SCOPE, state,
    response_type: 'code', response_mode: 'fragment', // サーバーの記録に残らないよう # 以降で受け取る
    code_challenge: challenge, code_challenge_method: 'S256',
  })}`);
}

// ログイン画面から戻ったときに呼ぶ。戻りでなければ null
export async function finishLogin(clientId, redirectUri) {
  const result = new URLSearchParams(location.hash.slice(1));
  if (!result.has('state')) return null;
  history.replaceState(null, '', location.pathname);
  const pending = JSON.parse(sessionStorage.getItem(PENDING) ?? 'null');
  sessionStorage.removeItem(PENDING);
  // このアプリが始めたログインでなければ使わない（他人のアカウントにつなぐ攻撃の対策）
  if (!pending || result.get('state') !== pending.state) throw new Error('ログインをやり直してください');
  if (result.get('error') === 'access_denied') throw new Error('OneDrive への接続がキャンセルされました');
  if (!result.get('code')) throw new Error(`Microsoft のログインに失敗しました（${result.get('error')}）`);
  const response = await request(`${AUTH}/token`, {
    method: 'POST',
    body: new URLSearchParams({
      client_id: clientId, redirect_uri: redirectUri, scope: SCOPE,
      grant_type: 'authorization_code', code: result.get('code'), code_verifier: pending.verifier,
    }),
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok || !body.access_token) {
    throw new Error(`Microsoft のログインに失敗しました（${body.error ?? response.status}）`);
  }
  return { value: body.access_token, expires: Date.now() + (Number(body.expires_in) - 60) * 1000 };
}

export const isValid = (token) => !!token && token.expires > Date.now();

async function fail(response) {
  const body = await response.json().catch(() => ({}));
  throw new Error(`OneDrive の処理に失敗しました（${response.status} ${body.error?.code ?? ''}）`);
}

// ファイルの情報。まだなければ null
export async function findFile(token) {
  const response = await request(FILE, { headers: { authorization: `Bearer ${token.value}` } });
  if (response.status === 404) return null;
  if (!response.ok) await fail(response);
  const item = await response.json();
  return { eTag: item.eTag, size: item.size, url: item['@microsoft.graph.downloadUrl'] };
}

export async function download({ size, url }) {
  if (size > MAX_SIZE) throw new Error('OneDrive のファイルが大きすぎます');
  const { protocol, hostname } = new URL(url);
  if (protocol !== 'https:' || !DOWNLOAD_HOSTS.test(hostname)) {
    throw new Error(`許可していない通信先のため中止しました（${hostname}）`);
  }
  const response = await request(url); // 一時的な URL なので、トークンは送らない
  if (!response.ok) await fail(response);
  return response.text();
}

// 読んだ後に他の端末が更新していたら、上書きせず null を返す
export async function upload(token, text, eTag) {
  const response = await request(`${FILE}:/content${eTag ? '' : '?@microsoft.graph.conflictBehavior=fail'}`, {
    method: 'PUT',
    headers: {
      authorization: `Bearer ${token.value}`, 'content-type': 'application/octet-stream',
      ...(eTag && { 'if-match': eTag }),
    },
    body: text,
  });
  if (response.status === 409 || response.status === 412) return null;
  if (!response.ok) await fail(response);
  return (await response.json()).eTag;
}
