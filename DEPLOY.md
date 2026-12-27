# Cloudflare Pages で公開する

GitHub の `main` に取り込むたびに自動で公開されるようにする手順です。公開されるのはアプリのプログラムだけで、登録した秘密鍵は各端末の中にとどまります。

画面の名称は変わることがあります。違うときは [公式の手順](https://developers.cloudflare.com/pages/get-started/git-integration/) を確認してください。

## 1. アカウントを準備する

1. [Cloudflare](https://dash.cloudflare.com/sign-up) のアカウントを作り、2段階認証を有効にします。GitHub も同様です。どちらかを奪われると、改ざんしたアプリを配られます。
2. 両方のリカバリーコードを、このアプリ以外の場所に保管します。このアプリが開けないときに、公開元にも入れなくなるのを防ぐためです。

## 2. プロジェクトを作る

1. Cloudflare の管理画面で **Workers & Pages** → **Create application** → **Pages** → **Connect to Git**（または **Import an existing Git repository**）を選びます。Workers の作成画面に進まないよう注意してください。
2. GitHub と連携します。アクセスを許可するリポジトリは **Only select repositories** で、このリポジトリだけにします。
3. 次のように設定します。

| 項目 | 値 |
| --- | --- |
| Project name | 好きな名前。`名前.pages.dev` が URL になります |
| Production branch | `main` |
| Framework preset | None |
| Build command | `npm run build` |
| Build output directory | `dist` |
| Root directory | 空欄 |
| 環境変数 `SKIP_DEPENDENCY_INSTALL` | `1`（公開に不要なテスト用ライブラリを入れない） |

4. **Save and Deploy** を押し、完了を待ちます。

**URL は最初に決めてください。** URL が変わると別のアプリとして扱われ、登録は引き継がれません。

## 3. プレビュー公開を止める

初期設定では、`main` 以外のブランチも別の URL で誰でも見られる形で公開されます。プロジェクトの **Settings** → **Build** → **Branch control** で、Preview branch を **None** にします。

## 4. 公開結果を確かめる

`https://名前.pages.dev` で次を確認します。

- マスターパスワードの設定画面が表示される
- 次のコマンドの結果に `x-frame-options: DENY` が含まれる（`_headers` が効いている）

```bash
curl -sI https://名前.pages.dev/
```

- `https://名前.pages.dev/package.json` を開いても、`package.json` の中身が表示されない

## 5. スマホに入れる

1. 公開した URL を開きます。
   - iPhone: Safari の共有ボタン →「ホーム画面に追加」
   - Android: Chrome のメニュー →「ホーム画面に追加」または「アプリをインストール」
2. **ホーム画面のアイコンから開いて**、マスターパスワードを設定します。iPhone では Safari とホーム画面のアプリで保存場所が別のため、先に Safari で登録しないでください。
3. 登録を追加します。PC から移すときは、PC の「設定」で保存したバックアップをスマホで復元します。
4. 機内モードにして開き直し、コードが表示されることを確かめます。
5. 表示されたコードで実際にログインできることを確かめるまで、元の認証アプリは消さないでください。

## 更新と取り消し

- **更新:** 配信するファイルを変えたら `sw.js` の `VERSION` を上げて、`main` に取り込みます。スマホでは、アプリを完全に閉じて開き直すと新しい版になります（1回で変わらなければもう一度）。
- **取り消し:** 問題のある変更を `git revert` し、`VERSION` をさらに上げて `main` に取り込みます。`VERSION` が同じままだと、更新済みの端末に反映されません。
