// OneDrive 連携の設定。clientId は公開してよい ID で、秘密ではない。
// urls は Microsoft Entra に登録したリダイレクト URI。ここにない URL で開くと、連携の項目を表示しない。
// 自分で設置する場合は、自分で登録した clientId と URL に書き換える（DEPLOY.md を参照）。
export const ONEDRIVE = {
  clientId: '279e8ee1-714f-4d38-8bd2-8c96c5ce6785',
  urls: ['https://mfa-app.onodera-yu.workers.dev/', 'http://localhost:8080/'],
};
