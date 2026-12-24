// 取り込みの検証用データ。秘密鍵はすべてダミー。
// ZIP は Info-ZIP の zip -P、Authenticator の JSON は拡張機能と同じ crypto-js 4.2.0 と Argon2id（@noble/hashes）で作成。
export const WINAUTH_TEXT = [
  "otpauth://totp/Git%20Hub:taro%20(work)?secret=JBSWY3DPEHPK3PXP&digits=6&issuer=Git+Hub&icon=GitHub",
  "otpauth://totp/BattleNet:Battle.net?secret=GEZDGNBVGY3TQOJQ&digits=8&issuer=BattleNet&serial=EU123412341234&icon=BattleNetAuthenticator",
  "otpauth://totp/Steam:alice?secret=JBSWY3DPEHPK3PXP&digits=5&issuer=Steam&deviceid=x&data=%7b%7d",
  "otpauth://totp/Trion:Rift?secret=JBSWY3DPEHPK3PXP&digits=8&issuer=Trion",
  "otpauth://hotp/Old:bob?secret=JBSWY3DPEHPK3PXP&digits=6&issuer=Old&counter=3",
  ""
].join('\r\n');
export const WINAUTH_ZIP = { password: 'zip-password', base64: 'UEsDBC0ACQAIAIM4mF0DqxGx//////////8LABQAd2luYXV0aC50eHQBABAA5QEAAAAAAAACAQAAAAAAAMw6SUVS7gQBczgvuBIKzXKs34XuqACeMhAM14VuklyPwYjwDyk36JUm0SLt875yTnHOgURVPJvMVrJuif3y5ysyPUa4bXoB3qawSrO5sdmg+yPImScRHCaMwykonoN+ud1GE3XHj9PbPVpI3WCtj9oapzsHd2w0KDtvxT/ebY57sU2NeQuVOGZP2UG8PQG/Sq1jscJqIDmoL6HgLJ7+qn5nupx/nZ2uFkuuOgfudOIQHUEW1g2sLskaHoxVsZ8Pg6qE6Wlz1/PK5511bn8/UXYmjLXQKqRKqLrtAxqY75kNxUrD1kqEo8h0yS+FclryAOlFVM5lk46dN7omlnFeFTQqQVBLBwgDqxGxAgEAAAAAAADlAQAAAAAAAFBLAQIeAy0ACQAIAIM4mF0DqxGxAgEAAOUBAAALAAAAAAAAAAEAAACAEQAAAAB3aW5hdXRoLnR4dFBLBQYAAAAAAQABADkAAABXAQAAAAA=' };
export const AUTHENTICATOR = {
  "password": "拡張 password",
  "v3": {
    "a": {
      "dataType": "EncOTPStorage",
      "keyId": "11111111-1111-4111-8111-111111111111",
      "index": 1,
      "data": "U2FsdGVkX1+ziR2ZG3/spkh4YtzeGjzjml+OOaUp9klSOFbwjA4m+yUhgLp1ZN4HtDX0+29QTJ32szecc9ZFsVtnSn1ppBTAzMcj7j6JnLJWEfruyW+GLSCD9Cec9vQrsDP53DjcdOPapekigCKOARJuNgGW4/I9cqK92otd7PaUStAMVUnfxNpkIsBbfAf2UV4jXV6ubAO/6CWJwPkQXaJQUTEngcAx+fX6OU4808LWT0APRoqrKuaMVClfbWvxJtyoRuG/oBnYh7rkx4ObQxdxP57odZB+Mb5wQRFsTRY="
    },
    "b": {
      "dataType": "EncOTPStorage",
      "keyId": "11111111-1111-4111-8111-111111111111",
      "index": 0,
      "data": "U2FsdGVkX18Njl/hQIJgi6mbfK6z0zywk0AA/mSpJXFmPMTDzrm+UiG11TOYj3m7B8Hvm5G5hjzC1L0XsmpGdXuscru4+J858uD7zmEcBgpWDgcXbvYpXYFf2jwPlRIgJycVvg/nXPk8JFVALiMeOwblzSExO3OiTBi4jXzoi1HFJcIzxtJE0NaLFuFre4jC0PuP0ptXRBtVZfaN1iXrTHQYQRdqDA33P7k4o2p0lTEvfepdYD1//x+75Ao+jCrsh8Q7RstupyoZZOdGDnlVYA=="
    },
    "11111111-1111-4111-8111-111111111111": {
      "dataType": "Key",
      "id": "11111111-1111-4111-8111-111111111111",
      "salt": "1a2b3c4d5e6f708192a3b4c5d6e7f809",
      "hash": "$argon2id$unused",
      "version": 3
    }
  },
  "v2": {
    "x": {
      "account": "taro",
      "issuer": "GitHub",
      "encrypted": true,
      "hash": "x",
      "index": 0,
      "type": "totp",
      "secret": "U2FsdGVkX19ie8BKYdrWuEB2VQgGTlVFl9bNAge5eTe16N30rNTi7E40Fdwqvz1P"
    },
    "key": {
      "enc": "U2FsdGVkX1/gICCi9t0iRnfLfQHuBNc68HQITmZ+zB4TGkXDKLceb3W+IQjDRrSpYcM9yfPfNOGQUYD/9asRsJuN4wP0IC4f0bBOhPaC7mp2TZx8WuTQ+gu26+FPNDvTrz0+vzi4tGMuGDPwrbzqh3jQDKVS3x4U0kojbwAyjYydRZAoGNN7+dhptpVUnctQQQofIPr2T05LBJ4PQ+mtY4TC8jx/ABSdiFW+Qj8XWniejxDlmfe4+ui6R6T6OHP6RoqFa6UPinark9hkm+Mxt51EoGAwh8pSgGmm+o7R2C+hHZGZM8mfLjmW5KXo7Q6pYHRICXHKRQqTFFntLgzavpsJ+ZaC/KNNd4OKfd/gxtM=",
      "hash": "unused"
    }
  },
  "v1": {
    "x": {
      "account": "taro",
      "issuer": "GitHub",
      "encrypted": true,
      "hash": "x",
      "index": 0,
      "type": "totp",
      "secret": "U2FsdGVkX1+OcYBltdJX+epD85WL3IA7nO+YkWkSPdAsyuxY6Snwkx0yHWlJ9zRv"
    }
  }
};
