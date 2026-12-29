# hajimu_auth

## 公式パッケージの導入

v0.1.1 の対象は macOS arm64、Linux x64（Ubuntu 24.04）、Windows x64（MSYS2 UCRT64）です。はじむ v1.6.0 を使用します。
新しいプロジェクトでは最初に `nihongo pkg init` を実行します。

```sh
brew install libsodium openssl@3
nihongo pkg add hajimu_auth
```

はじむからは `取り込む "hajimu_auth" として P` で使用できます。
以下のビルド手順はソースから開発する場合のものです。

はじむ v1.6.0 用。公開クライアントの OAuth 2.0 認可コードフロー（PKCE S256）、
OIDC のトークンエンドポイント由来の ID トークン、RS256 JWT を扱う。
## ソースビルドと試験

C++17、libsodium、OpenSSL 3、libcurl を使用。JSON for Modern C++ 3.12.0 は同梱。

- macOS：Xcode Command Line Tools、Homebrew の libsodium と openssl@3、システム libcurl。
- Ubuntu 24.04 x64：build-essential、libsodium-dev、libssl-dev、libcurl4-openssl-dev、ca-certificates。試験は python3、openssl。
- Windows x64：MSYS2 UCRT64 の make と、以下のネイティブパッケージ。
  mingw-w64-ucrt-x86_64-gcc、mingw-w64-ucrt-x86_64-libsodium、
  mingw-w64-ucrt-x86_64-openssl、mingw-w64-ucrt-x86_64-curl、
  mingw-w64-ucrt-x86_64-python（試験のみ）。

Windows では実行時にも UCRT64 の bin を PATH に含め、DLL と CA 証明書を利用できる状態にする。
試験には UCRT64 の python3 と openssl を使い、ループバックHTTPS通信を許可する。
パッケージ直下で実行する。

```sh
make
../../../jp/nihongo examples/quickstart.jp
make test HAJIMU=../../../jp/nihongo
# Windows UCRT64
make test HAJIMU=C:/path/to/hajimu.exe
```

make に SODIUM と OPENSSL で各 prefix を指定可。Python 3 と openssl コマンドは試験専用。
quickstart は架空の認可URLを表示するだけで、外部通信はしない。

## 認可とコード交換

```text
取り込む "./hajimu_auth.hjp" として A
var verifier = A["検証子生成"]()
var state = A["認証乱数"]()
var nonce = A["認証乱数"]()
var url = A["認可URL"]("https://id.example/authorize", "demo", "https://app.example/cb", "openid profile", state, nonce, verifier)
```

| 日本語 | English（引数順） | 戻り値 |
|---|---|---|
| 認証乱数 | random_token() | 32バイトの暗号学的乱数をパディングなしBase64URL化 |
| 検証子生成 | pkce_verifier() | 43文字の verifier |
| チャレンジ | pkce_challenge(verifier) | S256。入力は RFC 7636 の43〜128文字 |
| 状態照合 | state_matches(expected, returned) | 一致なら真 |
| 認可URL | authorization_url(endpoint, client, redirect, scope, state, nonce, verifier) | 認可URL |
| 交換本文 | token_form(client, redirect, code, verifier, expectedState, returnedState) | state照合済みのフォーム本文 |
| コード交換 | exchange_code(endpoint, client, redirect, code, verifier, expectedState, returnedState) | HTTPS POST 成功時のJSON文字列 |
| CA指定コード交換 | exchange_code_with_ca(上記7引数, caFile) | 信頼するPEM CAファイルをこの通信に指定 |
| 文字列項目 | json_string(json, key) | 最上位の文字列値。これだけでは署名検証しない |

endpoint は固定したHTTPS URL。redirect は登録済みHTTPSまたはポート付きHTTPループバック。
クエリ、フラグメント、ユーザー情報は付けない。交換はリダイレクト禁止、接続5秒、全体20秒、
応答1 MiBまで。HTTP 200で access_token と token_type を確認。返却トークン自体の検証は別途必要。

アプリ側でブラウザとコールバックを扱う。state・nonce・verifier は毎回別々に作り、
発行者・セッションと結び付けて短時間だけ保持し、一度だけ使う。戻り先の照合、エラーや
重複パラメータの拒否も行う。以下は受信後の成功経路（各段階で null なら中止する）。

```text
var response = A["コード交換"]("https://id.example/token", "demo", "https://app.example/cb", code, verifier, state, returnedState)
var token = A["文字列項目"](response, "id_token")
var sub = A["利用者識別子"](token, publicPem, "https://id.example", "demo", nonce)
```

## 固定発行者と鍵更新

サーバーの信頼済み設定から issuer と client ID を一度だけ登録する。
**JWT内の iss、URLパラメータ、ユーザーの入力から登録しない。** 登録は外部通信を行う。
ハンドルも外部から受け取らず、開始した認可セッションと同じものをコールバックで使う。
固定値の登録はアプリの責任であり、プラグインが任意の登録先を信頼判定するわけではない。

| 日本語 | English（引数順） | 成功時 |
|---|---|---|
| 発行者登録 | oidc_discover(issuer, client) | 発行者ハンドル |
| CA指定発行者登録 | oidc_discover_with_ca(issuer, client, caFile) | 固定CAファイル指定。同じ設定で以後も通信 |
| 発行者情報 | oidc_metadata(h) | issuer、client_id、authorization_endpoint、token_endpoint、jwks_uri のJSON |
| 発行者コード交換 | oidc_exchange(h, redirect, code, verifier, expectedState, returnedState) | 登録済み送信先で交換したJSON |
| 発行者検証 | oidc_verify(h, idToken, expectedNonce) | JWKSで署名検証し、登録値とnonceを検査したIDトークンのペイロードJSON |
| 再認証URL | oidc_authorization_url(h, redirect, scope, state, nonce, verifier, maxAge) | 登録済みの認可先・clientを使う、max_age付き認可URL。openid スコープ必須 |
| 認証時刻検証 | oidc_verify_recent(h, idToken, expectedNonce, maxAge) | 発行者検証に加え、auth_time からの経過が指定秒数以内ならペイロードJSON |
| アクセストークン照合 | oidc_verify_bound(h, idToken, expectedNonce, accessToken) | 発行者検証に加え、同一応答内のアクセストークンと at_hash が一致すればペイロードJSON |
| 公開鍵更新 | jwks_refresh(h) | 強制再取得した検証鍵数。失敗時は旧キャッシュを破棄 |
| トークン更新 | refresh_token(h, refreshToken) | 同じ公開クライアントのトークン応答JSON |
| 発行者解除 | oidc_close(h) | キャッシュごと破棄し真 |

以下は正常系の抜粋。各呼び出しが null なら処理を中止し、認証しない。

```text
var h = A["発行者登録"]("https://id.example/tenant", "demo")
var info = A["発行者情報"](h)
var endpoint = A["文字列項目"](info, "authorization_endpoint")
var url = A["認可URL"](endpoint, "demo", redirect, "openid", state, nonce, verifier)
```

認可応答を確認した後：

```text
var result = A["発行者コード交換"](h, redirect, code, verifier, state, returnedState)
var idToken = A["文字列項目"](result, "id_token")
var claims = A["発行者検証"](h, idToken, nonce)
var sub = A["文字列項目"](claims, "sub")
```

重要操作の前に再認証を求める場合は、上のURL生成と検証を次の2行にそれぞれ置き換える。
秒数はアプリの固定設定を使い、ブラウザから返された値で変更しない。

```text
var url = A["再認証URL"](h, redirect, "openid", state, nonce, verifier, 300)
var claims = A["認証時刻検証"](h, idToken, nonce, 300)
```

認証時刻は発行時刻 iat で代用しない。auth_time 欠落時や iat より後なら失敗。
許容時間は0〜2147483647の整数秒で、0秒は検証時刻と同じ秒に限る。
at_hash を発行するIdPでは、同じ応答の access_token を
A["アクセストークン照合"](h, idToken, nonce, accessToken) に渡す。
欠落・不一致は null。両条件が必要なら両方の成功を要求し、通常の検証に戻さない。
この照合はAPI側での権限・失効検査を代替しない。

- [Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html) は issuer 末尾のスラッシュを1個除いて
  /.well-known/openid-configuration を追加。返却 issuer は元の文字列と完全一致が必要。
  認可・交換・JWKS のURLは同一HTTPSホスト・ポート表記に限定。クエリ、%エスケープ、
  ドットセグメント、別ドメインのCDNは非対応。メタデータの変更時には解除して再登録する。
- [鍵更新](https://openid.net/specs/openid-connect-core-1_0.html#RotateSigKeys) は初回検証時に取得。
  kid 必須、重複不可、最大64鍵。RSAの n/e をOpenSSLで取り込み、署名検証用途のRS256のみ選ぶ。
  トークンの指定先に通信しない。キャッシュは同じスレッドのハンドル単位（最大32登録）。
  上限300秒。Cache-Control の max-age と Age で短縮し、no-store/no-cache なら再利用しない。
  期限切れ時は再取得必須。未知の kid による期限内再取得は30秒に1回まで。
  同じ kid の鍵差し替えは期限到来または管理者の強制更新で反映。署名失敗ごとには再取得しない。
  更新先から空の鍵一覧や利用可能な鍵のないJSONオブジェクトを受け取ったら、旧鍵も破棄する。
  緊急失効時は全プロセスのキャッシュを破棄する。登録・強制更新は外部から起動させず、検証にもレート制限を設ける。
- [更新トークン](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14) はIdP側でローテーションと再利用検知を有効にする。
  秘密ストアに発行者・利用者・クライアント別に保管し、更新を直列化する。新しい refresh_token が
  返れば旧値を原子的に置換する。通信結果が不明な場合に盲目的に再送しない。失効時は再認可する。
  自動保存・更新スケジュール・DPoPはない。更新応答を新規ログインの証明に使わない。
  更新時のIDトークンは初回とnonce要件が異なるため、自動で本人情報を上書きしない。

## 署名検証

| 日本語 | English（引数順） | 成功時 |
|---|---|---|
| JWT検証 | verify_jwt(token, publicPem, issuer, audience) | 検証済みペイロードのJSON文字列 |
| IDトークン検証 | verify_id_token(token, publicPem, issuer, client, nonce) | 同上、OIDC用追加検査あり |
| 利用者識別子 | oidc_subject(token, publicPem, issuer, client, nonce) | IDトークン検証後の sub |

最大64 KiB。公開鍵は発行者ごとに信頼済みの RSA 2048〜8192 bit SPKI PEM
（BEGIN PUBLIC KEY）。RS256 固定。kid を鍵取得に使わず、ヘッダーは alg、typ、kid のみ。
署名、iss 完全一致、空でない sub、aud 一致、exp 必須。nbf・iat はあれば確認。
時刻は整数のUnix秒、猶予なし。JSONの重複キーを拒否する。

OIDCでは HTTPS issuer、iat と nonce が必須。aud は単一の client のみ許可し、
azp があれば client と一致させる。ユーザーキーは iss と sub の組で扱う。
汎用JWT検証をIDトークン検証に代用しない。用途間で audience や鍵を分離し、
アクセス権・scope・失効・再利用・必要な認証時刻はアプリで確認する。
暗号化JWT、ハイブリッドフロー、クライアント秘密鍵認証は対象外。
通信の本文や応答の作業バッファは使用後に消去するが、JSONライブラリ・はじむ側のコピーは残り得る。

失敗は null。直後に A["エラー"]() / last_error() または エラー情報 / error_info で参照。
秘密値や交換本文をログに出さない。回帰試験は RFC 7636 例、一時RSA鍵で署名したJWT、
一時証明書のローカルHTTPSサーバーを使用し、外部IdPには接続しない。
