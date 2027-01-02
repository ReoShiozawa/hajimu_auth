# hajimu_auth

## v0.2.0 の新機能

[検証済みIDトークンとUserInfoの型付き項目取得、スコープ照合](examples/workflow.jp) を追加しました。
OIDCの確認済みメール取得、トークンの失効、更新時刻の計算、ログアウトURLの生成も行えます。

新機能はこのディレクトリで `make` を実行し、`取り込む "./hajimu_auth.hjp" として P` で試せます。

## 公式パッケージの導入

v0.2.0 の対象は macOS arm64、Linux x64（Ubuntu 24.04）、Windows x64（MSYS2 UCRT64）です。はじむ v1.6.0 を使用します。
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
| 発行者情報 | oidc_metadata(h) | issuer、client_id、authorization_endpoint、token_endpoint、jwks_uri と、登録時にあれば userinfo_endpoint、end_session_endpoint、revocation_endpoint のJSON |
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
  認可・交換・JWKS・UserInfo・ログアウト・失効のURLは同一HTTPSホスト・ポート表記に限定。クエリ、%エスケープ、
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

## UserInfo と確認済みメール

| 日本語 | English（引数順） | 成功時 |
|---|---|---|
| 交換応答から利用者情報取得 | oidc_userinfo_from_tokens(h, response, expectedNonce) | コード交換の応答から Bearer トークンと ID トークンを取り出し、本人照合済みの UserInfo JSON 文字列を返す |
| 利用者情報取得 | oidc_userinfo(h, idToken, expectedNonce, accessToken) | 本人照合済みの UserInfo JSON 文字列 |
| 確認済みメール取得 | oidc_verified_email(h, idToken, expectedNonce, accessToken) | 同じ照合を行い、email_verified が真のときだけ email を返す |

認可時のスコープは用途に応じて `openid profile` または `openid email` とする。
上記の認可応答を受け取った後の例。`nonce` は認可開始時にアプリが保持した値を使い、
`result` には同じ発行者での初回の交換応答を渡す。各段階で null なら中止する。

```text
var result = A["発行者コード交換"](h, redirect, code, verifier, state, returnedState)
var profile = A["交換応答から利用者情報取得"](h, result, nonce)
var sub = A["文字列項目"](profile, "sub")
```

確認済みの連絡先だけが必要なら、上の `profile` と `sub` の取得を以下に置き換える。
個別にトークンを渡す場合は、アプリ側で `token_type` が Bearer であることを先に確認する。

```text
var idToken = A["文字列項目"](result, "id_token")
var access = A["文字列項目"](result, "access_token")
var email = A["確認済みメール取得"](h, idToken, nonce, access)
```

email_verified が文字列の `"true"` の場合、未確認・欠落、空白や制御文字を含む
アドレスなどは null。メールアドレスを利用者の
識別キーにせず、発行者と sub の組を使う。

3関数とも毎回 ID トークンを発行者検証し、at_hash があれば照合してから
[UserInfo](https://openid.net/specs/openid-connect-core-1_0.html#UserInfo) に HTTPS GET する。
at_hash を必須にする場合は先に `アクセストークン照合` の成功も要求する。
送信先は Discovery の userinfo_endpoint のみ。未掲載でも発行者登録はできるが、
この3関数は null になる。登録時の CA 設定を引き継ぎ、転送先には追従しない。
[Bearer トークン](https://www.rfc-editor.org/rfc/rfc6750.html#section-2.1) は接頭辞を付けずに渡す。
Authorization ヘッダーにのみ付け、URLには含めない。

HTTP 200 の application/json（最大1 MiB）のみ対応。署名・暗号化された UserInfo JWT は非対応。
応答の sub が検証した ID トークンの sub と完全一致しなければ一切の属性を返さない。
プロフィールの任意項目は省略されることがある。トークンや個人情報をログに残さない。

## 検証済み項目とスコープ

ローカルビルドで利用できる。登録時の発行者ハンドル `h` を使い、**未検証の JSON や
デコードしただけのペイロードは受け付けない**。認可開始時に保持した nonce を渡す。

| 日本語 | English（引数順） | 成功時 |
|---|---|---|
| 検証済み文字列 | oidc_claim_string(h, idToken, nonce, name) | ID トークンの文字列 |
| 検証済み整数 | oidc_claim_integer(h, idToken, nonce, name) | ID トークンの整数 |
| 検証済み真偽値 | oidc_claim_bool(h, idToken, nonce, name) | ID トークンの真または偽 |
| 利用者情報文字列 | oidc_profile_string(h, idToken, nonce, accessToken, name) | 本人照合済み UserInfo の文字列 |
| 利用者情報真偽値 | oidc_profile_bool(h, idToken, nonce, accessToken, name) | 本人照合済み UserInfo の真または偽 |
| スコープ照合 | access_token_has_scopes(h, accessToken, audience, requiredScopes) | 必要な全スコープがあれば真、不足なら偽 |

各項目取得は呼び出しごとに `発行者検証` を行う。UserInfo 用の2関数はさらに毎回
登録先へ問い合わせ、ID トークンと sub が完全一致することを確認する。at_hash があれば送信前に照合する。
name は最上位の項目名（1〜256バイト）。型変換は行わず、欠落、null、型違いは null。
整数は −9007199254740991〜9007199254740991 に限る。email と phone_number の文字列は
同じ応答の対応する確認フラグが真の場合のみ返す。scope と scp は項目取得の対象外。

次は初回コード交換の結果から取り出したトークンを使う例。表示用の属性と API の権限を分ける。
対象 API と必要な権限は信頼済みのアプリ設定に固定し、トークンやリクエストから決めない。

```text
var locale = A["検証済み文字列"](h, idToken, nonce, "locale")
var zone = A["利用者情報文字列"](h, idToken, nonce, accessToken, "zoneinfo")
var allowed = A["スコープ照合"](h, accessToken, "https://api.example", "reports:read export")
```

- スコープ照合には [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html) 形式の署名付き
  JWT アクセストークンを使う。typ は at+jwt または application/at+jwt、署名は登録先の
  JWKS と kid による RS256 に限定する。iss、単一の aud、登録した client_id、sub、jti、
  iat、exp と、存在する場合は nbf を検査する。ID トークンや不透明なトークンは使えない。
- scope と requiredScopes は [RFC 6749 のスコープ](https://www.rfc-editor.org/rfc/rfc6749.html#section-3.3)
  を半角空白1個で区切った空でない文字列。順序を問わず大文字小文字を区別して完全一致で照合する。
  未検証、scope の欠落・形式違い、空の要求は null。**真の場合だけ**スコープ条件を満たす。
  失効状態や個々のデータへのアクセス権、利用者の一致は API 側でも確認する。
  ID トークン、プロフィール、交換応答の scope、`文字列項目` の結果だけで認可しない。

[examples/workflow.jp](examples/workflow.jp) は一時 CA とループバック TLS サーバーで
コード交換から型付き取得、スコープの充足・不足までを試す。
`make test HAJIMU=../../../jp/nihongo` が一時ディレクトリに例をコピーし、ポート番号を標準入力に渡す。
出力は順に「ja-JP」「7」「偽」「Asia/Tokyo」「真」「真」「偽」「真」。固定のコード・state・nonce は試験専用。

## 期限管理とログアウト

ローカルビルドで使用する。時刻はすべて整数の Unix 秒。期限計算は通信せず、
コード交換または更新の応答からアクセストークンの更新予定を求める。

| 日本語 | English（引数順） | 成功時 |
|---|---|---|
| トークン有効期限 | token_expires_at(response, startedAt) | 要求開始時刻に expires_in を加えた時刻 |
| トークン更新時刻 | token_refresh_at(response, startedAt, margin) | 期限から余裕秒数を引いた時刻。開始時刻より前にはしない |
| ログアウトURL | oidc_end_session_url(h, idToken, expectedNonce, postLogoutRedirect, state) | ブラウザで開く RP 起点のログアウト URL |
| トークン失効 | revoke_token(h, token, hint) | 登録済みの失効先が HTTP 200 を返せば真 |

上記の発行者コード交換で得た `result` と、送信直前に記録した `startedAt` を使う例。
通信時間を有効期間に足さないために要求開始時刻を基準とする。各呼び出しの失敗は null。

```text
var expires = A["トークン有効期限"](result, startedAt)
var refreshAt = A["トークン更新時刻"](result, startedAt, 60)
```

応答には access_token、token_type、0以上の整数の expires_in が必要。開始と期限は
0〜253402300799、余裕は0〜2147483647。期限は予定値で、ID トークンの exp や実際の失効状態を
検査するものではない。自動更新しない。大きな数は表示時に丸められるため、数値のまま比較する。

ログアウト時の例。認可時に保持した nonce と別に、ログアウト専用の state を作って
一度だけ照合する。ブラウザの戻り先はアプリの信頼済み設定から指定する。

```text
var logoutState = A["認証乱数"]()
var logoutUrl = A["ログアウトURL"](h, idToken, nonce, "https://app.example/bye", logoutState)
var refresh = A["文字列項目"](result, "refresh_token")
var accepted = A["トークン失効"](h, refresh, "refresh_token")
```

- ログアウト先は Discovery の end_session_endpoint に限定する。ID トークンは署名・期限・
  発行者・対象・nonce を再検証する。期限切れのヒントは使えない。必要なら JWKS を取得するが、
  ログアウト先への遷移はアプリ側で行う。URL には client_id、id_token_hint、
  post_logout_redirect_uri、state が入るためログに残さない。戻り先は事前登録した HTTPS URL
  を使い、クエリ・フラグメントを含めない。戻り値の state は `状態照合` で確認する。
- 失効は RFC 7009 の公開クライアント用。Discovery の revocation_endpoint に client_id、
  token、token_type_hint をフォームで POST する。hint は `access_token` または `refresh_token`。
  認証方式の一覧がある場合は `none` 必須。省略時も公開クライアントで利用できることを事前に確認する。
  同じ CA 設定を使い、転送しない。HTTP 200 は空本文でも成功で、送信したトークンが以前有効だった
  ことや、関連するすべてのトークンが即時に使えなくなったことは証明しない。
- 各送信先が未掲載なら対応する関数は null。外部の処理に失敗してもローカルセッションは終了し、
  トークンを破棄する。発行者解除はハンドルと鍵キャッシュの破棄だけで、ログアウトや失効を代行しない。

[examples/advanced.jp](examples/advanced.jp) は一時 CA とループバック TLS サーバーを使う実行例。
`make test HAJIMU=../../../jp/nihongo` でサーバーのポート番号を標準入力から渡し、隔離した
作業ディレクトリで実行する。交換後の有効秒数 3600、更新までの秒数 3540 に続き、
URL 生成、失効受付、ハンドル解除の「真」が3行表示される。固定のコード・state・nonce・時刻は
試験用であり、実際のブラウザでログアウトする例ではない。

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

### 固定公開鍵で同一アクセストークンの主体とスコープを確認する

ネットワーク接続を行わないAPI側の部品として、信頼済みの公開鍵PEMを固定済みの場合に使用できます。

| 日本語 | English（引数順） | 成功時 |
|---|---|---|
| 固定鍵アクセストークン主体 | access_principal_with_pem(token, publicPem, issuer, audience, client, requiredScopes) | 検証済み同一トークンの主体と条件をJSONで返す。不足・不正ならnull |

対象API、発行者、クライアント、必要スコープ及び公開鍵は、サーバー自身の信頼済み設定で指定してください。
受信したJWTヘッダー・URL・本文からこれらを決定しません。スコープ照合 と同じRS256、
RFC 9068のtyp・iss・単一aud・client_id・jti・sub・iat・exp・存在する場合のnbf・スコープを検査し、
必要な全スコープを満たしたときだけ次の項目を返します。

- contract: hajimu-access-principal/1
- issuer / subject: 主体の正確な組。異なる発行者の同じsubjectを統合しない。
- audience / client_id: 検証した対象・クライアント。
- required_scopes: 検証済みの要求条件（重複なし・順序固定）。
- expires_at: 検証に使用したトークンの期限。

これは認可証明書やセッショントークンではありません。検証ごとに元の署名付きアクセストークンを渡し、
この結果だけを使って別のリクエストを認可しないでください。クライアント資格情報の主体は人とは限りません。
個別文書の閲覧・変更権限、役割、対象リビジョンの更新競合、失効確認・鍵更新はAPI自身の別の検査です。
名前・メール・任意のroleクレームを権限に変換しません。固定鍵のローテーション・緊急失効は
信頼済み設定側で管理し、古い鍵を有効なままにしないでください。DiscoveryやJWKSの自動通信はありません。
オフラインアプリにログインやネットワーク協働を追加する機能でもありません。

tests/offline_principal.py はテスト用署名鍵のみで、同じsubjectを持つ異なるissuer、
異なる対象・クライアント・署名・期限・scope・改ざん・IDトークンの拒否などを検証します。
