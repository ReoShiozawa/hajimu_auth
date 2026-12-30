import base64
import hashlib
import http.server
import ssl
import threading
import time
from urllib.parse import parse_qs, urlsplit
from pathlib import Path
import json
import os
import shutil
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve().as_posix()
root = Path(__file__).resolve().parents[1]


def run(script, cwd=root, stdin=None):
    result = subprocess.run([binary, Path(script).as_posix()], timeout=40, cwd=cwd, input=stdin,
                          env={**os.environ, "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"},
                          capture_output=True, encoding="utf-8")
    if result.returncode:
        raise RuntimeError((script, result.stderr[-1200:]))
    return result.stdout.splitlines()


def call(name, *args, fail=False, expected_number=None):
    values = ",".join(json.dumps(v, ensure_ascii=False) for v in args)
    script = folder / "test.jp"
    expression = f'P["{name}"]({values})'
    # 大きい数値は表示で丸められるため、ランタイム内で比較する。
    if expected_number is not None:
        expression += f" == {expected_number}"
    script.write_text(f'取り込む "./hajimu_auth.hjp" として P\n'
                      f'表示({expression})\n表示(P["last_error"]())\n', encoding="utf-8")
    lines = run(script)
    assert len(lines) == 2, (name, lines)
    result, error = lines
    if fail:
        assert result == "null" and error, (name, lines)
    else:
        assert not error and result != "null", (name, lines)
    if expected_number is not None:
        assert result == "真", (name, expected_number, lines)
    return result


with tempfile.TemporaryDirectory(dir=root) as tmp:
    folder = Path(tmp)
    url, = run("examples/quickstart.jp")
    params = parse_qs(urlsplit(url).query)
    assert params["code_challenge_method"] == ["S256"] and "code_verifier" not in params
    assert params["scope"] == ["openid profile"] and params["nonce"] != params["state"]
    v = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    assert call("pkce_challenge", v) == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    assert len(call("pkce_verifier")) == len(call("チャレンジ", "~"*128)) == 43
    for bad in ["x"*42, "x"*129, v+"="]:
        call("pkce_challenge", bad, fail=True)
    assert call("state_matches", "abc", "xyz") == "偽"
    call("state_matches", "", "", fail=True)
    args = ["client", "https://app.example/cb", "c+&=", v, "state", "state"]
    assert parse_qs(call("token_form", *args))["code"] == ["c+&="]
    call("交換本文", *args[:-1], "other", fail=True)
    call("exchange_code", "http://id.example/token", *args, fail=True)
    call("コード交換", "https://id.example/token", *args[:-1], "x", fail=True)
    for bad in ["http://id.example", "https://a@b", "https://id.example?x=y"]:
        call("authorization_url", bad, "client", args[1], "openid", "s", "n", v, fail=True)
    assert call("json_string", '{"id_token":"abc"}', "id_token") == "abc"
    call("文字列項目", '{"id_token":"a","id_token":"b"}', "id_token", fail=True)

    # 2038年を超える日時、更新余裕の切り詰め、整数の境界。
    issued = dict(token_type="Bearer", access_token="demo", expires_in=3600)
    response = json.dumps(issued)
    call("token_expires_at", response, 2200000000, expected_number=2200003600)
    call("トークン更新時刻", response, 1700000000, 60, expected_number=1700003540)
    assert call("token_refresh_at", response, 120, 7200) == "120"
    assert call("トークン有効期限", json.dumps(dict(issued, expires_in=0)), 8) == "8"
    call("token_expires_at", response, 253402297199, expected_number=253402300799)
    for bad in [-1, 1.5, 253402297200, "123"]:
        call("token_expires_at", response, bad, fail=True)
    for bad in [-1, 0.5, 2147483648]:
        call("token_refresh_at", response, 123, bad, fail=True)
    for bad in [-1, 0.5, True, "60", None, 2**64]:
        call("token_expires_at", json.dumps(dict(issued, expires_in=bad)), 0, fail=True)
    for bad in [dict(token_type="Bearer", access_token="demo"), dict(issued, error="denied"),
                dict(issued, access_token=""), dict(expires_in=10)]:
        call("token_expires_at", json.dumps(bad), 0, fail=True)

    def openssl(*opts, data=None):
        return subprocess.run(["openssl", *opts], cwd=folder, input=data, check=True,
                              capture_output=True, timeout=20).stdout

    def b64(data):
        return base64.urlsafe_b64encode(data).decode().rstrip("=")

    def token(payload, header=None, key="key.pem"):
        head = json.dumps(header or {"alg": "RS256", "typ": "JWT"}).encode()
        raw = payload if isinstance(payload, str) else json.dumps(payload)
        msg = b64(head) + "." + b64(raw.encode())
        return msg + "." + b64(openssl("dgst", "-sha256", "-sign", key, data=msg.encode()))

    openssl("genrsa", "-out", "key.pem", "2048")
    pem = openssl("rsa", "-in", "key.pem", "-pubout").decode().replace("\r\n", "\n")
    now = int(time.time())
    j = dict(iss="https://id.example", sub="user", aud="client", exp=now+600,
             iat=now, nonce="expected")
    config = [pem, j["iss"], "client"]
    good = token(j)
    assert json.loads(call("verify_jwt", good, *config)) == j
    assert json.loads(call("IDトークン検証", good, *config, "expected")) == j
    assert call("oidc_subject", good, *config, "expected") == "user"
    call("verify_id_token", good, *config, "other", fail=True)
    for patch in [dict(exp=now), dict(exp="123"), dict(nbf=now+60), dict(iat=now+60),
                  dict(iss="other"), dict(aud=["other"]), dict(sub=""), dict(aud=["client", 1])]:
        call("JWT検証", token({**j, **patch}), *config, fail=True)
    for patch in [dict(azp="other"), dict(aud=["client", "other"]), dict(nonce=None),
                  dict(auth_time=now+1), dict(auth_time="1"), dict(auth_time=-1),
                  dict(auth_time=2**64-1)]:
        call("verify_id_token", token({**j, **patch}), *config, "expected", fail=True)
    for header in [dict(alg="none"), dict(alg="HS256"), dict(alg="RS256", crit=["unknown"])]:
        call("verify_jwt", token(j, header), *config, fail=True)
    forged = good.split(".")
    forged[1] = b64(json.dumps({**j, "sub": "other"}).encode())
    for bad in [".".join(forged), "a.b", good+"=", good+".", token('{"sub":"x",'+json.dumps(j)[1:])]:
        call("verify_jwt", bad, *config, fail=True)

    # Separate the trust anchor, TLS leaf and JWT signing keys.
    (folder / "cert.cnf").write_text("""[req]
distinguished_name=dn
[dn]
[root]
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
[server]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
subjectAltName=IP:127.0.0.1
""", encoding="ascii")
    openssl("req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256",
            "-keyout", "ca.key", "-days", "1", "-subj", "/CN=Hajimu Test Root",
            "-config", "cert.cnf", "-extensions", "root", "-out", "ca.pem")
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "server.key",
            "-subj", "/CN=127.0.0.1", "-config", "cert.cnf", "-out", "server.csr")
    openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-set_serial", "2", "-days", "1", "-sha256", "-extfile", "cert.cnf",
            "-extensions", "server", "-out", "server.pem")
    openssl("verify", "-CAfile", "ca.pem", "-purpose", "sslserver", "server.pem")
    cert = (folder / "ca.pem").as_posix()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(folder / "server.pem", folder / "server.key")
    received = []
    gets = []
    authorizations = []
    profiles = []
    revocations = []
    queue = []
    overrides = {}
    cache = "max-age=120"
    age = 0

    def jwk(key, kid):
        modulus = openssl("rsa", "-in", key, "-modulus", "-noout").decode().split("=")[1]
        return dict(kty="RSA", kid=kid, use="sig", alg="RS256", e="AQAB",
                    n=b64(bytes.fromhex(modulus)), key_ops=["verify"])

    openssl("genrsa", "-out", "new.pem", "2048")
    old, new = jwk("key.pem", "old"), jwk("new.pem", "new")

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, data, status=200, media="application/json"):
            # Frame the message independently of the TLS close_notify handshake.
            payload = data if isinstance(data, bytes) else json.dumps(data).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", media)
            self.send_header("Content-Length", str(len(payload)))
            if self.command == "GET":
                self.send_header("Cache-Control", cache)
                self.send_header("Age", str(age))
            if status == 302:
                self.send_header("Location", "/token")
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self):
            gets.append(self.path)
            for value in self.headers.get_all("Authorization", []):
                authorizations.append((self.path, value))
            if self.path == "/tenant/.well-known/openid-configuration":
                data = dict(issuer=issuer, authorization_endpoint=base+"/authorize",
                            jwks_uri=base+"/keys", token_endpoint=base+"/token",
                            response_types_supported=["code"],
                            id_token_signing_alg_values_supported=["RS256"])
                data.update(overrides)
            elif self.path == "/keys" and queue:
                data = dict(keys=queue.pop(0))
            elif self.path == "/tenant/me" and profiles:
                return self.reply(*profiles.pop(0))
            else:
                self.send_error(503)
                return
            self.reply(data)

        def do_POST(self):
            received.append(parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode()))
            if self.path == "/tenant/revoke":
                revocations.append((self.headers.get_content_type(), self.headers.get("Authorization"), received[-1]))
                return self.reply(b"", revoke_status)
            if self.path == "/invalid":
                return self.reply(dict(access_token="demo\r\n", token_type="Bearer"))
            if self.path == "/error":
                return self.reply(dict(error="invalid_grant"))
            if self.path == "/tenant/token":
                return self.reply(pair)
            self.reply(dict(access_token="demo", token_type="Bearer", refresh_token="next"),
                       302 if self.path == "/redirect" else 200)

    with http.server.HTTPServer(("127.0.0.1", 0), Handler) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            base = f"https://127.0.0.1:{server.server_port}"
            issuer = base+"/tenant"
            call("exchange_code", base+"/token", *args, fail=True)
            assert not received, "untrusted TLS must fail before sending the authorization code"
            result = call("exchange_code_with_ca", base+"/token", *args, cert)
            assert json.loads(result)["access_token"] == "demo"
            call("CA指定コード交換", base+"/redirect", *args, cert, fail=True)
            call("exchange_code_with_ca", base+"/error", *args, cert, fail=True)
            call("exchange_code_with_ca", base+"/invalid", *args, cert, fail=True)
            assert len(received) == 4 and received[0]["code_verifier"] == [v]
            call("oidc_discover", issuer, "client", fail=True)
            for bad in [dict(issuer=base), dict(jwks_uri=base+"0/keys"),
                        dict(token_endpoint="https://other.example/token"),
                        dict(authorization_endpoint="http://127.0.0.1"),
                        dict(userinfo_endpoint="http://127.0.0.1/me"),
                        dict(userinfo_endpoint="https://127.0.0.1:1/me"),
                        dict(userinfo_endpoint=base+"/me?query=1"),
                        dict(userinfo_endpoint=None),
                        dict(end_session_endpoint="https://127.0.0.1:1/logout"),
                        dict(end_session_endpoint="http://127.0.0.1/logout"),
                        dict(end_session_endpoint=base+"/logout?fixed=1"),
                        dict(revocation_endpoint="https://127.0.0.1:1/revoke"),
                        dict(revocation_endpoint="http://127.0.0.1/revoke"),
                        dict(revocation_endpoint=base+"/revoke#fragment"),
                        dict(revocation_endpoint=base+"/revoke", revocation_endpoint_auth_methods_supported="none"),
                        dict(id_token_signing_alg_values_supported=["none"])]:
                overrides = bad
                call("CA指定発行者登録", issuer, "client", cert, fail=True)
            overrides = {}
            claims = dict(j, iss=issuer)
            first = token(claims, dict(alg="RS256", kid="old"))
            second = token(claims, dict(alg="RS256", kid="new"), "new.pem")
            wrong = token(claims, dict(alg="RS256", kid="new"))
            missing = token(claims, dict(alg="RS256"))
            other = token(j, dict(alg="RS256", kid="old"))

            def session(*commands, setup=()):
                gets.clear()
                authorizations.clear()
                src = ['取り込む "./hajimu_auth.hjp" として P',
                       f'var h = P["oidc_discover_with_ca"]("{issuer}","client","{cert}")']
                src.extend(setup)
                src.extend(f'表示(P["oidc_verify"](h,"{cmd}","expected"))' if cmd.startswith("ey")
                           else f'表示({cmd})' for cmd in commands)
                script = folder / "session.jp"
                script.write_text("\n".join(src)+"\n", encoding="utf-8")
                result = run(script)
                assert gets[0] == "/tenant/.well-known/openid-configuration"
                assert not queue and not profiles
                return result

            auth_url = f'h,"{args[1]}","openid profile","s","n","{v}",300'
            lines = session(f'P["再認証URL"]({auth_url})',
                            f'P["oidc_authorization_url"]({auth_url.replace("openid ", "")})',
                            f'P["oidc_authorization_url"]({auth_url[:-3]}-1)')
            parsed = urlsplit(lines[0])
            params = parse_qs(parsed.query)
            assert lines[0].startswith(base+"/authorize?") and params["max_age"] == ["300"]
            assert params["client_id"] == ["client"] and params["code_challenge_method"] == ["S256"]
            assert lines[1:] == ["null", "null"] and "/keys" not in gets

            bound_claims = dict(claims, auth_time=now-60,
                                at_hash=b64(hashlib.sha256(b"demo").digest()[:16]))
            bound = token(bound_claims, dict(alg="RS256", kid="old"))
            queue[:] = [[old]]
            lines = session(f'P["認証時刻検証"](h,"{bound}","expected",300)',
                            f'P["oidc_verify_bound"](h,"{bound}","expected","demo")',
                            f'P["oidc_verify_recent"](h,"{bound}","expected",30)',
                            f'P["oidc_verify_recent"](h,"{first}","expected",300)',
                            f'P["アクセストークン照合"](h,"{bound}","expected","other")',
                            f'P["oidc_verify_bound"](h,"{first}","expected","demo")',
                            f'P["oidc_verify_bound"](h,"{bound}","other","demo")')
            assert json.loads(lines[0]) == json.loads(lines[1]) == bound_claims
            assert lines[2:] == ["null"]*5 and gets.count("/keys") == 1

            def userinfo(name="oidc_userinfo", jwt=bound, nonce="expected", access="demo"):
                return f'P["{name}"](h,"{jwt}","{nonce}",{json.dumps(access)})'

            # 未設定の発行者は既存の操作だけが使える。
            lines = session('P["oidc_metadata"](h)', userinfo())
            assert "userinfo_endpoint" not in json.loads(lines[0]) and lines[1] == "null"
            assert len(gets) == 1 and not authorizations
            overrides = dict(userinfo_endpoint=issuer+"/me", token_endpoint=issuer+"/token")
            profile = dict(sub="user", name="山田", email="user@example.test", email_verified=True)

            # コード交換の戻り値をそのまま使い、同じ発行者で本人を照合する。
            pair = dict(id_token=bound, access_token="demo", token_type="bearer")
            queue[:] = [[old]]
            profiles[:] = [(profile,)]
            setup = [f'var result = P["発行者コード交換"](h,"{args[1]}","code","{v}","s","s")',
                     'var profile = P["交換応答から利用者情報取得"](h,result,"expected")']
            lines = session('P["文字列項目"](profile,"sub")', setup=setup)
            assert lines == ["user"] and received[-1]["code"] == ["code"]
            assert authorizations == [("/tenant/me", "Bearer demo")]

            def from_tokens(data):
                return f'P["oidc_userinfo_from_tokens"](h,{json.dumps(json.dumps(data))},"expected")'

            queue[:] = [[old]]
            profiles[:] = [(profile,)]
            lines = session(from_tokens(dict(pair, token_type="DPoP")), from_tokens(dict(pair, id_token=None)),
                            from_tokens(dict(pair, error="invalid_grant")), from_tokens(dict(pair, access_token="other")),
                            from_tokens(pair))
            assert lines[:-1] == ["null"]*4 and json.loads(lines[-1]) == profile
            assert authorizations == [("/tenant/me", "Bearer demo")]

            queue[:] = [[old]]
            profiles[:] = [(profile, 200, "Application/JSON; charset=utf-8")] + [(profile,)]*3
            lines = session('P["発行者情報"](h)', userinfo(),
                            userinfo("利用者情報取得", first, access="aB0-._~+/=="),
                            userinfo("確認済みメール取得"), userinfo("oidc_verified_email"))
            assert json.loads(lines[0])["userinfo_endpoint"] == issuer+"/me"
            assert json.loads(lines[1]) == json.loads(lines[2]) == profile
            assert lines[3:] == [profile["email"]]*2 and gets.count("/keys") == 1
            assert authorizations == [("/tenant/me", "Bearer "+value)
                                      for value in ["demo", "aB0-._~+/==", "demo", "demo"]]

            # 署名・発行者・nonce・at_hash の不一致や形式違いでは送信しない。
            bad_sig = token(claims, dict(alg="RS256", kid="old"), "new.pem")
            queue[:] = [[old]]
            invalid = [userinfo(jwt=bad_sig), userinfo(jwt=other), userinfo(nonce="other"),
                       userinfo(access="not-bound"), userinfo("oidc_verified_email", nonce="other")]
            invalid.extend(userinfo(jwt=first, access=v) for v in ["", "a b", "a\rb", "a=b", "==", "a,"])
            assert session(*invalid) == ["null"]*len(invalid)
            assert not authorizations and "/tenant/me" not in gets

            queue[:] = [[old]]
            profiles[:] = [(dict(profile, sub="User"),), ({},), (dict(sub=1),),
                           (dict(profile, iss=base),), (dict(profile, error="invalid_token"),),
                           (b'{"sub":"user","sub":"user"}',), (profile, 200, "application/jwt"),
                           (profile, 401), (profile, 302)]
            count = len(profiles)
            lines = session(*([userinfo()]*count), 'P["last_error"]()')
            assert lines[:-1] == ["null"]*count and "302" in lines[-1] and "demo" not in lines[-1]
            assert "/token" not in gets and authorizations == [("/tenant/me", "Bearer demo")]*count

            queue[:] = [[old]]
            profiles[:] = [(dict(profile, sub="other"),), (dict(sub="user", email=profile["email"]),),
                           (dict(profile, email_verified=False),), (dict(profile, email_verified="true"),),
                           (dict(profile, email_verified=1),), (dict(sub="user", email_verified=True),),
                           (dict(profile, email=""),), (dict(profile, email="a@b\n"),)]
            count = len(profiles)
            assert session(*([userinfo("確認済みメール取得")]*count)) == ["null"]*count
            assert authorizations == [("/tenant/me", "Bearer demo")]*count

            # 未検証の JSON を渡す経路を作らず、署名済みの値を型変換なしで読む。
            head = dict(alg="RS256", kid="old")
            fields = dict(claims, locale="ja-JP", level=7, email_verified=False,
                          email="demo@example.test", scope="profile", text="true", ratio=1.5,
                          huge=2**64-1, small=-(2**53), negative=-42, limit=2**53-1)
            typed = token(fields, head)
            def claim(api, name, jwt=typed, nonce="expected"):
                return f'P["{api}"](h,{json.dumps(jwt)},"{nonce}","{name}")'

            queue[:] = [[old]]
            lines = session(claim("oidc_claim_string", "locale"), claim("oidc_claim_integer", "level"),
                            claim("oidc_claim_bool", "email_verified"), claim("検証済み整数", "negative"),
                            claim("検証済み整数", "limit")+" == 9007199254740991")
            assert lines == ["ja-JP", "7", "偽", "-42", "真"] and gets.count("/keys") == 1
            queue[:] = [[old]]
            invalid = [claim("oidc_claim_integer", k) for k in ["missing", "ratio", "huge", "small", "email_verified"]]
            invalid += [claim("oidc_claim_bool", "text"), claim("oidc_claim_string", "level"),
                        claim("検証済み文字列", "email"), claim("検証済み文字列", "scope"),
                        claim("検証済み文字列", "sub", bad_sig), claim("検証済み文字列", "sub", nonce="wrong"),
                        claim("oidc_claim_string", "sub", json.dumps(claims))]
            assert session(*invalid) == ["null"]*len(invalid)

            def profile_field(api, name, jwt=bound, access="demo"):
                return f'P["{api}"](h,"{jwt}","expected","{access}","{name}")'

            queue[:] = [[old]]
            profiles[:] = [(profile,), (profile,), (dict(profile, sub="different"),),
                           (dict(profile, email_verified="true"),), (dict(profile, email_verified=False),)]
            lines = session(profile_field("oidc_profile_string", "name"),
                            profile_field("oidc_profile_bool", "email_verified"),
                            profile_field("oidc_profile_string", "name"),
                            profile_field("oidc_profile_bool", "email_verified"),
                            profile_field("oidc_profile_string", "email"),
                            profile_field("oidc_profile_string", "name", jwt=bad_sig),
                            profile_field("oidc_profile_string", "name", access="wrong"),
                            profile_field("oidc_profile_string", "scope"))
            assert lines == [profile["name"], "真"]+["null"]*6
            assert authorizations == [("/tenant/me", "Bearer demo")]*5

            # ID トークンに同名の項目があっても API の権限としては使わない。
            resource = issuer+"/me"
            access_head = dict(head, typ="at+jwt")
            grant = dict(iss=issuer, sub="user", aud=resource, exp=now+600, iat=now,
                         client_id="client", jti="local-1", scope="profile openid profile:read")
            access = token(grant, access_head)
            def scopes(wanted, jwt=access, audience=resource):
                return f'P["access_token_has_scopes"](h,{json.dumps(jwt)},"{audience}",{json.dumps(wanted)})'

            queue[:] = [[old]]
            full_type = token(dict(grant, aud=[resource]), dict(head, typ="application/at+JWT"))
            lines = session(scopes("openid profile"), scopes("profile:read", full_type), scopes("Profile"),
                            scopes("profile open"), scopes("profile:write"), scopes("profile openid missing"))
            assert lines == ["真", "真", "偽", "偽", "偽", "偽"]
            queue[:] = [[old]]
            invalid = [scopes("profile", token(dict(grant, **patch), access_head)) for patch in [
                dict(iss=base), dict(client_id="other"), dict(jti=""), dict(exp=now), dict(iat=now+60),
                dict(nbf=now+60), dict(aud=[resource, "other"]), dict(scope=["profile"]),
                dict(scope="profile  read"), dict(scope="profile\tread"), dict(scope='profile "read"')]]
            for key in ["scope", "iat", "jti", "client_id"]:
                invalid.append(scopes("profile", token({k: v for k, v in grant.items() if k != key}, access_head)))
            invalid += [scopes("profile", token(grant, head)), scopes("profile", token(grant, dict(head, typ="JWT"))),
                        scopes("profile", token(grant, access_head, "new.pem")), scopes("profile", typed, "client"),
                        scopes("profile", json.dumps(grant)), scopes("profile", audience=base)]
            invalid.extend(scopes(s) for s in ["", " profile", "profile ", "profile  openid", "profile\tread"])
            assert session(*invalid) == ["null"]*len(invalid)

            # コード交換から署名検証、本人照合、スコープ確認まで実際の例で試す。
            workflow_id = token(dict(fields, at_hash=b64(hashlib.sha256(access.encode()).digest()[:16])), head)
            pair = dict(token_type="Bearer", access_token=access, id_token=workflow_id)
            workflow_info = dict(sub="user", zoneinfo="Asia/Tokyo", phone_number_verified=True)
            profiles[:] = [(workflow_info,)]*2
            queue[:] = [[old]]
            authorizations.clear()
            shutil.copyfile(root / "hajimu_auth.hjp", folder / "hajimu_auth.hjp")
            shutil.copyfile(root / "examples/workflow.jp", folder / "workflow.jp")
            lines = run("workflow.jp", cwd=folder, stdin=f"{server.server_port}\r\n")
            assert lines == ["ja-JP", "7", "偽", "Asia/Tokyo", "真", "真", "偽", "真"], lines
            assert not profiles and not queue and authorizations == [("/tenant/me", "Bearer "+access)]*2
            pair = dict(id_token=bound, access_token="demo", token_type="bearer")
            overrides = {}

            # 未登録の送信先を推測しない。ログアウト URL は生成だけでアクセスしない。
            def logout(jwt=bound, nonce="expected", redirect="https://app.example/bye", state="s+&="):
                return f'P["oidc_end_session_url"](h,"{jwt}","{nonce}","{redirect}","{state}")'

            revoke = 'P["revoke_token"](h,"a+b&c=","refresh_token")'
            revoke_status = 200
            assert session(logout(), revoke) == ["null", "null"]
            assert not revocations and len(gets) == 1
            overrides = dict(end_session_endpoint=issuer+"/end", revocation_endpoint=issuer+"/revoke",
                             revocation_endpoint_auth_methods_supported=["none"], token_endpoint=issuer+"/token")
            expired = token(dict(claims, exp=now), dict(alg="RS256", kid="old"))
            queue[:] = [[old]]
            lines = session('P["oidc_metadata"](h)', logout(), logout(jwt=bad_sig), logout(jwt=other),
                            logout(jwt=expired), logout(nonce="bad"), logout(state=""),
                            logout(redirect="http://127.0.0.1:8080/bye"),
                            logout(redirect="https://app.example/bye?state=x"))
            info = json.loads(lines[0])
            assert info["end_session_endpoint"] == issuer+"/end" and info["revocation_endpoint"] == issuer+"/revoke"
            assert lines[1].startswith(issuer+"/end?") and lines[2:] == ["null"]*7
            assert parse_qs(urlsplit(lines[1]).query) == dict(client_id=["client"], state=["s+&="],
                    id_token_hint=[bound], post_logout_redirect_uri=["https://app.example/bye"])
            assert gets == ["/tenant/.well-known/openid-configuration", "/keys"]
            assert session(revoke, 'P["トークン失効"](h,"demo","access_token")') == ["真", "真"]
            assert revocations == [
                ("application/x-www-form-urlencoded", None,
                 dict(client_id=["client"], token=["a+b&c="], token_type_hint=["refresh_token"])),
                ("application/x-www-form-urlencoded", None,
                 dict(client_id=["client"], token=["demo"], token_type_hint=["access_token"]))]
            assert session('P["revoke_token"](h,"","refresh_token")', 'P["revoke_token"](h,"a b","access_token")',
                           'P["revoke_token"](h,"demo","id_token")', 'P["oidc_close"](h)', revoke, logout()
                           ) == ["null"]*3+["真", "null", "null"]
            overrides["revocation_endpoint_auth_methods_supported"] = ["client_secret_basic"]
            assert session(revoke) == ["null"] and len(revocations) == 2
            overrides["revocation_endpoint_auth_methods_supported"] = ["none"]
            for revoke_status in [302, 400, 503]:
                before = len(received)
                lines = session(revoke, 'P["last_error"]()')
                assert lines[0] == "null" and str(revoke_status) in lines[1] and "a+b" not in lines[1]
                assert len(received) == before+1 and "/token" not in gets

            # サンプルを一時ディレクトリ内で無変更のまま実行する。
            revoke_status = 200
            pair.update(expires_in=3600, refresh_token="sample-refresh")
            queue[:] = [[old]]
            shutil.copyfile(root / "hajimu_auth.hjp", folder / "hajimu_auth.hjp")
            shutil.copyfile(root / "examples/advanced.jp", folder / "advanced.jp")
            lines = run("advanced.jp", cwd=folder, stdin=f"{server.server_port}\n")
            assert lines == ["3600", "3540", "真", "真", "真"], lines
            assert not queue and revocations[-1][2]["token"] == ["sample-refresh"]
            overrides = {}

            queue[:] = [[old], []]
            lines = session(first, second, first)
            assert json.loads(lines[0]) == claims and lines[1:] == ["null", "null"]
            assert gets.count("/keys") == 2
            queue[:] = [[old], [new]]
            lines = session(missing, first, first, other, second, wrong, first, first,
                            'P["発行者情報"](h)', 'P["oidc_close"](h)', second)
            assert lines[0] == lines[3] == "null"
            assert json.loads(lines[1]) == json.loads(lines[2]) == json.loads(lines[4]) == claims
            assert lines[5:8] == ["null"]*3 and lines[-2:] == ["真", "null"]
            assert json.loads(lines[8])["issuer"] == issuer
            assert gets.count("/keys") == 2
            for bad in [[old, old], [dict(old, use="enc")], [dict(old, key_ops=["sign"])],
                        [dict(old, alg="HS256")], [dict(old, n="AQAB")], [dict(old, d="bad")],
                        [dict(old, dp="bad")]]:
                queue[:] = [bad]
                assert session(first) == ["null"]
            queue[:] = [[old], [new]]
            lines = session(first, 'P["公開鍵更新"](h)', second, 'P["jwks_refresh"](h)', second)
            assert lines[1] == "1" and json.loads(lines[2]) == claims and lines[-2:] == ["null"]*2
            same_id = token(claims, dict(alg="RS256", kid="old"), "new.pem")
            queue[:] = [[old], [dict(new, kid="old")]]
            lines = session(first, same_id, 'P["jwks_refresh"](h)', same_id, first)
            assert json.loads(lines[0]) == json.loads(lines[3]) == claims
            assert lines[1:3] == ["null", "1"] and lines[4] == "null"
            assert gets.count("/keys") == 2
            for cache, age in [("no-store", 0), ("max-age=0", 0), ("max-age=60", 60)]:
                queue[:] = [[old]]
                lines = session(first, first)
                assert json.loads(lines[0]) == claims and lines[1] == "null" and gets.count("/keys") == 2
            lines = session('P["トークン更新"](h,"a+b&c")',
                            f'P["oidc_exchange"](h,"{args[1]}","code","{v}","s","s")',
                            'P["refresh_token"](h,"")')
            assert json.loads(lines[0])["refresh_token"] == "next" and lines[2] == "null"
            assert received[-2] == dict(grant_type=["refresh_token"], client_id=["client"],
                                        refresh_token=["a+b&c"])
            assert received[-1]["client_id"] == ["client"] and received[-1]["code"] == ["code"]
        finally:
            server.shutdown()
            worker.join()
print("auth OK")
