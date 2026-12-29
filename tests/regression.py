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
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve().as_posix()
root = Path(__file__).resolve().parents[1]


def run(script):
    return subprocess.run([binary, Path(script).as_posix()], check=True, timeout=40, cwd=root,
                          env={**os.environ, "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"},
                          capture_output=True, encoding="utf-8").stdout.splitlines()


def call(name, *args, fail=False):
    values = ",".join(json.dumps(v, ensure_ascii=False) for v in args)
    script = folder / "test.jp"
    script.write_text(f'取り込む "./hajimu_auth.hjp" として P\n'
                      f'表示(P["{name}"]({values}))\n表示(P["last_error"]())\n', encoding="utf-8")
    lines = run(script)
    assert len(lines) == 2, (name, lines)
    result, error = lines
    if fail:
        assert result == "null" and error, (name, lines)
    else:
        assert not error and result != "null", (name, lines)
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

        def reply(self, data, status=200):
            # Frame the message independently of the TLS close_notify handshake.
            payload = json.dumps(data).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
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
            if self.path == "/tenant/.well-known/openid-configuration":
                data = dict(issuer=issuer, authorization_endpoint=base+"/authorize",
                            jwks_uri=base+"/keys", token_endpoint=base+"/token",
                            response_types_supported=["code"],
                            id_token_signing_alg_values_supported=["RS256"])
                data.update(overrides)
            elif self.path == "/keys" and queue:
                data = dict(keys=queue.pop(0))
            else:
                self.send_error(503)
                return
            self.reply(data)

        def do_POST(self):
            received.append(parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode()))
            if self.path == "/invalid":
                return self.reply(dict(access_token="demo\r\n", token_type="Bearer"))
            if self.path == "/error":
                return self.reply(dict(error="invalid_grant"))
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

            def session(*commands):
                gets.clear()
                src = ['取り込む "./hajimu_auth.hjp" として P',
                       f'var h = P["oidc_discover_with_ca"]("{issuer}","client","{cert}")']
                src.extend(f'表示(P["oidc_verify"](h,"{cmd}","expected"))' if cmd.startswith("ey")
                           else f'表示({cmd})' for cmd in commands)
                script = folder / "session.jp"
                script.write_text("\n".join(src)+"\n", encoding="utf-8")
                result = run(script)
                assert gets[0] == "/tenant/.well-known/openid-configuration"
                assert not queue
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
