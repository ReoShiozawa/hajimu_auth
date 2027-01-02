"""Offline access-token principal checks: no HTTP server or external service."""
import base64
import json
import pathlib
import subprocess
import sys
import tempfile
import time

repo = pathlib.Path(__file__).resolve().parents[1]
runtime = pathlib.Path(sys.argv[1]).resolve()
q = lambda value: json.dumps(value, ensure_ascii=False)
with tempfile.TemporaryDirectory() as temp:
    folder=pathlib.Path(temp)
    def openssl(*args,data=None):
        return subprocess.run(["openssl",*args],cwd=folder,input=data,check=True,capture_output=True,timeout=20).stdout
    openssl("genrsa","-out","issuer.pem","2048")
    openssl("genrsa","-out","wrong.pem","2048")
    pub=openssl("rsa","-in","issuer.pem","-pubout").decode().replace("\r\n","\n")
    wrong_pub=openssl("rsa","-in","wrong.pem","-pubout").decode().replace("\r\n","\n")
    def b64(bytes_):
        return base64.urlsafe_b64encode(bytes_).decode().rstrip("=")
    def token(payload, head=None, key="issuer.pem"):
        header=head or {"alg":"RS256","typ":"at+jwt"}
        msg=b64(q(header).encode())+"."+b64((payload if isinstance(payload,str) else q(payload)).encode())
        return msg+"."+b64(openssl("dgst","-sha256","-sign",key,data=msg.encode()))
    now=int(time.time())
    issuer="https://id.example/tenant"
    other="https://another.example/tenant"
    audience="urn:api:synthetic-collaboration"
    client="local-client"
    base={"iss":issuer,"sub":"同じ主体","aud":audience,"client_id":client,"jti":"offline-jti",
          "iat":now,"exp":now+600,"scope":"revision:read revision:write","role":"administrator",
          "email":"unused@example.invalid"}
    good=token(base)
    cases=[]
    def expect(jwt=None,key=pub,iss=issuer,aud=audience,app=client,scope="revision:read",want=None):
        cases.append(([jwt or good,key,iss,aud,app,scope],want))
    def receipt(iss=issuer,subject=base["sub"],scopes=("revision:read",)):
        return {"contract":"hajimu-access-principal/1","issuer":iss,"subject":subject,"audience":audience,
                "client_id":client,"required_scopes":sorted(set(scopes)),"expires_at":now+600}
    expect(want=receipt())
    expect(scope="revision:write revision:read",want=receipt(scopes=("revision:read","revision:write")))
    expect(scope="revision:read revision:read",want=receipt())
    expect(jwt=token({**base,"iss":other}),iss=other,want=receipt(iss=other))
    expect(jwt=token({**base,"sub":"別の主体"}),want=receipt(subject="別の主体"))
    expect(jwt=token({**base,"aud":[audience]}),want=receipt())
    expect(jwt=token(base,{"alg":"RS256","typ":"application/at+jwt","kid":"local"}),want=receipt())
    # Correct role/email do not create access beyond explicit scopes.
    for scope in ("revision:admin","revision","Revision:read","revision:read missing",""," revision:read","revision:read ","a  b","revision\tread"):
        expect(scope=scope)
    for change in ({"iss":other},{"sub":""},{"sub":None},{"aud":"other"},{"aud":[audience,"other"]},
                   {"client_id":"other"},{"jti":""},{"jti":True},{"iat":now+120},{"nbf":now+120},
                   {"exp":now-1},{"exp":True},{"exp":"2038"},{"scope":"revision:read  revision:write"},
                   {"scope":["revision:read"]},{"scope":"revision:reader"},{"scope":'revision:read "'},
                   {"scope":"revision:read\nrevision:write"},{"scope":None}):
        expect(jwt=token({**base,**change}))
    for key in ("sub","iss","aud","client_id","jti","iat","exp","scope"):
        expect(jwt=token({k:v for k,v in base.items() if k!=key}))
    for head in ({"alg":"RS256","typ":"JWT"},{"alg":"RS256"},{"alg":"none","typ":"at+jwt"},
                 {"alg":"HS256","typ":"at+jwt"},{"alg":"RS256","typ":"at+jwt","jku":"https://external.invalid/key"}):
        expect(jwt=token(base,head))
    expect(jwt=token(base,key="wrong.pem"))
    expect(key=wrong_pub)
    expect(iss=other)
    expect(iss="https://id.example/../tenant")
    expect(aud="other")
    expect(app="other")
    parts=good.split(".")
    expect(jwt=parts[0]+"."+b64(q({**base,"sub":"forged"}).encode())+"."+parts[2])
    expect(jwt=good+"=")
    expect(jwt=token('{"sub":"duplicate",'+q(base)[1:]))
    expect(jwt=q(base))
    expect(jwt=token({**base,"sub":"a\x00b"}))
    source=folder/"test.jp"
    script=[f'取り込む {q(str(repo/"hajimu_auth.hjp"))} として P']
    for args,_ in cases:
        script.append("表示(P[\"固定鍵アクセストークン主体\"]("+",".join(q(x) for x in args)+"))")
    source.write_text("\n".join(script)+"\n",encoding="utf-8")
    result=subprocess.run([runtime,source],cwd=folder,capture_output=True,text=True,timeout=40)
    assert result.returncode==0,(result.stdout,result.stderr)
    lines=result.stdout.splitlines()
    assert len(lines)==len(cases),(result.stdout,result.stderr)
    for index,(line,(_,want)) in enumerate(zip(lines,cases)):
        got=None if line=="null" else json.loads(line)
        assert got==want,(index,got,want)
        if got is not None: assert not ({"role","email","token","jti"}&set(got))
    assert json.loads(lines[0])["issuer"]!=json.loads(lines[3])["issuer"]
    assert json.loads(lines[0])["subject"]==json.loads(lines[3])["subject"]
    print(f"PASS {len(cases)} offline signed access principal checks; all scope/identity claims refer to the same verified token")
