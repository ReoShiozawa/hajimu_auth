#pragma once
// Included inside plugin.cpp's anonymous namespace.
using Clock=chrono::steady_clock;
using Keys=map<string,PublicKey>;

static string required(const Json& obj,const char* key,size_t limit=8192){
    check(obj.contains(key) && obj[key].is_string(),"必須の文字列項目がありません");
    auto& s=obj[key].get_ref<const string&>();
    check(!s.empty() && s.size()<=limit,"項目長が不正です");
    return s;
}
static string origin(const string& url){
    validateUrl(url);
    auto host=url.substr(8,url.find('/',8)-8);
    check(!host.empty() && host.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:[]")==host.npos
          && url.find_first_of("%\r\n")==url.npos && (url+"/").find("/../")==url.npos
          && (url+"/").find("/./")==url.npos,"発行者URL不正");
    return host;
}
static PublicKey importKey(const Json& k){
    auto n=decode(required(k,"n",1366)), e=decode(required(k,"e",6));
    check(n.size()>=256 && n.size()<=1024 && n.front()!=0 && e.size()<=4 && e.front()!=0,
          "RSAパラメータ不正");
    using Num=unique_ptr<BIGNUM,decltype(&BN_free)>;
    Num modulus(BN_bin2bn(bytes(n),int(n.size()),nullptr),BN_free);
    Num exponent(BN_bin2bn(bytes(e),int(e.size()),nullptr),BN_free);
    unique_ptr<OSSL_PARAM_BLD,decltype(&OSSL_PARAM_BLD_free)> b(OSSL_PARAM_BLD_new(),OSSL_PARAM_BLD_free);
    check(modulus && exponent && BN_num_bits(modulus.get())>=2048 && BN_get_word(exponent.get())>=65537
          && b && OSSL_PARAM_BLD_push_BN(b.get(),OSSL_PKEY_PARAM_RSA_N,modulus.get())
          && OSSL_PARAM_BLD_push_BN(b.get(),OSSL_PKEY_PARAM_RSA_E,exponent.get()),"RSA公開鍵不正");
    unique_ptr<OSSL_PARAM,decltype(&OSSL_PARAM_free)> params(OSSL_PARAM_BLD_to_param(b.get()),OSSL_PARAM_free);
    using Context=unique_ptr<EVP_PKEY_CTX,decltype(&EVP_PKEY_CTX_free)>;
    Context ctx(EVP_PKEY_CTX_new_from_name(nullptr,"RSA",nullptr),EVP_PKEY_CTX_free);
    EVP_PKEY* raw=nullptr;
    check(params && ctx && EVP_PKEY_fromdata_init(ctx.get())==1 &&
          EVP_PKEY_fromdata(ctx.get(),&raw,EVP_PKEY_PUBLIC_KEY,params.get())==1,"RSA鍵の取込失敗");
    PublicKey key(raw,EVP_PKEY_free);
    Context test(EVP_PKEY_CTX_new(key.get(),nullptr),EVP_PKEY_CTX_free);
    check(test && EVP_PKEY_public_check(test.get())==1,"RSA鍵検査失敗");
    return key;
}
static Keys keySet(const Json& j){
    check(j.contains("keys") && j["keys"].is_array() && j["keys"].size()<=64,"JWKS形式不正");
    Keys result;
    set<string> seen;
    for(const auto& k:j["keys"]){
        check(k.is_object(),"JWK形式不正");
        for(auto name:{"d","k","p","q","dp","dq","qi","oth"})
            check(!k.contains(name),"公開鍵以外は使用できません");
        if(!k.contains("kid")) continue;
        auto id=required(k,"kid",256);
        check(seen.insert(id).second,"kid重複");
        if(required(k,"kty")!="RSA" || (k.contains("use") && k["use"]!="sig") ||
           (k.contains("alg") && k["alg"]!="RS256") ||
           (k.contains("key_ops") && k["key_ops"]!=Json::array({"verify"}))) continue;
        result.emplace(id,importKey(k));
    }
    check(!result.empty(),"RS256検証鍵なし");
    return result;
}
static string trim(string s){
    s.erase(0,s.find_first_not_of(" \t\r"));
    s.erase(s.find_last_not_of(" \t\r")+1);
    return s;
}
static int lifetime(const string& headers){
    int ttl=300,age=0;
    istringstream lines(headers);
    auto seconds=[](const string& s,int fallback){
        unsigned value=0;
        auto end=s.data()+s.size();
        auto r=from_chars(s.data(),end,value);
        return r.ec==errc{} && r.ptr==end ? int(min(value,300u)) : fallback;
    };
    for(string line;getline(lines,line);){
        for(char& c:line) if(c>='A' && c<='Z') c+=32;
        if(line.rfind("age:",0)==0) age=max(age,seconds(trim(line.substr(4)),300));
        if(line.rfind("cache-control:",0)!=0) continue;
        istringstream directives(line.substr(14));
        for(string part;getline(directives,part,',');){
            auto eq=part.find('=');
            auto name=trim(part.substr(0,eq));
            if(name=="no-store" || name=="no-cache") return 0;
            if(name=="max-age") ttl=min(ttl,seconds(trim(part.substr(eq+1)),0));
        }
    }
    return max(0,ttl-age);
}

struct Provider {
    string issuer,client,ca,tokenUrl,keysUrl,authUrl,userInfoUrl;
    string logoutUrl,revocationUrl;
    bool publicRevocation=true;
    Keys keys;
    Clock::time_point expires{},retry{},miss{};

    void update(){
        auto start=Clock::now();
        string headers;
        try{
            auto document=request(keysUrl,ca,"",&headers);
            // A replacement set may intentionally withdraw all previously trusted keys.
            keys.clear();
            expires={};
            auto next=keySet(document);
            expires=start+chrono::seconds(lifetime(headers));
            keys.swap(next);
            retry={};
        }catch(...){
            retry=Clock::now()+chrono::seconds(5);
            throw;
        }
    }
    PublicKey select(const Json& header){
        auto id=required(header,"kid",256);
        auto now=Clock::now();
        if(now>=expires){
            check(now>=retry,"JWKS再試行待ち");
            update();
            if(!keys.count(id)) miss=now+chrono::seconds(30);
        }else if(!keys.count(id)){
            check(now>=miss && now>=retry,"未知のkid");
            miss=now+chrono::seconds(30);
            update();
        }
        auto it=keys.find(id);
        PublicKey key=it==keys.end()?nullptr:it->second;
        if(Clock::now()>=expires) keys.clear();
        check(bool(key),"未知のkid");
        return key;
    }
};
static thread_local Handles<Provider> providers;
static Value discover(int n,Args a){
    check(providers.objects.size()<32,"発行者登録上限");
    Provider p;
    p.issuer=field(a[0]);
    p.client=field(a[1]);
    if(n==3) p.ca=field(a[2]);
    auto host=origin(p.issuer);
    string base=p.issuer;
    if(base.back()=='/') base.pop_back();
    auto j=request(base+"/.well-known/openid-configuration",p.ca);
    check(required(j,"issuer")==p.issuer,"Discovery発行者不一致");
    p.keysUrl=required(j,"jwks_uri");
    p.tokenUrl=required(j,"token_endpoint");
    p.authUrl=required(j,"authorization_endpoint");
    check(origin(p.keysUrl)==host && origin(p.tokenUrl)==host && origin(p.authUrl)==host,
          "異なるオリジンのエンドポイントです");
    auto optionalEndpoint=[&](const char* name){
        if(!j.contains(name)) return string{};
        auto url=required(j,name);
        check(origin(url)==host,"異なるオリジンのエンドポイントです");
        return url;
    };
    p.userInfoUrl=optionalEndpoint("userinfo_endpoint");
    p.logoutUrl=optionalEndpoint("end_session_endpoint");
    p.revocationUrl=optionalEndpoint("revocation_endpoint");
    if(!p.revocationUrl.empty() && j.contains("revocation_endpoint_auth_methods_supported")){
        auto& methods=j["revocation_endpoint_auth_methods_supported"];
        check(methods.is_array() && all_of(methods.begin(),methods.end(),
              [](const Json& m){return m.is_string() && m!="";}),"失効認証方式が不正です");
        p.publicRevocation=find(methods.begin(),methods.end(),"none")!=methods.end();
    }
    auto supports=[&](const char* name,const char* value){
        check(j.contains(name) && j[name].is_array() &&
              find(j[name].begin(),j[name].end(),value)!=j[name].end(),"必要なOIDC機能がありません");
    };
    supports("id_token_signing_alg_values_supported","RS256");
    supports("response_types_supported","code");
    if(j.contains("code_challenge_methods_supported")) supports("code_challenge_methods_supported","S256");
    return providers.add(std::move(p));
}
static Value metadata(int,Args a){
    auto& p=providers.get(a[0]);
    Json info{{"issuer",p.issuer},{"client_id",p.client},{"jwks_uri",p.keysUrl},
              {"authorization_endpoint",p.authUrl},{"token_endpoint",p.tokenUrl}};
    if(!p.userInfoUrl.empty()) info["userinfo_endpoint"]=p.userInfoUrl;
    if(!p.logoutUrl.empty()) info["end_session_endpoint"]=p.logoutUrl;
    if(!p.revocationUrl.empty()) info["revocation_endpoint"]=p.revocationUrl;
    return textValue(info.dump());
}
static Value closeProvider(int,Args a){return providers.close(a[0]);}
static Value reload(int,Args a){
    auto& p=providers.get(a[0]);
    p.keys.clear();
    p.expires={};
    p.update();
    auto count=p.keys.size();
    if(Clock::now()>=p.expires) p.keys.clear();
    return hajimu_number(double(count));
}
static Value providerAuthorize(int,Args a){
    auto& p=providers.get(a[0]);
    istringstream scopes(field(a[2]));
    bool openid=false;
    for(string scope;getline(scopes,scope,' ');) openid|=scope=="openid";
    check(openid,"openidスコープが必要です");
    return textValue(authorization(p.authUrl,p.client,a+1)+"&max_age="+to_string(integer(a[6])));
}
static Json providerClaims(Provider& p,const string& idToken,const string& nonce){
    return validate(idToken,p.issuer,p.client,nonce,
                    [&](const Json& h){return p.select(h);});
}
static Json providerClaims(Args a){
    return providerClaims(providers.get(a[0]),field(a[1],65536),field(a[2]));
}
static Value verifyProvider(int,Args a){return textValue(providerClaims(a).dump());}
static Value verifyRecent(int,Args a){
    int limit=integer(a[3]);
    auto claims=providerClaims(a);
    auto auth=timestamp(claims,"auth_time");
    int64_t now=time(nullptr);
    check(auth<=now && now-auth<=limit,"認証の有効時間を超えています");
    return textValue(claims.dump());
}
static void checkBinding(const Json& claims,const string& token){
    // RS256 の at_hash は SHA-256 の左半分を使う。
    Byte hash[crypto_hash_sha256_BYTES];
    crypto_hash_sha256(hash,bytes(token),token.size());
    check(equal(required(claims,"at_hash",22),encode(hash,sizeof hash/2)),"at_hash不一致");
}
static Value verifyBound(int,Args a){
    auto token=field(a[3],65536);
    Wipe wipe{token};
    check(all_of(token.begin(),token.end(),[](unsigned char c){return c>=33 && c<=126;}),
          "アクセストークン形式不正");
    auto claims=providerClaims(a);
    checkBinding(claims,token);
    return textValue(claims.dump());
}
static Json fetchUserInfo(Args a,bool fromResponse){
    auto& p=providers.get(a[0]);
    check(!p.userInfoUrl.empty(),"UserInfoの送信先が未登録です");
    string idToken,token;
    Wipe wipeId{idToken},wipeAccess{token};
    if(fromResponse){
        // 交換応答から取り出す場合はトークン種別も確認する。
        auto raw=field(a[1],1<<20);
        Wipe wipe{raw};
        auto pair=parse(raw);
        check(!pair.contains("error") && curl_strequal(required(pair,"token_type").c_str(),"Bearer"),
              "Bearerの交換応答が必要です");
        idToken=required(pair,"id_token",65536);
        token=required(pair,"access_token",65536);
    }else{
        idToken=field(a[1],65536);
        token=field(a[3],65536);
    }
    // RFC 6750 の Bearer 形式。末尾以外に = を許さない。
    auto pad=token.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~+/");
    check(pad!=0 && (pad==token.npos || token.find_first_not_of('=',pad)==token.npos),
          "Bearerトークン形式不正");
    auto claims=providerClaims(p,idToken,field(a[2]));
    if(claims.contains("at_hash")) checkBinding(claims,token);
    auto info=request(p.userInfoUrl,p.ca,"",nullptr,token.c_str());
    // 検証済み ID トークンの本人と一致するまで属性は返さない。
    check(!info.contains("error") && (!info.contains("iss") || info["iss"]==p.issuer),
          "UserInfo応答不正");
    check(required(info,"sub",255)==claims["sub"],"UserInfoのsub不一致");
    return info;
}
template<bool fromResponse> static Value userInfo(int,Args a){
    auto result=fetchUserInfo(a,fromResponse).dump();
    Wipe wipe{result};
    return textValue(result);
}
static Value verifiedEmail(int,Args a){
    auto info=fetchUserInfo(a,false);
    check(info.contains("email_verified") && info["email_verified"].is_boolean() &&
          info["email_verified"].get<bool>(),"確認済みのメールアドレスが必要です");
    auto email=required(info,"email");
    auto at=email.find('@');
    check(at>0 && at<email.size()-1 && at==email.rfind('@') &&
          none_of(email.begin(),email.end(),[](unsigned char c){return c<=32 || c==127;}),
          "メールアドレス形式不正");
    return textValue(email);
}
static Value providerExchange(int,Args a){
    auto& p=providers.get(a[0]);
    return tokens(p.tokenUrl,p.ca,codeForm(p.client,a+1));
}
static Value refresh(int,Args a){
    auto& p=providers.get(a[0]);
    return tokens(p.tokenUrl,p.ca,"grant_type=refresh_token&client_id="+escape(p.client)+
                  "&refresh_token="+escape(field(a[1],65536)));
}
static Value endSession(int,Args a){
    auto& p=providers.get(a[0]);
    check(!p.logoutUrl.empty(),"ログアウト先が未登録です");
    auto redirect=field(a[3]),state=field(a[4]);
    origin(redirect);
    auto id=field(a[1],65536);
    Wipe wipeId{id};
    // この発行者と認可セッションに結び付いた ID トークンだけをヒントにする。
    providerClaims(p,id,field(a[2]));
    auto url=p.logoutUrl+"?client_id="+escape(p.client)+"&id_token_hint="+escape(id)+
             "&post_logout_redirect_uri="+escape(redirect)+"&state="+escape(state);
    Wipe wipeUrl{url};
    return textValue(url);
}
static Value revoke(int,Args a){
    auto& p=providers.get(a[0]);
    check(!p.revocationUrl.empty() && p.publicRevocation,"公開クライアントの失効先がありません");
    auto hint=field(a[2]);
    check(hint=="access_token" || hint=="refresh_token","失効トークン種別が不正です");
    auto token=field(a[1],65536);
    Wipe wipeToken{token};
    check(all_of(token.begin(),token.end(),[](unsigned char c){return c>=33 && c<=126;}),
          "失効トークン形式が不正です");
    auto payload="client_id="+escape(p.client)+"&token_type_hint="+hint+"&token="+escape(token);
    Wipe wipePayload{payload};
    request(p.revocationUrl,p.ca,payload,nullptr,nullptr,Reply::revocation);
    return hajimu_bool(true);
}
static Value tokenDeadline(int n,Args a){
    auto raw=field(a[0],1<<20);
    Wipe wipe{raw};
    auto response=parse(raw);
    checkTokens(response);
    auto lifetime=timestamp(response,"expires_in");
    auto start=num(a[1]);
    check(start>=0 && trunc(start)==start && start<=253402300799LL-lifetime,
          "要求時刻または有効期限が範囲外です");
    // 要求開始を基準にし、更新の余裕が寿命より長ければ即時とする。
    int margin=n==3?integer(a[2]):0;
    return hajimu_number(start+max<int64_t>(0,lifetime-margin));
}
