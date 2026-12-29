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
    string issuer,client,ca,tokenUrl,keysUrl,authUrl;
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
    return textValue(Json{{"issuer",p.issuer},{"client_id",p.client},{"jwks_uri",p.keysUrl},
                          {"authorization_endpoint",p.authUrl},{"token_endpoint",p.tokenUrl}}.dump());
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
static Json providerClaims(Args a){
    auto& p=providers.get(a[0]);
    return validate(field(a[1],65536),p.issuer,p.client,field(a[2]),
                    [&](const Json& h){return p.select(h);});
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
static Value verifyBound(int,Args a){
    auto token=field(a[3],65536);
    Wipe wipe{token};
    check(all_of(token.begin(),token.end(),[](unsigned char c){return c>=33 && c<=126;}),
          "アクセストークン形式不正");
    auto claims=providerClaims(a);
    // OIDC Core 3.1.3.8: RS256 uses the left half of the SHA-256 digest.
    Byte hash[crypto_hash_sha256_BYTES];
    crypto_hash_sha256(hash,bytes(token),token.size());
    check(equal(required(claims,"at_hash",22),encode(hash,sizeof hash/2)),"at_hash不一致");
    return textValue(claims.dump());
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
