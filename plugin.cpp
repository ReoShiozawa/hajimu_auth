#ifdef _WIN32
#include <winsock2.h>
#endif
#include "common.hpp"
#include "json.hpp"
#include <sodium.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/param_build.h>
#include <openssl/core_names.h>
#include <chrono>
#include <charconv>
#include <curl/curl.h>
#include <ctime>
#include <set>

namespace {
using Json=nlohmann::json;
using Byte=unsigned char;
struct Wipe {
    string& text;
    ~Wipe(){sodium_memzero(text.data(),text.size());}
};
static const Byte* bytes(const string& s){return reinterpret_cast<const Byte*>(s.data());}
static void init(){
    static int ok=sodium_init();
    check(ok>=0,"libsodium初期化失敗");
}
static string field(const Value& v,size_t limit=8192){
    init();
    check(v.type==VALUE_STRING && size_t(v.string.byte_length)<=limit,"文字列の型または長さが不正です");
    auto s=str(v);
    check(!s.empty() && s.size()<=limit && s.find_first_of("\r\n")==s.npos,"必須文字列が不正です");
    return s;
}
static string encode(const Byte* data,size_t n){
    constexpr int mode=sodium_base64_VARIANT_URLSAFE_NO_PADDING;
    string s(sodium_base64_encoded_len(n,mode),0);
    sodium_bin2base64(s.data(),s.size(),data,n,mode);
    s.pop_back();
    return s;
}
static string decode(const string& s){
    string out(s.size(),0);
    size_t n=0;
    check(!s.empty() && !sodium_base642bin(reinterpret_cast<Byte*>(out.data()),out.size(),
          s.data(),s.size(),nullptr,&n,nullptr,sodium_base64_VARIANT_URLSAFE_NO_PADDING)
          && encode(bytes(out),n)==s,"Base64URL形式が不正です");
    out.resize(n);
    return out;
}
static string randomToken(){
    init();
    Byte data[32];
    randombytes_buf(data,sizeof data);
    auto s=encode(data,sizeof data);
    sodium_memzero(data,sizeof data);
    return s;
}
static Value generate(int,Args){return textValue(randomToken());}
static string verifier(const Value& v){
    auto s=field(v,128);
    check(s.size()>=43 && s.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")==s.npos,
          "PKCE verifierが不正です");
    return s;
}
static string challenge(const string& s){
    Byte hash[crypto_hash_sha256_BYTES];
    crypto_hash_sha256(hash,bytes(s),s.size());
    return encode(hash,sizeof hash);
}
static Value derive(int,Args a){return textValue(challenge(verifier(a[0])));}
static bool equal(const string& x,const string& y){
    return x.size()==y.size() && !sodium_memcmp(x.data(),y.data(),x.size());
}
static Value state(int,Args a){return hajimu_bool(equal(field(a[0]),field(a[1])));}

static Json parse(const string& s){
    check(s.find('\0')==s.npos,"JSONにNULは使えません");
    vector<set<string>> keys;
    try{
        auto j=Json::parse(s,[&](int depth,Json::parse_event_t ev,Json& item){
            using Event=Json::parse_event_t;
            check(depth<=32,"JSON階層上限");
            if(ev==Event::object_start) keys.emplace_back();
            if(ev==Event::object_end) keys.pop_back();
            if(ev==Event::key) check(keys.back().insert(item.get<string>()).second,"重複キー");
            if(ev==Event::value && item.is_string())
                check(item.get_ref<const string&>().find('\0')==string::npos,"NULは使えません");
            return true;
        });
        check(j.is_object(),"JSONオブジェクトが必要です");
        return j;
    }catch(const Json::exception&){throw runtime_error("JSON形式が不正です");}
}
using PublicKey=shared_ptr<EVP_PKEY>;
static PublicKey pemKey(const string& pem){
    check(pem.size()<=16384 && pem.rfind("-----BEGIN PUBLIC KEY-----",0)==0,"公開鍵PEMが必要です");
    unique_ptr<BIO,decltype(&BIO_free)> bio(BIO_new_mem_buf(pem.data(),int(pem.size())),BIO_free);
    check(bool(bio),"PEM読込失敗");
    return PublicKey(PEM_read_bio_PUBKEY(bio.get(),nullptr,nullptr,nullptr),EVP_PKEY_free);
}
static void signature(const PublicKey& key,const string& signedPart,const string& sig){
    check(key && EVP_PKEY_is_a(key.get(),"RSA") && EVP_PKEY_get_bits(key.get())>=2048 &&
          EVP_PKEY_get_bits(key.get())<=8192 && sig.size()==size_t(EVP_PKEY_get_size(key.get())),
          "RSA鍵または署名長が不正です");
    unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    EVP_PKEY_CTX* pk=nullptr;
    check(ctx && EVP_DigestVerifyInit(ctx.get(),&pk,EVP_sha256(),nullptr,key.get())==1 &&
          EVP_PKEY_CTX_set_rsa_padding(pk,RSA_PKCS1_PADDING)==1 &&
          EVP_DigestVerify(ctx.get(),bytes(sig),sig.size(),bytes(signedPart),signedPart.size())==1,
          "RS256署名が不正です");
}
static int64_t timestamp(const Json& j,const char* k){
    check(j.contains(k) && j[k].is_number_integer() && j[k].get<uint64_t>()<=253402300799ULL,
          "時刻クレームが不正です");
    return j[k].get<int64_t>();
}
template<bool access=false,class Select>
static Json validate(const string& token,const string& issuer,const string& audience,
                     const string& nonce,Select selectKey){
    bool oidc=!nonce.empty();
    auto p=token.find('.'), q=token.rfind('.');
    check(p!=q && token.find('.',p+1)==q,"JWT形式が不正です");
    auto header=parse(decode(token.substr(0,p)));
    check(header.contains("alg") && header["alg"]=="RS256","RS256のみ対応します");
    for(auto& item:header.items())
        check(item.key()=="alg" || item.key()=="typ" || item.key()=="kid","未対応のJWTヘッダーです");
    if constexpr(access){
        // ID トークンや用途不明の JWT を API の認可に流用しない。
        check(header.contains("typ") && header["typ"].is_string(),"アクセストークンのtypが必要です");
        const auto& type=header["typ"].get_ref<const string&>();
        check(curl_strequal(type.c_str(),"at+jwt") || curl_strequal(type.c_str(),"application/at+jwt"),
              "アクセストークンのtyp不一致");
    }else if(header.contains("typ"))
        check(header["typ"]=="JWT" || (!oidc && header["typ"]=="at+jwt"),"typ不一致");
    if(header.contains("kid")) check(header["kid"].is_string(),"kid不正");
    auto sig=decode(token.substr(q+1));
    check(sig.size()>=256 && sig.size()<=1024,"署名長が不正です");
    signature(selectKey(header),token.substr(0,q),sig);
    auto j=parse(decode(token.substr(p+1,q-p-1)));
    check(j.contains("iss") && j["iss"]==issuer,"発行者不一致");
    check(j.contains("sub") && j["sub"].is_string() && !j["sub"].get_ref<const string&>().empty(),"sub不正");
    check(j.contains("aud"),"audが必要です");
    const auto& aud=j["aud"];
    bool match=aud==audience;
    if(aud.is_array()){
        for(auto& id:aud){
            check(id.is_string() && id!="","aud不正");
            match|=id==audience;
        }
        if(oidc || access) check(aud.size()==1,"未信頼の追加audです");
    }
    check(match,"対象不一致");
    int64_t now=time(nullptr), exp=timestamp(j,"exp");
    check(now>0 && now<exp,"期限切れです");
    if(j.contains("nbf")) check(timestamp(j,"nbf")<=now,"有効期間前です");
    if(oidc || access || j.contains("iat")) check(timestamp(j,"iat")<=now,"発行時刻が未来です");
    if(oidc){
        check(issuer.rfind("https://",0)==0 && issuer.find_first_of("?#")==issuer.npos,"issuer不正");
        check(!j.contains("azp") || j["azp"]==audience,"azp不一致");
        if(j.contains("auth_time"))
            check(timestamp(j,"auth_time")<=timestamp(j,"iat"),"認証時刻が発行時刻より後です");
        check(j.contains("nonce") && j["nonce"].is_string() &&
              equal(nonce,j["nonce"].get_ref<const string&>()),"nonce不一致");
    }
    return j;
}
static Json validated(Args a,bool oidc){
    return validate(field(a[0],65536),field(a[2]),field(a[3]),oidc?field(a[4]):"",
                    [&](const Json&){return pemKey(str(a[1]));});
}
static Value jwt(int,Args a){return textValue(validated(a,false).dump());}
static Value oidc(int,Args a){return textValue(validated(a,true).dump());}
static Value subject(int,Args a){return textValue(validated(a,true)["sub"].get<string>());}

static void curlInit(){
    static auto rc=curl_global_init(CURL_GLOBAL_DEFAULT);
    check(rc==CURLE_OK,"curl初期化失敗");
}
static string validateUrl(const string& url,bool redirect=false){
    curlInit();
    check(none_of(url.begin(),url.end(),[](unsigned char c){return c<=32 || c==127;}),
          "URLに制御文字や空白は使えません");
    unique_ptr<CURLU,decltype(&curl_url_cleanup)> u(curl_url(),curl_url_cleanup);
    check((url.rfind("https://",0)==0 || (redirect && (url.rfind("http://127.0.0.1:",0)==0 ||
          url.rfind("http://[::1]:",0)==0))) && url.find_first_of("?#\\ \t")==url.npos &&
          u && curl_url_set(u.get(),CURLUPART_URL,url.c_str(),CURLU_DISALLOW_USER)==CURLUE_OK,
          "URLが不正です");
    return url;
}
static string endpoint(const Value& v,bool redirect=false){
    return validateUrl(field(v),redirect);
}
static string escape(const string& s){
    unique_ptr<char,decltype(&curl_free)> out(curl_easy_escape(nullptr,s.data(),int(s.size())),curl_free);
    check(bool(out),"URL変換失敗");
    return out.get();
}
static string authorization(const string& url,const string& client,Args a){
    return url+"?response_type=code&client_id="+escape(client)+
        "&redirect_uri="+escape(endpoint(a[0],true))+"&scope="+escape(field(a[1]))+
        "&state="+escape(field(a[2]))+"&nonce="+escape(field(a[3]))+
        "&code_challenge_method=S256&code_challenge="+challenge(verifier(a[4]));
}
static Value authorize(int,Args a){
    return textValue(authorization(endpoint(a[0]),field(a[1]),a+2));
}
static string codeForm(const string& client,Args a){
    auto redirect=endpoint(a[0],true);
    check(equal(field(a[3]),field(a[4])),"state不一致");
    return "grant_type=authorization_code&client_id="+escape(client)+
        "&redirect_uri="+escape(redirect)+"&code="+escape(field(a[1]))+
        "&code_verifier="+escape(verifier(a[2]));
}
static string form(Args a){return codeForm(field(a[0]),a+1);}
static Value body(int,Args a){
    auto data=form(a);
    Wipe wipe{data};
    return textValue(data);
}
static size_t receive(char* ptr,size_t size,size_t count,void* data) noexcept{
    auto& out=*static_cast<string*>(data);
    if(!size || count>((1<<20)-out.size())/size) return 0;
    try{out.append(ptr,size*count);return size*count;}catch(...){return 0;}
}
enum class Reply { json, revocation };
static Json request(const string& url,const string& ca,const string& payload="",string* headers=nullptr,
                    const char* bearer=nullptr,Reply reply=Reply::json){
    string result;
    Wipe wipe{result};
    unique_ptr<CURL,decltype(&curl_easy_cleanup)> c(curl_easy_init(),curl_easy_cleanup);
    check(bool(c),"curl作成失敗");
    auto set=[&](CURLoption option,auto value){
        check(curl_easy_setopt(c.get(),option,value)==CURLE_OK,"curl設定失敗");
    };
    set(CURLOPT_URL,url.c_str());
    if(!payload.empty()) set(CURLOPT_POSTFIELDS,payload.c_str());
    if(bearer){
        // トークンはこの要求の Authorization ヘッダーだけに渡す。
        set(CURLOPT_HTTPAUTH,long(CURLAUTH_BEARER));
        set(CURLOPT_XOAUTH2_BEARER,bearer);
    }
    if(headers){
        set(CURLOPT_HEADERFUNCTION,receive);
        set(CURLOPT_HEADERDATA,headers);
    }
    set(CURLOPT_TIMEOUT,20L);
    set(CURLOPT_CONNECTTIMEOUT,5L);
    set(CURLOPT_NOSIGNAL,1L);
    set(CURLOPT_SSL_VERIFYPEER,1L);
    set(CURLOPT_SSL_VERIFYHOST,2L);
    if(!ca.empty()) set(CURLOPT_CAINFO,ca.c_str());
    set(CURLOPT_FOLLOWLOCATION,0L);
    set(CURLOPT_WRITEFUNCTION,receive);
    set(CURLOPT_WRITEDATA,&result);
    long code=0;
    auto rc=curl_easy_perform(c.get());
    // Avoid logging the URL, response body or raw error buffer (potential secrets).
    if(rc!=CURLE_OK){
        long verify=0;
        curl_easy_getinfo(c.get(),CURLINFO_SSL_VERIFYRESULT,&verify);
        throw runtime_error("HTTPS要求失敗: curl="+to_string(int(rc))+" "+
                            curl_easy_strerror(rc)+" TLS verify="+to_string(verify));
    }
    check(curl_easy_getinfo(c.get(),CURLINFO_RESPONSE_CODE,&code)==CURLE_OK,"HTTP状態取得失敗");
    check(code==200,"HTTPS応答不正: HTTP "+to_string(code));
    // RFC 7009 の失効応答は空でもよく、本文ではなく状態コードで判定する。
    if(reply==Reply::revocation) return nullptr;
    if(bearer){
        char* type=nullptr;
        check(curl_easy_getinfo(c.get(),CURLINFO_CONTENT_TYPE,&type)==CURLE_OK && type,
              "UserInfoの応答形式がありません");
        string media(type);
        media=media.substr(0,media.find(';'));
        media.erase(media.find_last_not_of(" \t")+1);
        check(curl_strequal(media.c_str(),"application/json"),"UserInfoはJSON形式が必要です");
    }
    return parse(result);
}
static void checkTokens(const Json& j){
    check(!j.contains("error") && j.contains("access_token") && j.contains("token_type"),
          "トークン応答不正");
    for(auto name:{"access_token","token_type","refresh_token","id_token"}){
        if(!j.contains(name)) continue;
        check(j[name].is_string(),"トークン応答の項目型不正");
        auto& value=j[name].get_ref<const string&>();
        check(!value.empty() && none_of(value.begin(),value.end(),
              [](unsigned char c){return c<=32 || c==127;}),"トークン応答の文字列不正");
    }
}
static Value tokens(const string& url,const string& ca,string payload){
    Wipe wipePayload{payload};
    auto j=request(url,ca,payload);
    checkTokens(j);
    auto result=j.dump();
    Wipe wipeResult{result};
    return textValue(result);
}
static Value exchange(int n,Args a){
    return tokens(endpoint(a[0]),n==8?field(a[7]):"",form(a+1));
}
#include "provider.hpp"
#include "claims.hpp"
static Value readString(int,Args a){
    auto j=parse(field(a[0],1<<20));
    auto k=field(a[1]);
    check(j.contains(k) && j[k].is_string(),"文字列項目がありません");
    return textValue(j[k].get<string>());
}
}
PLUGIN("hajimu_auth",
    API("再認証URL","oidc_authorization_url",providerAuthorize,7),
    API("認証時刻検証","oidc_verify_recent",verifyRecent,4),
    API("アクセストークン照合","oidc_verify_bound",verifyBound,4),
    API("利用者情報取得","oidc_userinfo",userInfo<false>,4),
    API("交換応答から利用者情報取得","oidc_userinfo_from_tokens",userInfo<true>,3),
    API("確認済みメール取得","oidc_verified_email",verifiedEmail,4),
    API("発行者登録","oidc_discover",discover,2),
    API("CA指定発行者登録","oidc_discover_with_ca",discover,3),
    API("発行者情報","oidc_metadata",metadata,1),
    API("発行者解除","oidc_close",closeProvider,1),
    API("公開鍵更新","jwks_refresh",reload,1),
    API("発行者検証","oidc_verify",verifyProvider,3),
    API("発行者コード交換","oidc_exchange",providerExchange,6),
    API("トークン更新","refresh_token",refresh,2),
    API("ログアウトURL","oidc_end_session_url",endSession,5),
    API("トークン失効","revoke_token",revoke,3),
    API("トークン有効期限","token_expires_at",tokenDeadline,2),
    API("トークン更新時刻","token_refresh_at",tokenDeadline,3),
    API("認証乱数","random_token",generate,0),
    API("検証子生成","pkce_verifier",generate,0),
    API("チャレンジ","pkce_challenge",derive,1),
    API("状態照合","state_matches",state,2),
    API("認可URL","authorization_url",authorize,7),
    API("交換本文","token_form",body,6),
    API("コード交換","exchange_code",exchange,7),
    API("CA指定コード交換","exchange_code_with_ca",exchange,8),
    API("文字列項目","json_string",readString,2),
    API("JWT検証","verify_jwt",jwt,4),
    API("IDトークン検証","verify_id_token",oidc,5),
    API("利用者識別子","oidc_subject",subject,5),
    API("検証済み文字列","oidc_claim_string",idClaim<ClaimType::text>,4),
    API("検証済み整数","oidc_claim_integer",idClaim<ClaimType::integer>,4),
    API("検証済み真偽値","oidc_claim_bool",idClaim<ClaimType::boolean>,4),
    API("利用者情報文字列","oidc_profile_string",profileClaim<ClaimType::text>,5),
    API("利用者情報真偽値","oidc_profile_bool",profileClaim<ClaimType::boolean>,5),
    API("スコープ照合","access_token_has_scopes",hasScopes,4),
    API("固定鍵アクセストークン主体","access_principal_with_pem",offlinePrincipal,6))
