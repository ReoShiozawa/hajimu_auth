#pragma once
enum class ClaimType { text, integer, boolean };

static string claimName(const Value& value){
    auto name=field(value,256);
    check(name!="scope" && name!="scp","スコープはアクセストークンで照合してください");
    return name;
}
static Value typedClaim(const Json& claims,const string& name,ClaimType type){
    auto it=claims.find(name);
    check(it!=claims.end(),"検証済み項目がありません");
    const auto& value=*it;
    if(type==ClaimType::text){
        check(value.is_string(),"文字列項目が必要です");
        if(name=="email" || name=="phone_number"){
            auto flag=claims.find(name+"_verified");
            check(flag!=claims.end() && flag->is_boolean() && flag->get<bool>(),"未確認の連絡先です");
        }
        return textValue(value.get_ref<const string&>());
    }
    if(type==ClaimType::boolean){
        check(value.is_boolean(),"真偽値項目が必要です");
        return hajimu_bool(value.get<bool>());
    }
    // はじむの数値に変換しても整数の精度を失わない範囲に限る。
    constexpr int64_t limit=9007199254740991LL;
    check(value.is_number_integer(),"整数項目が必要です");
    if(value.is_number_unsigned()) check(value.get<uint64_t>()<=uint64_t(limit),"整数の範囲外です");
    auto n=value.get<int64_t>();
    check(n>=-limit && n<=limit,"整数の範囲外です");
    return hajimu_number(double(n));
}
template<ClaimType type> static Value idClaim(int,Args a){
    auto name=claimName(a[3]);
    return typedClaim(providerClaims(a),name,type);
}
template<ClaimType type> static Value profileClaim(int,Args a){
    auto name=claimName(a[4]);
    return typedClaim(fetchUserInfo(a,false),name,type);
}
static set<string> scopeSet(const string& text){
    // RFC 6749 の scope-token を空白1個で区切り、大文字小文字を区別する。
    set<string> result;
    size_t start=0;
    for(size_t i=0;i<=text.size();i++){
        if(i==text.size() || text[i]==' '){
            check(i>start,"空のスコープです");
            result.emplace(text.substr(start,i-start));
            start=i+1;
        }else{
            unsigned char c=text[i];
            check(c>=0x21 && c<=0x7e && c!='"' && c!='\\',"スコープ文字が不正です");
        }
    }
    return result;
}
static Value hasScopes(int,Args a){
    auto& p=providers.get(a[0]);
    auto wanted=scopeSet(field(a[3]));
    auto token=field(a[1],65536);
    Wipe wipe{token};
    auto claims=validate<true>(token,p.issuer,field(a[2]),"",
                               [&](const Json& header){return p.select(header);});
    check(required(claims,"client_id")==p.client,"アクセストークンのクライアント不一致");
    required(claims,"jti");
    auto granted=scopeSet(required(claims,"scope"));
    return hajimu_bool(includes(granted.begin(),granted.end(),wanted.begin(),wanted.end()));
}
