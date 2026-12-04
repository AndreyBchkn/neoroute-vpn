#pragma once
#include <algorithm>
#include <array>
#include <cstdint>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace neoroute::split_dns {
using Bytes = std::vector<std::uint8_t>;
using IPv4 = std::array<std::uint8_t, 4>;
enum class Transport { udp, tcp };
// Transport authenticates the upstream peer, bounds I/O time, and handles TCP framing.
using Exchange = std::function<std::optional<Bytes>(Transport, const Bytes&)>;
// One batch; return true only after every address has an approved route. Own rollback here.
using InstallRoutes = std::function<bool(const std::vector<IPv4>&)>;
using DomainPolicy = std::function<bool(const std::string&)>;
namespace detail {
struct Invalid {};
inline unsigned word(const Bytes& b, std::size_t p) {
    if(p > b.size() || b.size()-p < 2) throw Invalid{};
    return (unsigned(b[p]) << 8) | b[p+1];
}
inline std::string name(const Bytes& b, std::size_t& offset) {
    std::string out;
    auto p = offset;
    bool jumped = false;
    unsigned length = 1;
    for (unsigned steps=0; steps<256 && p<b.size(); ++steps) {
        unsigned n=b[p++];
        if ((n & 192)==192) {
            if(p>=b.size()) throw Invalid{};
            const auto target=((n & 63)<<8)|b[p++];
            if(target<12 || target>=p-2) throw Invalid{};
            if(!jumped) offset=p;
            jumped=true; p=target; continue;
        }
        if(!n) { if(!jumped) offset=p; return out; }
        if(n>63 || p+n>b.size() || (length+=1+n)>255) throw Invalid{};
        if(!out.empty()) out+='.';
        while(n--) {
            auto c=b[p++];
            if(c>='A' && c<='Z') c=static_cast<std::uint8_t>(c+32);
            if(!((c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='-'||c=='_')) throw Invalid{};
            out+=static_cast<char>(c);
        }
    }
    throw Invalid{};
}
struct Question { std::string host; unsigned type, cls; std::size_t end; };
inline Question question(const Bytes& b) {
    if(b.size()<12 || b.size()>65535 || word(b,4)!=1) throw Invalid{};
    std::size_t p=12;
    auto host=name(b,p);
    if(host.empty()) throw Invalid{};
    return {std::move(host),word(b,p),word(b,p+2),p+4};
}
struct Record { std::string owner, alias; unsigned type, cls; IPv4 ip{}; };
inline Record record(const Bytes& b, std::size_t& p) {
    auto owner=name(b,p);
    const auto type=word(b,p), cls=word(b,p+2), len=word(b,p+8);
    p+=10;
    if(len>b.size()-p) throw Invalid{};
    const auto end=p+len;
    Record r{std::move(owner),{},type,cls,{}};
    if(type==1 && cls==1) {
        if(len!=4) throw Invalid{};
        std::copy_n(b.begin()+p,4,r.ip.begin());
    } else if(type==5 && cls==1) {
        r.alias=name(b,p);
        if(p!=end || r.alias.empty()) throw Invalid{};
    }
    p=end;
    return r;
}
inline unsigned match(const Bytes& query, const Question& q, const Bytes& reply) {
    const auto r=question(reply);
    const auto flags=word(reply,2);
    if(!(flags&0x8000) || (flags&0x7840) || word(query,0)!=word(reply,0) ||
       q.host!=r.host || q.type!=r.type || q.cls!=r.cls) throw Invalid{};
    return flags;
}
inline std::vector<IPv4> addresses(const Bytes& b, const Question& q) {
    auto p=question(b).end;
    std::vector<Record> answers;
    // Deliberate limit: the core is synchronous and must bound upstream work.
    const unsigned an=word(b,6), ns=word(b,8), ar=word(b,10);
    if(an+ns+ar>512) throw Invalid{};
    for(unsigned i=0;i<an+ns+ar;++i) {
        auto r=record(b,p);
        if(r.cls==1 && (r.type==28 || r.type==64 || r.type==65 || (i>=an && r.type==1)))
            throw Invalid{}; // Never hand unapproved address records or hints to the client.
        if(i<an) answers.push_back(std::move(r));
    }
    if(p!=b.size()) throw Invalid{};
    std::vector<IPv4> ips;
    std::vector<std::string> visited;
    auto host=q.host;
    for (;;) {
        if(visited.size()>=32 || std::find(visited.begin(),visited.end(),host)!=visited.end()) throw Invalid{};
        visited.push_back(host);
        std::string alias;
        for(const auto& r:answers) {
            if(r.cls!=1 || r.owner!=host) continue;
            if(r.type==5) {
                if(!alias.empty() && alias!=r.alias) throw Invalid{};
                alias=r.alias;
            }
            if(r.type==1 && std::find(ips.begin(),ips.end(),r.ip)==ips.end()) ips.push_back(r.ip);
        }
        if(alias.empty()) break;
        if(!ips.empty()) throw Invalid{};
        host=std::move(alias);
    }
    // Avoid returning unrelated A records in the answer section un-routed.
    for(const auto& r:answers)
        if(r.type==1 && r.cls==1 && r.owner!=host) throw Invalid{};
    return ips;
}
inline Bytes failure(const Bytes& b, std::size_t end) {
    Bytes out(12,0);
    if(b.size()>=2) { out[0]=b[0]; out[1]=b[1]; }
    out[2]=static_cast<std::uint8_t>(0x80 | (b.size()>2 ? b[2]&1 : 0));
    out[3]=0x82;
    if(end>=12 && end<=b.size()) { out[5]=1; out.insert(out.end(),b.begin()+12,b.begin()+end); }
    return out;
}
} // namespace detail

// Deliberately A/IN-only; an outer dispatcher must handle out-of-scope traffic.
// This fail-closed core does not forward AAAA/HTTPS IP hints or unrelated requests.
inline Bytes answer(const Bytes& query, const DomainPolicy& eligible,
                    const Exchange& exchange, const InstallRoutes& install,
                    Transport incoming=Transport::udp) {
    std::size_t end=0;
    try {
        const auto q=detail::question(query);
        end=q.end;
        // Разрешаем AD/CD (0x0020/0x0010): их ставит dig и часть резолверов,
        // к перенаправлению запроса это отношения не имеет.
        if((detail::word(query,2)&~0x0130u) || q.type!=1 || q.cls!=1 ||
           detail::word(query,6) || detail::word(query,8) || detail::word(query,10)>1 || !eligible(q.host))
            throw detail::Invalid{};
        auto p=end;
        if(detail::word(query,10)) {
            const auto opt=detail::record(query,p);
            if(opt.type!=41 || !opt.owner.empty()) throw detail::Invalid{};
        }
        if(p!=query.size()) throw detail::Invalid{};
        auto r=exchange(incoming,query);
        if(!r) throw detail::Invalid{};
        auto flags=detail::match(query,q,*r);
        if((flags&0x0200) && incoming==Transport::udp) {
            r=exchange(Transport::tcp,query);
            if(!r) throw detail::Invalid{};
            flags=detail::match(query,q,*r);
        }
        if(flags&0x0200) throw detail::Invalid{};
        const auto ips=detail::addresses(*r,q);
        if((flags&15)!=0 && !ips.empty()) throw detail::Invalid{};
        if(!ips.empty() && !install(ips)) throw detail::Invalid{};
        return std::move(*r);
    } catch(...) {
        return detail::failure(query,end);
    }
}
} // namespace neoroute::split_dns
