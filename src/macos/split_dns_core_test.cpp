#include "split_dns_core.h"
#include <cassert>
#include <iostream>
using namespace neoroute::split_dns;
static void name(Bytes& b, std::initializer_list<std::string> labels){
    for(auto& l:labels){b.push_back(static_cast<uint8_t>(l.size()));b.insert(b.end(),l.begin(),l.end());}b.push_back(0);
}
int main(){
    Bytes q{0x12,0x34,1,0,0,1,0,0,0,0,0,0};
    name(q,{"Video","example"}); q.insert(q.end(),{0,1,0,1});
    auto r=q; r[2]=0x81;r[3]=0x80;r[7]=2;
    r.insert(r.end(),{0xc0,12,0,5,0,1,0,0,0,30,0,6,3,'c','d','n',0xc0,18});
    auto alias=r.size()-6;
    r.insert(r.end(),{0xc0,static_cast<uint8_t>(alias),0,1,0,1,0,0,0,30,0,4,192,0,2,1});
    auto tc=q;tc[2]=0x83;
    int calls=0, routes=0;
    const DomainPolicy policy=[](const std::string& n){return n=="video.example";};
    const InstallRoutes installer=[&](const std::vector<IPv4>& ips){++routes;assert((ips==std::vector<IPv4>{{192,0,2,1}}));return true;};
    assert(answer(q,policy,[&](Transport t,const Bytes& wire){assert(wire==q);assert(t==(calls++==0?Transport::udp:Transport::tcp));return std::optional<Bytes>(t==Transport::udp?tc:r);},installer)==r);
    assert(calls==2 && routes==1);
    auto test=[&](Bytes reply, bool okay=false){auto before=routes;auto out=answer(q,policy,[&](Transport,const Bytes&){return std::optional<Bytes>(reply);},installer);if(okay)assert(out==reply && routes==before+1);else assert((out[3]&15)==2 && routes==before);};
    test(r,true);
    auto bad=r;bad[0]^=1;test(bad);
    bad=r;bad[13]='X';test(bad);
    bad=r;bad[q.size()-1]=2;test(bad);
    bad=r;bad.pop_back();test(bad);
    bad=r;bad.push_back(0);test(bad);
    bad=r;bad[alias]=0xc0;bad[alias+1]=static_cast<uint8_t>(alias);test(bad);
    bad=r;bad[r.size()-16+1]=12;test(bad);
    auto out=answer(q,policy,[&](Transport,const Bytes&){return std::optional<Bytes>(r);},[](const auto&){return false;});
    assert((out[3]&15)==2 && out[7]==0 && out.size()==q.size());
    out=answer(q,policy,[&](Transport,const Bytes&){return std::optional<Bytes>(r);},[](const auto&)->bool{throw 0;});assert((out[3]&15)==2);
    out=answer(q,policy,[](Transport,const Bytes&){return std::optional<Bytes>{};},installer);assert((out[3]&15)==2);
    calls=0;
    out=answer(q,policy,[&](Transport t,const Bytes&){++calls;assert(t==Transport::tcp);return std::optional<Bytes>(r);},installer,Transport::tcp);assert(calls==1&&out==r);
    auto aaaa=q;aaaa[q.size()-3]=28;
    out=answer(aaaa,policy,[](Transport,const Bytes&)->std::optional<Bytes>{assert(false);return {};},installer);assert((out[3]&15)==2);
    std::cout << "split_dns_core tests passed\n";
}
