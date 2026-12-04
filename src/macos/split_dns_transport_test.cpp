// clang++ -std=c++17 -Wall -Wextra -Werror -pthread split_dns_transport_test.cpp -o /tmp/nr-dns-test
#include "split_dns_transport.h"
#include <cassert>
#include <iostream>
#include <thread>
#include <net/if.h>

using namespace neoroute::split_dns;
using namespace neoroute::split_dns::posix;
using namespace std::chrono_literals;

static sockaddr_in loopback(uint16_t port) {
    sockaddr_in a{};
#ifdef __APPLE__
    a.sin_len=sizeof a;
#endif
    a.sin_family=AF_INET; a.sin_port=htons(port); a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    return a;
}

static void transaction(Transport protocol, bool allowed, bool truncate=false) {
    const Bytes query{0x12,0x34,1,0,0,1,0,0,0,0,0,0,4,'t','e','s','t',7,'i','n','v','a','l','i','d',0,0,1,0,1};
    Bytes reply=query; reply[2]=0x81; reply[3]=0x80; reply[7]=1;
    reply.insert(reply.end(),{0xc0,12,0,1,0,1,0,0,0,10,0,4,192,0,2,1});
    Loopback listener;
    assert(listener.port()>1023);
    Fd dns_tcp(socket(AF_INET,SOCK_STREAM,0)),dns_udp(socket(AF_INET,SOCK_DGRAM,0));
    assert(prepare(dns_tcp.n) && prepare(dns_udp.n) && bind_loopback(dns_tcp.n,0));
    assert(listen(dns_tcp.n,2)==0);
    const auto port=port_of(dns_tcp.n);
    assert(port && bind_loopback(dns_udp.n,port));
    int pair[2]; assert(socketpair(AF_UNIX,SOCK_STREAM,0,pair)==0);
    RouteChannel routes(pair[0]); Fd broker(pair[1]); assert(prepare(broker.n));
#ifdef __APPLE__
    const auto index=if_nametoindex("lo0"); assert(index);
#else
    const unsigned index=0;
#endif
    const auto end=Clock::now()+5s;
    std::thread backend([&]{
        if(protocol==Transport::udp) {
            assert(wait(dns_udp.n,POLLIN,end));
            sockaddr_in client{}; socklen_t len=sizeof client; Bytes b(max_wire);
            auto n=recvfrom(dns_udp.n,b.data(),b.size(),0,reinterpret_cast<sockaddr*>(&client),&len);
            assert(n==static_cast<ssize_t>(query.size())); b.resize(query.size()); assert(b==query);
            auto out=truncate?query:reply; if(truncate)out[2]=0x83;
            assert(sendto(dns_udp.n,out.data(),out.size(),send_flags,reinterpret_cast<sockaddr*>(&client),len)==static_cast<ssize_t>(out.size()));
        }
        if(protocol==Transport::tcp || truncate) {
            assert(wait(dns_tcp.n,POLLIN,end)); Fd peer(accept(dns_tcp.n,nullptr,nullptr)); assert(prepare(peer.n));
            auto q=read_frame(peer.n,end); assert(q && *q==query); assert(write_frame(peer.n,reply,end));
        }
    });
    std::thread authority([&]{
        Bytes request(10); assert(read_all(broker.n,request.data(),request.size(),end));
        assert((request==Bytes{'N','R','D','1',0,1,192,0,2,1}));
        uint8_t ack=allowed?1:0; assert(write_all(broker.n,&ack,1,end));
    });
    std::thread worker([&]{ assert(listener.step([](const auto& h){return h=="test.invalid";},loopback(port),index,routes,1000ms)); });
    const auto got=upstream(protocol,query,loopback(listener.port()),index,end);
    worker.join(); authority.join(); backend.join();
    assert(got);
    if(allowed) assert(*got==reply);
    else assert(*got==detail::failure(query,query.size()));
}

int main() {
    transaction(Transport::udp,true);
    transaction(Transport::tcp,true);
    transaction(Transport::udp,false);
    transaction(Transport::tcp,false);
    transaction(Transport::udp,true,true);
    // A timed-out acknowledgement cannot authorize any subsequent batch.
    int pair[2]; assert(socketpair(AF_UNIX,SOCK_STREAM,0,pair)==0);
    RouteChannel routes(pair[0]); Fd peer(pair[1]);
    const std::vector<IPv4> addresses{{192,0,2,1}};
    assert(!routes.approve(addresses,Clock::now()+40ms));
    assert(!routes.approve(addresses,Clock::now()+1s));
    std::cout << "split_dns_transport tests passed\n";
}
