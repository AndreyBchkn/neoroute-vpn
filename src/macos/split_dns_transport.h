#pragma once
#include "split_dns_core.h"
#include <cerrno>
#include <chrono>
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>

namespace neoroute::split_dns::posix {
using Clock = std::chrono::steady_clock;
using Deadline = Clock::time_point;
constexpr std::size_t max_wire = 16384;
struct Fd {
    explicit Fd(int value) : n(value) {}
    ~Fd() { if(n>=0) ::close(n); }
    Fd(const Fd&)=delete;
    Fd& operator=(const Fd&)=delete;
    int n;
};
inline bool prepare(int fd) {
    if(fd<0) return false;
#ifdef SO_NOSIGPIPE
    const int yes=1;
    if(setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&yes,sizeof yes)<0) return false;
#endif
    const int flags=fcntl(fd,F_GETFL);
    return flags>=0 && fcntl(fd,F_SETFL,flags|O_NONBLOCK)==0 &&
        fcntl(fd,F_SETFD,FD_CLOEXEC)==0;
}
inline bool wait(int fd,short events,Deadline end) {
    while(Clock::now()<end) {
        pollfd p{fd,events,0};
        const auto ms=std::chrono::duration_cast<std::chrono::milliseconds>(end-Clock::now()).count();
        const int result=poll(&p,1,static_cast<int>(std::clamp<decltype(ms)>(ms,1,30000)));
        if(result>0) return (p.revents&events)!=0;
        if(result<0 && errno!=EINTR) return false;
    }
    return false;
}
inline bool retry() { return errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR; }
#ifdef MSG_NOSIGNAL
constexpr int send_flags=MSG_NOSIGNAL;
#else
constexpr int send_flags=0;
#endif
inline bool write_all(int fd,const uint8_t* p,std::size_t n,Deadline end) {
    while(n && wait(fd,POLLOUT,end)) {
        const auto k=send(fd,p,n,send_flags);
        if(k<=0) { if(k<0 && retry()) continue; return false; }
        p+=k; n-=static_cast<std::size_t>(k);
    }
    return n==0;
}
inline bool read_all(int fd,uint8_t* p,std::size_t n,Deadline end) {
    while(n && wait(fd,POLLIN,end)) {
        const auto k=recv(fd,p,n,0);
        if(k<=0) { if(k<0 && retry()) continue; return false; }
        p+=k; n-=static_cast<std::size_t>(k);
    }
    return n==0;
}
inline std::optional<Bytes> read_frame(int fd,Deadline end) {
    uint8_t hdr[2];
    if(!read_all(fd,hdr,2,end)) return {};
    const auto n=(std::size_t(hdr[0])<<8)|hdr[1];
    if(n<12 || n>max_wire) return {};
    Bytes b(n);
    if(!read_all(fd,b.data(),n,end)) return {};
    return b;
}
inline bool write_frame(int fd,const Bytes& b,Deadline end) {
    if(b.size()<12 || b.size()>max_wire) return false;
    const uint8_t hdr[]{static_cast<uint8_t>(b.size()>>8),static_cast<uint8_t>(b.size())};
    return write_all(fd,hdr,2,end) && write_all(fd,b.data(),b.size(),end);
}
inline std::optional<Bytes> upstream(Transport t,const Bytes& q,const sockaddr_in& peer,
                                     unsigned if_index,Deadline end) {
    if(q.size()<12 || q.size()>max_wire || peer.sin_family!=AF_INET || !peer.sin_port) return {};
    Fd fd(socket(AF_INET,t==Transport::udp?SOCK_DGRAM:SOCK_STREAM,0));
    if(!prepare(fd.n)) return {};
#ifdef __APPLE__
    if(!if_index || setsockopt(fd.n,IPPROTO_IP,IP_BOUND_IF,&if_index,sizeof if_index)<0) return {};
#else
    // Non-Darwin builds support only unbound loopback for transport tests.
    if(if_index || (ntohl(peer.sin_addr.s_addr)>>24)!=127) return {};
#endif
    auto destination=peer;
#ifdef __APPLE__
    destination.sin_len=sizeof destination;
#endif
    if(connect(fd.n,reinterpret_cast<const sockaddr*>(&destination),sizeof destination)<0) {
        if(errno!=EINPROGRESS || !wait(fd.n,POLLOUT,end)) return {};
        int error=0; socklen_t len=sizeof error;
        if(getsockopt(fd.n,SOL_SOCKET,SO_ERROR,&error,&len)<0 || error) return {};
    }
    if(t==Transport::tcp) {
        if(!write_frame(fd.n,q,end)) return {};
        return read_frame(fd.n,end);
    }
    for(;;) {
        if(!wait(fd.n,POLLOUT,end)) return {};
        const auto n=send(fd.n,q.data(),q.size(),send_flags);
        if(n==static_cast<ssize_t>(q.size())) break;
        if(n>=0 || !retry()) return {};
    }
    Bytes b(max_wire+1);
    while(wait(fd.n,POLLIN,end)) {
        const auto n=recv(fd.n,b.data(),b.size(),0);
        if(n<0 && retry()) continue;
        if(n<12 || n>static_cast<ssize_t>(max_wire)) return {};
        b.resize(static_cast<std::size_t>(n));
        return b;
    }
    return {};
}

// Private inherited AF_UNIX SOCK_STREAM socketpair endpoint, exclusive to this
// serial worker. One frame: ASCII NRD1, uint16be count, then packed IPv4s.
// A single byte 1 confirms the entire batch. Any I/O failure poisons the
// channel permanently, since bytes from an earlier request may still arrive.
// Parent must independently enforce protected prefixes, session lifetime and
// rollback; never treat an inherited descriptor as an address-policy grant.
class RouteChannel {
    Fd fd;
    bool usable;
    static bool valid(int n) {
        sockaddr_storage a{}; socklen_t len=sizeof a;
        int type=0; socklen_t size=sizeof type;
        return n>=0 && getpeername(n,reinterpret_cast<sockaddr*>(&a),&len)==0 &&
            a.ss_family==AF_UNIX && getsockopt(n,SOL_SOCKET,SO_TYPE,&type,&size)==0 && type==SOCK_STREAM;
    }
public:
    explicit RouteChannel(int inherited) : fd(inherited),usable(valid(inherited)&&prepare(inherited)) {}
    bool approve(const std::vector<IPv4>& ips,Deadline end) {
        if(!usable || ips.empty() || ips.size()>512) return false;
        Bytes b{'N','R','D','1',static_cast<uint8_t>(ips.size()>>8),static_cast<uint8_t>(ips.size())};
        for(const auto& ip:ips) b.insert(b.end(),ip.begin(),ip.end());
        uint8_t ack=0;
        if(!write_all(fd.n,b.data(),b.size(),end) || !read_all(fd.n,&ack,1,end) || ack>1) {
            usable=false; shutdown(fd.n,SHUT_RDWR); return false;
        }
        return ack==1;
    }
};

inline bool bind_loopback(int fd,uint16_t port) {
    sockaddr_in local{};
#ifdef __APPLE__
    local.sin_len=sizeof local;
#endif
    local.sin_family=AF_INET; local.sin_port=htons(port); local.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    return bind(fd,reinterpret_cast<const sockaddr*>(&local),sizeof local)==0;
}
inline uint16_t port_of(int fd) {
    sockaddr_in a{}; socklen_t n=sizeof a;
    return getsockname(fd,reinterpret_cast<sockaddr*>(&a),&n)==0 ? ntohs(a.sin_port) : 0;
}

// One transaction per step; caller owns event loop and stop/lifecycle. On
// timeout or malformed TCP frame the connection closes. No public listener.
class Loopback {
    Fd udp{socket(AF_INET,SOCK_DGRAM,0)},tcp{socket(AF_INET,SOCK_STREAM,0)};
    uint16_t bound=0;
public:
    explicit Loopback(uint16_t port=0) {
        if(!prepare(udp.n) || !prepare(tcp.n) || !bind_loopback(tcp.n,port)) return;
        auto p=port_of(tcp.n);
        if(p<1024 || !bind_loopback(udp.n,p) || listen(tcp.n,8)<0) return;
        bound=p;
    }
    uint16_t port() const { return bound; }
    bool step(const DomainPolicy& eligible,const sockaddr_in& peer,unsigned if_index,
              RouteChannel& routes,std::chrono::milliseconds idle=std::chrono::milliseconds(200)) {
        if(!bound) return false;
        pollfd fds[]{{udp.n,POLLIN,0},{tcp.n,POLLIN,0}};
        if(poll(fds,2,static_cast<int>(std::clamp(idle.count(),decltype(idle.count())(0),decltype(idle.count())(1000))))<=0) return false;
        const auto end=Clock::now()+std::chrono::seconds(3);
        const auto dispatch=[&](Transport t,const Bytes& q) {
            return answer(q,eligible,[&](Transport proto,const Bytes& msg){return upstream(proto,msg,peer,if_index,end-std::chrono::milliseconds(750));},
                [&](const std::vector<IPv4>& ips){return routes.approve(ips,end-std::chrono::milliseconds(100));},t);
        };
        if(fds[1].revents&POLLIN) {
            Fd client(accept(tcp.n,nullptr,nullptr));
            if(!prepare(client.n)) return false;
            const auto q=read_frame(client.n,std::min(end,Clock::now()+std::chrono::milliseconds(500)));
            return q && write_frame(client.n,dispatch(Transport::tcp,*q),end);
        }
        if(!(fds[0].revents&POLLIN)) return false;
        sockaddr_in src{}; socklen_t len=sizeof src;
        Bytes q(max_wire+1);
        const auto n=recvfrom(udp.n,q.data(),q.size(),0,reinterpret_cast<sockaddr*>(&src),&len);
        if(n<12 || n>static_cast<ssize_t>(max_wire) || src.sin_family!=AF_INET || (ntohl(src.sin_addr.s_addr)>>24)!=127) return false;
        q.resize(static_cast<std::size_t>(n));
        auto r=dispatch(Transport::udp,q);
        // Conservative classic UDP limit. Valid clients can retry on TCP.
        if(r.size()>512) {
            r=detail::failure(q,detail::question(q).end);
            r[2]|=2; r[3]&=0xf0;
        }
        return wait(udp.n,POLLOUT,end) && sendto(udp.n,r.data(),r.size(),send_flags,reinterpret_cast<const sockaddr*>(&src),len)==static_cast<ssize_t>(r.size());
    }
};
} // namespace neoroute::split_dns::posix
