// SPDX-License-Identifier: GPL-2.0-only
// Classify replies to the dedicated gateway account's outgoing HTTPS sockets.
// No TLS parsing, address export or wire header changes.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define TCP 6
#define UDP 17
#define MSEC 1000000ULL
#define MODE_SHADOW 1
#define MODE_ACTIVE 2
#define MODE_DRAIN 3
#define TIN_BULK 1
#define TIN_STREAM 2
#define TIN_LIGHT 3
#define READ(x) (*(volatile typeof(x) *)&(x))

struct policy {
    __u32 uid, ifb, mode, udp;
    __u32 light_bytes, bulk_bytes, quiet_ms, min_ms;
    __u32 mbps, max_ns;
    __u64 expires;
};
struct pacer {
    struct bpf_spin_lock lock;
    __u32 reserved;
    __u64 next, recent, recent_at, prior, prior_at;
    __u32 recent_tin, prior_tin;
};
struct tuple {
    __u32 local[4], remote[4];
    __be16 local_port, remote_port;
    __u8 family, proto;
    __u16 reserved;
};
struct flow {
    __u64 last_tx, last_rx, start, size, request, id;
    __u32 tin, admitted;
};
struct statistics {
    __u64 new_tcp, new_udp, pressure, wrong_owner;
    __u64 promote, stream, bulk, shadow, redirected, stale, v4, v6, udp;
    __u64 bytes[4], packets[4];
    __u64 timed, time_ns, bounded, ahead, failed, reserved;
    __u64 contested, protected_flows, unopposed, foreground, grant_light, grant_stream;
};
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct policy);
} settings SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, struct tuple);
    __type(value, struct flow);
} streams SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct statistics);
} metrics SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct pacer);
} timing SEC(".maps");

static __always_inline int parse(struct __sk_buff *skb, struct tuple *key,
                                  int from_origin, int *syn, int *closed)
{
    void *data=(void *)(long)skb->data, *end=(void *)(long)skb->data_end;
    struct ethhdr *eth=data;
    if ((void *)(eth+1)>end) return -1;
    void *pos=eth+1;
    if (eth->h_proto==bpf_htons(ETH_P_IP)) {
        struct iphdr *ip=pos;
        if ((void *)(ip+1)>end || ip->version!=4 || ip->ihl!=5 ||
            ip->frag_off & bpf_htons(0x3fff)) return -1;
        key->family=4;
        key->local[0]=from_origin ? ip->daddr : ip->saddr;
        key->remote[0]=from_origin ? ip->saddr : ip->daddr;
        key->proto=ip->protocol;
        pos=ip+1;
    } else if (eth->h_proto==bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip=pos;
        if ((void *)(ip+1)>end || ip->version!=6) return -1;
        key->family=6;
        __builtin_memcpy(key->local,from_origin ? &ip->daddr : &ip->saddr,16);
        __builtin_memcpy(key->remote,from_origin ? &ip->saddr : &ip->daddr,16);
        key->proto=ip->nexthdr;
        pos=ip+1;
    } else return -1;
    __be16 src,dst;
    if (key->proto==TCP) {
        struct tcphdr *tcp=pos;
        if ((void *)(tcp+1)>end || tcp->doff<5) return -1;
        *syn=tcp->syn && !tcp->ack;
        *closed=tcp->fin || tcp->rst;
        src=tcp->source;dst=tcp->dest;
        pos+=tcp->doff*4;
    } else if (key->proto==UDP) {
        struct udphdr *udp=pos;
        if ((void *)(udp+1)>end) return -1;
        src=udp->source;dst=udp->dest;
        pos=udp+1;
    } else return -1;
    key->local_port=from_origin ? dst : src;
    key->remote_port=from_origin ? src : dst;
    if (key->remote_port!=bpf_htons(443) || bpf_ntohs(key->local_port)<1024) return -1;
    __u32 n=pos-data;
    if (skb->len<n) return -1;
    return skb->len-n;
}

SEC("tcx/egress")
int origin_request(struct __sk_buff *skb)
{
    __u32 zero=0;
    struct policy *p=bpf_map_lookup_elem(&settings,&zero);
    if (!p || !p->mode) return TCX_NEXT;
    struct tuple k={};
    int syn=0,closed=0;
    int txdata=parse(skb,&k,0,&syn,&closed);
    if (txdata<0 || (k.proto==UDP && !p->udp)) return TCX_NEXT;
    __u64 now=bpf_ktime_get_ns();
    if (now>=p->expires) return TCX_NEXT;
    struct flow *f=bpf_map_lookup_elem(&streams,&k);
    if (k.proto==TCP && !syn) {
        if (f) {
            f->last_tx=now;
            if (txdata>0) f->request=now;
        }
        return TCX_NEXT;
    }
    struct statistics *s=bpf_map_lookup_elem(&metrics,&zero);
    if (!s) return TCX_NEXT;
    if (bpf_get_socket_uid(skb)!=p->uid) {
        if (f) {
            bpf_map_delete_elem(&streams,&k);
            s->wrong_owner++;
        }
        return TCX_NEXT;
    }
    if (k.proto==UDP && f && now-READ(f->last_tx)<15000*MSEC) {
        f->last_tx=now;
        return TCX_NEXT;
    }
    if (p->mode==MODE_DRAIN) {
        if (f) bpf_map_delete_elem(&streams,&k);
        return TCX_NEXT;
    }
    struct flow initial={.last_tx=now, .tin=TIN_LIGHT, .id=now,
                         .admitted=(p->mode==MODE_ACTIVE)};
    if (bpf_map_update_elem(&streams,&k,&initial,BPF_ANY)) s->pressure++;
    else if (k.proto==TCP) s->new_tcp++;
    else s->new_udp++;
    return TCX_NEXT;
}

SEC("tcx/ingress")
int origin_reply(struct __sk_buff *skb)
{
    __u32 zero=0;
    struct policy *p=bpf_map_lookup_elem(&settings,&zero);
    if (!p || !p->mode) return TCX_NEXT;
    struct tuple k={};
    int syn=0,closed=0;
    int bytes=parse(skb,&k,1,&syn,&closed);
    if (bytes<0 || (!bytes && !closed) || syn || (k.proto==UDP && !p->udp)) return TCX_NEXT;
    struct flow *f=bpf_map_lookup_elem(&streams,&k);
    if (!f) return TCX_NEXT;
    struct statistics *s=bpf_map_lookup_elem(&metrics,&zero);
    if (!s) return TCX_NEXT;
    __u64 now=bpf_ktime_get_ns(), tx=READ(f->last_tx);
    if (now>=p->expires || !tx || (now>tx && now-tx>(k.proto==UDP ? 15000 : 300000)*MSEC)) {
        s->stale++;
        return TCX_NEXT;
    }
    // Within a burst only move down, then re-arm after an idle interval.
    __u64 last=READ(f->last_rx);
    __u32 prior=f->tin;
    // Don't turn a string of small exchanges into a single long download.
    // Pure TCP acks cannot re-arm the fast path. No queued data can be
    // overtaken here: once enqueued, require the full idle interval.
    __u64 req=READ(f->request);
    int next_small=prior!=TIN_BULK && k.proto==TCP && req>last &&
                   req-last>=5*MSEC;
    if (!last || next_small || (now>last && now-last>p->quiet_ms*MSEC)) {
        f->start=now;
        f->size=0;
        f->tin=TIN_LIGHT;
        if (f->admitted==2) f->admitted=1;
        if (last && prior!=TIN_LIGHT) s->promote++;
    }
    f->last_rx=now;
    __u64 seen=f->size;
    f->size=seen+(__u32)bytes;
    __u32 tier=f->tin;
    if (tier!=TIN_BULK && seen>=p->bulk_bytes &&
        (now>=f->start+p->min_ms*MSEC || seen>=2ULL*p->bulk_bytes)) {
        tier=TIN_BULK;
        s->bulk++;
    } else if (tier==TIN_LIGHT && seen>=p->light_bytes) {
        tier=TIN_STREAM;
        s->stream++;
    }
    if (tier<1 || tier>3) return TCX_NEXT;
    f->tin=tier;
    s->packets[tier]++;
    s->bytes[tier]+=skb->len;
    if (k.family==4) s->v4++;
    else s->v6++;
    if (k.proto==UDP) s->udp++;
    if (p->mode==MODE_SHADOW || !f->admitted || !p->ifb) {
        s->shadow++;
        return TCX_NEXT;
    }
    // Two distinct recent foreground flows suffice to exclude self-competition.
    // IDs are monotonic creation times, not client or destination identifiers.
    // Only hold when another connection recently delivered foreground bytes.
    struct pacer *clk=bpf_map_lookup_elem(&timing,&zero);
    __u32 rate=p->mbps, max_ns=p->max_ns;
    if (!clk || !rate || !max_ns) return TCX_NEXT;
    __u64 step=(__u64)skb->len*8000/rate;
    __u64 due=now, id=f->id;
    int ceiling=0,protect=0;
    __u32 grant=0;
    bpf_spin_lock(&clk->lock);
    if (tier!=TIN_BULK) {
        if (bytes) {
            if (clk->recent!=id) {
                clk->prior_at=clk->recent_at;
                clk->prior=clk->recent;
                clk->prior_tin=clk->recent_tin;
                clk->recent=id;
            }
            clk->recent_at=now;
            clk->recent_tin=tier;
        }
        if (clk->next>now) due=clk->next;
    } else {
        int self=clk->recent==id;
        __u64 at=self ? clk->prior_at : clk->recent_at;
        grant=self ? clk->prior_tin : clk->recent_tin;
        protect=at && now>=at && now-at<20*MSEC;
        if (clk->next>now) due=clk->next;
        if (protect) {
            // Reserve a short head start only in the immediate vicinity of
            // a burst. Then space bulk packets at the estimated wire rate.
            __u64 floor=at+(grant==TIN_LIGHT ? max_ns/2 : max_ns/4);
            if (due<floor) due=floor;
            __u64 next=due+step;
            ceiling=next>now+max_ns;
            clk->next=ceiling ? now+max_ns : next;
        }
    }
    bpf_spin_unlock(&clk->lock);
    if (tier!=TIN_BULK) {
        if (bytes) {
            s->foreground++;
            if (due>now) s->ahead++;
        }
        s->reserved+=skb->len;
        return TCX_NEXT;
    }
    if (protect) {
        s->contested++;
        if (grant==TIN_LIGHT) s->grant_light++;
        else s->grant_stream++;
        if (f->admitted==1) {
            f->admitted=2;
            s->protected_flows++;
        }
    } else if (f->admitted!=2) {
        s->unopposed+=skb->len;
        return TCX_NEXT;
    }
    // Once queued, keep this flow on FQ until it drains. Feed subsequent
    // packets immediately after debt clears. This also covers the TCP FIN.
    if (ceiling) s->bounded++;
    if (due>now+max_ns) due=now+max_ns;
    if (bpf_skb_set_tstamp(skb,due,BPF_SKB_TSTAMP_DELIVERY_MONO)) {
        s->failed++;
        return TCX_NEXT;
    }
    if (due>now) {
        s->timed++;
        s->time_ns+=due-now;
    }
    s->redirected++;
    return bpf_redirect(p->ifb,0);
}
char LICENSE[] SEC("license") = "GPL";

