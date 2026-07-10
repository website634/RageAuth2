#!/bin/sh
set -eu

V4_CHAIN="RAGEAUTH-CLOUDFLARE"
V6_CHAIN="RAGEAUTH-CLOUDFLARE"

configure_ipv4() {
    iptables -N "$V4_CHAIN" 2>/dev/null || true
    iptables -F "$V4_CHAIN"

    iptables -A "$V4_CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    iptables -A "$V4_CHAIN" -s 10.0.0.0/8 -j RETURN
    iptables -A "$V4_CHAIN" -s 172.16.0.0/12 -j RETURN
    iptables -A "$V4_CHAIN" -s 192.168.0.0/16 -j RETURN

    for network in \
        173.245.48.0/20 \
        103.21.244.0/22 \
        103.22.200.0/22 \
        103.31.4.0/22 \
        141.101.64.0/18 \
        108.162.192.0/18 \
        190.93.240.0/20 \
        188.114.96.0/20 \
        197.234.240.0/22 \
        198.41.128.0/17 \
        162.158.0.0/15 \
        104.16.0.0/13 \
        104.24.0.0/14 \
        172.64.0.0/13 \
        131.0.72.0/22
    do
        iptables -A "$V4_CHAIN" -s "$network" -p tcp -m multiport --dports 80,443 -j RETURN
    done

    iptables -A "$V4_CHAIN" -p tcp -m multiport --dports 80,443 -j DROP
    iptables -A "$V4_CHAIN" -j RETURN
    iptables -C DOCKER-USER -j "$V4_CHAIN" 2>/dev/null || \
        iptables -I DOCKER-USER 1 -j "$V4_CHAIN"
}

configure_ipv6() {
    ip6tables -N "$V6_CHAIN" 2>/dev/null || true
    ip6tables -F "$V6_CHAIN"

    ip6tables -A "$V6_CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    ip6tables -A "$V6_CHAIN" -s fc00::/7 -j RETURN
    ip6tables -A "$V6_CHAIN" -s fe80::/10 -j RETURN

    for network in \
        2400:cb00::/32 \
        2606:4700::/32 \
        2803:f800::/32 \
        2405:b500::/32 \
        2405:8100::/32 \
        2a06:98c0::/29 \
        2c0f:f248::/32
    do
        ip6tables -A "$V6_CHAIN" -s "$network" -p tcp -m multiport --dports 80,443 -j RETURN
    done

    ip6tables -A "$V6_CHAIN" -p tcp -m multiport --dports 80,443 -j DROP
    ip6tables -A "$V6_CHAIN" -j RETURN
    ip6tables -C DOCKER-USER -j "$V6_CHAIN" 2>/dev/null || \
        ip6tables -I DOCKER-USER 1 -j "$V6_CHAIN"
}

configure_ipv4
configure_ipv6
