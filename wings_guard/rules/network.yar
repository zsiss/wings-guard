import "math"

private rule is_elf { condition: uint32(0) == 0x464C457F }

rule net_go_xray {
  meta:
    category = "proxy"
    reason = "Proxy core (Xray)"
    level = "certain"
    scope = "binary,memory"
    reference = "https://github.com/XTLS/Xray-core"
  strings:
    $g0 = /github\.com\/xtls\/xray-core\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m0 = /\x00github\.com\/xtls\/xray-core\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/xtls\/xray-core\//
  condition:
    (is_elf and (#g0 > 15)) or #m0 > 5
}

rule net_go_v2ray {
  meta:
    category = "proxy"
    reason = "Proxy core (V2Ray)"
    level = "certain"
    scope = "binary,memory"
    reference = "https://github.com/v2fly/v2ray-core"
  strings:
    $g0 = /github\.com\/v2fly\/v2ray-core\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m0 = /\x00github\.com\/v2fly\/v2ray-core\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/v2fly\/v2ray-core\//
    $g1 = /v2ray\.com\/core\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m1 = /\x00v2ray\.com\/core\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00v2ray\.com\/core\//
  condition:
    (is_elf and (#g0 > 15 or #g1 > 15)) or #m0 > 5 or #m1 > 5
}

rule net_go_singbox {
  meta:
    category = "proxy"
    reason = "Proxy core (sing-box)"
    level = "certain"
    scope = "binary,memory"
    reference = "https://github.com/SagerNet/sing-box"
  strings:
    $g0 = /github\.com\/sagernet\/sing-box\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m0 = /\x00github\.com\/sagernet\/sing-box\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/sagernet\/sing-box\//
  condition:
    (is_elf and (#g0 > 15)) or #m0 > 5
}

rule net_go_singfamily {
  meta:
    category = "proxy"
    reason = "Proxy program (sing protocol libraries)"
    level = "certain"
    scope = "binary,memory"
    reference = "https://github.com/SagerNet/sing"
  strings:
    $g0 = /github\.com\/sagernet\/sing-[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m0 = /\x00github\.com\/sagernet\/sing-[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/sagernet\/sing-/
    $g1 = /github\.com\/metacubex\/sing-[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m1 = /\x00github\.com\/metacubex\/sing-[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/metacubex\/sing-/
    $g2 = /github\.com\/anytls\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m2 = /\x00github\.com\/anytls\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/anytls\//
    $g3 = /anytls\/proxy\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m3 = /\x00anytls\/proxy\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00anytls\/proxy\//
  condition:
    (is_elf and (#g0 > 15 or #g1 > 15 or #g2 > 15 or #g3 > 15)) or #m0 > 5 or #m1 > 5 or #m2 > 5 or #m3 > 5
}

rule net_go_mihomo {
  meta:
    category = "proxy"
    reason = "Proxy core (Clash / mihomo)"
    level = "certain"
    scope = "binary,memory"
    reference = "https://github.com/MetaCubeX/mihomo"
  strings:
    $g0 = /github\.com\/metacubex\/mihomo\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m0 = /\x00github\.com\/metacubex\/mihomo\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/metacubex\/mihomo\//
    $g1 = /github\.com\/Dreamacro\/clash\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m1 = /\x00github\.com\/Dreamacro\/clash\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/Dreamacro\/clash\//
  condition:
    (is_elf and (#g0 > 15 or #g1 > 15)) or #m0 > 5 or #m1 > 5
}

rule net_go_hysteria {
  meta:
    category = "proxy"
    reason = "Proxy core (Hysteria)"
    level = "certain"
    scope = "binary,memory"
    reference = "https://github.com/apernet/hysteria"
  strings:
    $g0 = /github\.com\/apernet\/hysteria\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m0 = /\x00github\.com\/apernet\/hysteria\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/apernet\/hysteria\//
    $g1 = /github\.com\/tobyxdd\/hysteria\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m1 = /\x00github\.com\/tobyxdd\/hysteria\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/tobyxdd\/hysteria\//
  condition:
    (is_elf and (#g0 > 15 or #g1 > 15)) or #m0 > 5 or #m1 > 5
}

rule net_go_trojan {
  meta:
    category = "proxy"
    reason = "Proxy core (trojan-go)"
    level = "certain"
    scope = "binary,memory"
    reference = "https://github.com/p4gefau1t/trojan-go"
  strings:
    $g0 = /github\.com\/p4gefau1t\/trojan-go\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m0 = /\x00github\.com\/p4gefau1t\/trojan-go\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/p4gefau1t\/trojan-go\//
  condition:
    (is_elf and (#g0 > 15)) or #m0 > 5
}

rule net_go_juicity {
  meta:
    category = "proxy"
    reason = "Proxy core (Juicity)"
    level = "certain"
    scope = "binary,memory"
    reference = "https://github.com/juicity/juicity"
  strings:
    $g0 = /github\.com\/juicity\/juicity\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m0 = /\x00github\.com\/juicity\/juicity\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/juicity\/juicity\//
    $g1 = /github\.com\/daeuniverse\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m1 = /\x00github\.com\/daeuniverse\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/daeuniverse\//
  condition:
    (is_elf and (#g0 > 15 or #g1 > 15)) or #m0 > 5 or #m1 > 5
}

rule net_go_gost {
  meta:
    category = "proxy"
    reason = "Proxy program (GOST)"
    level = "certain"
    scope = "binary,memory"
    reference = "https://github.com/go-gost/gost"
  strings:
    $g0 = /github\.com\/go-gost\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m0 = /\x00github\.com\/go-gost\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/go-gost\//
    $g1 = /github\.com\/ginuerzh\/gost[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m1 = /\x00github\.com\/ginuerzh\/gost[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/ginuerzh\/gost/
  condition:
    (is_elf and (#g0 > 15 or #g1 > 15)) or #m0 > 5 or #m1 > 5
}

rule net_go_shadowsocks {
  meta:
    category = "proxy"
    reason = "Proxy program (Shadowsocks)"
    level = "certain"
    scope = "binary,memory"
    reference = "https://github.com/shadowsocks/go-shadowsocks2"
  strings:
    $g0 = /github\.com\/shadowsocks\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m0 = /\x00github\.com\/shadowsocks\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/shadowsocks\//
    $g1 = /github\.com\/Jigsaw-Code\/outline-[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m1 = /\x00github\.com\/Jigsaw-Code\/outline-[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/Jigsaw-Code\/outline-/
    $g2 = /github\.com\/database64128\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m2 = /\x00github\.com\/database64128\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/database64128\//
  condition:
    (is_elf and (#g0 > 10 or #g1 > 10 or #g2 > 10)) or #m0 > 5 or #m1 > 5 or #m2 > 5
}

rule net_go_proxymisc {
  meta:
    category = "proxy"
    reason = "Proxy program (mieru, glider, brook, goproxy, mtg, obfs4)"
    level = "certain"
    scope = "binary,memory"
    reference = "https://github.com/enfein/mieru"
  strings:
    $g0 = /github\.com\/enfein\/mieru\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m0 = /\x00github\.com\/enfein\/mieru\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/enfein\/mieru\//
    $g1 = /github\.com\/nadoo\/glider\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m1 = /\x00github\.com\/nadoo\/glider\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/nadoo\/glider\//
    $g2 = /github\.com\/txthinking\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m2 = /\x00github\.com\/txthinking\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/txthinking\//
    $g3 = /github\.com\/snail007\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m3 = /\x00github\.com\/snail007\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/snail007\//
    $g4 = /github\.com\/9seconds\/mtg\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m4 = /\x00github\.com\/9seconds\/mtg\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/9seconds\/mtg\//
    $g5 = /github\.com\/mhsanaei\/mtg[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m5 = /\x00github\.com\/mhsanaei\/mtg[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/mhsanaei\/mtg/
    $g6 = /gitlab\.com\/yawning\/obfs4[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m6 = /\x00gitlab\.com\/yawning\/obfs4[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00gitlab\.com\/yawning\/obfs4/
    $g7 = /github\.com\/things-go\/go-socks5[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m7 = /\x00github\.com\/things-go\/go-socks5[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/things-go\/go-socks5/
    $g8 = /github\.com\/armon\/go-socks5[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m8 = /\x00github\.com\/armon\/go-socks5[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/armon\/go-socks5/
  condition:
    (is_elf and (#g0 > 15 or #g1 > 15 or #g2 > 15 or #g3 > 15 or #g4 > 15 or #g5 > 15 or #g6 > 15 or #g7 > 15 or #g8 > 15)) or #m0 > 5 or #m1 > 5 or #m2 > 5 or #m3 > 5 or #m4 > 5 or #m5 > 5 or #m6 > 5 or #m7 > 5 or #m8 > 5
}

rule net_go_proxypanel {
  meta:
    category = "proxy"
    reason = "Proxy panel (x-ui / 3x-ui)"
    level = "certain"
    scope = "binary,memory"
    reference = "https://github.com/MHSanaei/3x-ui"
  strings:
    $g0 = /github\.com\/mhsanaei\/3x-ui\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m0 = /\x00github\.com\/mhsanaei\/3x-ui\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/mhsanaei\/3x-ui\//
    $g1 = /github\.com\/alireza0\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m1 = /\x00github\.com\/alireza0\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/alireza0\//
    $g2 = /github\.com\/vaxilu\/x-ui[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m2 = /\x00github\.com\/vaxilu\/x-ui[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/vaxilu\/x-ui/
  condition:
    (is_elf and (#g0 > 15 or #g1 > 15 or #g2 > 15)) or #m0 > 5 or #m1 > 5 or #m2 > 5
}

rule net_go_wireguard {
  meta:
    category = "vpn"
    reason = "VPN program (WireGuard in Go)"
    level = "certain"
    scope = "binary,memory"
    reference = "https://git.zx2c4.com/wireguard-go"
  strings:
    $g0 = /golang\.zx2c4\.com\/wireguard\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m0 = /\x00golang\.zx2c4\.com\/wireguard\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00golang\.zx2c4\.com\/wireguard\//
    $g1 = /github\.com\/tailscale\/wireguard-go\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m1 = /\x00github\.com\/tailscale\/wireguard-go\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/tailscale\/wireguard-go\//
    $g2 = /github\.com\/amnezia-vpn\/amneziawg-go\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m2 = /\x00github\.com\/amnezia-vpn\/amneziawg-go\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/amnezia-vpn\/amneziawg-go\//
  condition:
    (is_elf and (#g0 > 15 or #g1 > 15 or #g2 > 15)) or #m0 > 5 or #m1 > 5 or #m2 > 5
}

rule net_go_warp {
  meta:
    category = "vpn"
    reason = "VPN program (WARP client)"
    level = "certain"
    scope = "binary,memory"
    reference = "https://github.com/ViRb3/wgcf"
  strings:
    $g0 = /github\.com\/bepass-org\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m0 = /\x00github\.com\/bepass-org\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/bepass-org\//
    $g1 = /github\.com\/ViRb3\/wgcf\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m1 = /\x00github\.com\/ViRb3\/wgcf\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/ViRb3\/wgcf\//
    $g2 = /github\.com\/windtf\/wireproxy[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m2 = /\x00github\.com\/windtf\/wireproxy[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/windtf\/wireproxy/
    $g3 = /github\.com\/pufferffish\/wireproxy[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m3 = /\x00github\.com\/pufferffish\/wireproxy[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/pufferffish\/wireproxy/
    $g4 = /github\.com\/octeep\/wireproxy[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m4 = /\x00github\.com\/octeep\/wireproxy[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/octeep\/wireproxy/
  condition:
    (is_elf and (#g0 > 15 or #g1 > 15 or #g2 > 15 or #g3 > 15 or #g4 > 15)) or #m0 > 5 or #m1 > 5 or #m2 > 5 or #m3 > 5 or #m4 > 5
}

rule net_go_meshvpn {
  meta:
    category = "vpn"
    reason = "VPN program (Tailscale, NetBird, Nebula)"
    level = "certain"
    scope = "binary,memory"
    reference = "https://github.com/tailscale/tailscale"
  strings:
    $g0 = /tailscale\.com\/wgengine[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m0 = /\x00tailscale\.com\/wgengine[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00tailscale\.com\/wgengine/
    $g1 = /tailscale\.com\/ipn\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m1 = /\x00tailscale\.com\/ipn\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00tailscale\.com\/ipn\//
    $g2 = /github\.com\/netbirdio\/netbird\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m2 = /\x00github\.com\/netbirdio\/netbird\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/netbirdio\/netbird\//
    $g3 = /github\.com\/slackhq\/nebula\/overlay[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m3 = /\x00github\.com\/slackhq\/nebula\/overlay[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/slackhq\/nebula\/overlay/
    $g4 = /github\.com\/slackhq\/nebula\/udp[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m4 = /\x00github\.com\/slackhq\/nebula\/udp[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/slackhq\/nebula\/udp/
    $g5 = /github\.com\/juanfont\/headscale\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m5 = /\x00github\.com\/juanfont\/headscale\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/juanfont\/headscale\//
  condition:
    (is_elf and (#g0 > 10 or #g1 > 10 or #g2 > 10 or #g3 > 10 or #g4 > 10 or #g5 > 10)) or #m0 > 5 or #m1 > 5 or #m2 > 5 or #m3 > 5 or #m4 > 5 or #m5 > 5
}

rule net_go_frp {
  meta:
    category = "tunnel"
    reason = "Tunnel program (frp)"
    level = "certain"
    scope = "binary,memory"
    reference = "https://github.com/fatedier/frp"
  strings:
    $g0 = /github\.com\/fatedier\/frp\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m0 = /\x00github\.com\/fatedier\/frp\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/fatedier\/frp\//
  condition:
    (is_elf and (#g0 > 15)) or #m0 > 5
}

rule net_go_chisel {
  meta:
    category = "tunnel"
    reason = "Tunnel program (chisel)"
    level = "certain"
    scope = "binary,memory"
    reference = "https://github.com/jpillora/chisel"
  strings:
    $g0 = /github\.com\/jpillora\/chisel\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m0 = /\x00github\.com\/jpillora\/chisel\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/jpillora\/chisel\//
  condition:
    (is_elf and (#g0 > 15)) or #m0 > 5
}

rule net_go_cloudflared {
  meta:
    category = "tunnel"
    reason = "Tunnel program (cloudflared / Argo)"
    level = "certain"
    scope = "binary,memory"
    reference = "https://github.com/cloudflare/cloudflared"
  strings:
    $g0 = /github\.com\/cloudflare\/cloudflared\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m0 = /\x00github\.com\/cloudflare\/cloudflared\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/cloudflare\/cloudflared\//
  condition:
    (is_elf and (#g0 > 15)) or #m0 > 5
}

rule net_go_ngrok {
  meta:
    category = "tunnel"
    reason = "Tunnel program (ngrok)"
    level = "certain"
    scope = "binary,memory"
    reference = "https://ngrok.com"
  strings:
    $g0 = /go\.ngrok\.com\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m0 = /\x00go\.ngrok\.com\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00go\.ngrok\.com\//
    $g1 = /golang\.ngrok\.com\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m1 = /\x00golang\.ngrok\.com\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00golang\.ngrok\.com\//
    $g2 = /github\.com\/inconshreveable\/ngrok[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m2 = /\x00github\.com\/inconshreveable\/ngrok[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/inconshreveable\/ngrok/
  condition:
    (is_elf and (#g0 > 15 or #g1 > 15 or #g2 > 15)) or #m0 > 5 or #m1 > 5 or #m2 > 5
}

rule net_go_tunnelmisc {
  meta:
    category = "tunnel"
    reason = "Tunnel program (nps, zrok, ligolo-ng)"
    level = "certain"
    scope = "binary,memory"
    reference = "https://github.com/ehang-io/nps"
  strings:
    $g0 = /ehang\.io\/nps\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m0 = /\x00ehang\.io\/nps\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00ehang\.io\/nps\//
    $g1 = /github\.com\/openziti\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m1 = /\x00github\.com\/openziti\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/openziti\//
    $g2 = /github\.com\/nicocha30\/ligolo-ng\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m2 = /\x00github\.com\/nicocha30\/ligolo-ng\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/nicocha30\/ligolo-ng\//
    $g3 = /github\.com\/djylb\/nps\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m3 = /\x00github\.com\/djylb\/nps\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/djylb\/nps\//
  condition:
    (is_elf and (#g0 > 10 or #g1 > 10 or #g2 > 10 or #g3 > 10)) or #m0 > 5 or #m1 > 5 or #m2 > 5 or #m3 > 5
}

rule net_go_nezha {
  meta:
    category = "remote"
    reason = "Remote control agent (Nezha)"
    level = "certain"
    scope = "binary,memory"
    reference = "https://github.com/nezhahq/agent"
  strings:
    $g0 = /github\.com\/nezhahq\/agent\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m0 = /\x00github\.com\/nezhahq\/agent\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/nezhahq\/agent\//
    $g1 = /github\.com\/naiba\/nezha\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m1 = /\x00github\.com\/naiba\/nezha\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/naiba\/nezha\//
  condition:
    (is_elf and (#g0 > 15 or #g1 > 15)) or #m0 > 5 or #m1 > 5
}

rule net_go_komari {
  meta:
    category = "remote"
    reason = "Remote control agent (Komari)"
    level = "certain"
    scope = "binary,memory"
    reference = "https://github.com/komari-monitor/komari-agent"
  strings:
    $g0 = /github\.com\/komari-monitor\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m0 = /\x00github\.com\/komari-monitor\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/komari-monitor\//
  condition:
    (is_elf and (#g0 > 10)) or #m0 > 5
}

rule net_go_webterminal {
  meta:
    category = "remote"
    reason = "Terminal sharing program (GoTTY)"
    level = "certain"
    scope = "binary,memory"
    reference = "https://github.com/sorenisanerd/gotty"
  strings:
    $g0 = /github\.com\/sorenisanerd\/gotty\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m0 = /\x00github\.com\/sorenisanerd\/gotty\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/sorenisanerd\/gotty\//
    $g1 = /github\.com\/yudai\/gotty\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m1 = /\x00github\.com\/yudai\/gotty\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/yudai\/gotty\//
    $g2 = /github\.com\/NHAS\/reverse_ssh\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m2 = /\x00github\.com\/NHAS\/reverse_ssh\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/NHAS\/reverse_ssh\//
  condition:
    (is_elf and (#g0 > 15 or #g1 > 15 or #g2 > 15)) or #m0 > 5 or #m1 > 5 or #m2 > 5
}

rule net_go_scanner {
  meta:
    category = "scanner"
    reason = "Network scanner (naabu, nuclei, ffuf, zgrab)"
    level = "certain"
    scope = "binary,memory"
    reference = "https://github.com/projectdiscovery/naabu"
  strings:
    $g0 = /github\.com\/projectdiscovery\/naabu\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m0 = /\x00github\.com\/projectdiscovery\/naabu\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/projectdiscovery\/naabu\//
    $g1 = /github\.com\/projectdiscovery\/nuclei\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m1 = /\x00github\.com\/projectdiscovery\/nuclei\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/projectdiscovery\/nuclei\//
    $g2 = /github\.com\/zmap\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m2 = /\x00github\.com\/zmap\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/zmap\//
    $g3 = /github\.com\/ffuf\/ffuf\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m3 = /\x00github\.com\/ffuf\/ffuf\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/ffuf\/ffuf\//
    $g4 = /github\.com\/shadow1ng\/fscan[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m4 = /\x00github\.com\/shadow1ng\/fscan[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/shadow1ng\/fscan/
  condition:
    (is_elf and (#g0 > 15 or #g1 > 15 or #g2 > 15 or #g3 > 15 or #g4 > 15)) or #m0 > 5 or #m1 > 5 or #m2 > 5 or #m3 > 5 or #m4 > 5
}

rule net_go_loadtool {
  meta:
    category = "ddos"
    reason = "HTTP flood / load tool (bombardier, vegeta, hey)"
    level = "strong"
    scope = "binary,memory"
    reference = "https://github.com/codesenberg/bombardier"
  strings:
    $g0 = /github\.com\/codesenberg\/bombardier[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m0 = /\x00github\.com\/codesenberg\/bombardier[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/codesenberg\/bombardier/
    $g1 = /github\.com\/tsenart\/vegeta\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m1 = /\x00github\.com\/tsenart\/vegeta\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/tsenart\/vegeta\//
    $g2 = /github\.com\/rakyll\/hey\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z]/
    $m2 = /\x00github\.com\/rakyll\/hey\/[a-z0-9_\/.\-]{0,60}\.\(\*?[A-Z][A-Za-z0-9_.()*\-]{2,80}\x00github\.com\/rakyll\/hey\//
  condition:
    (is_elf and (#g0 > 8 or #g1 > 8 or #g2 > 8)) or #m0 > 5 or #m1 > 5 or #m2 > 5
}

rule net_go_buildinfo {
  meta:
    category = "tunnel"
    reason = "Tunnel program (ligolo-ng, zrok, nps, frp)"
    level = "certain"
    scope = "binary"
    reference = "https://github.com/nicocha30/ligolo-ng"
  strings:
    $a = /(path|mod)\t(github\.com\/(nicocha30\/ligolo-ng|openziti\/zrok|fatedier\/frp|djylb\/nps|jpillora\/chisel)|ehang\.io\/nps)/
  condition:
    is_elf and $a
}

rule net_bin_xrayprotobuf {
  meta:
    category = "proxy"
    reason = "Proxy core (Xray or V2Ray protocol tables)"
    level = "certain"
    scope = "binary"
    reference = "https://github.com/XTLS/Xray-core"
  strings:
    $a = /(xray|v2ray\.core)\.proxy\.(vless|vmess|trojan|shadowsocks|socks|freedom|blackhole|dokodemo)[a-z_.]{0,30}/
    $b = /(xray|v2ray\.core)\.transport\.internet\.(reality|websocket|grpc|kcp|splithttp|tls|headers|httpupgrade)[a-z_.]{0,30}/
    $c = /(xray|v2ray\.core)\.app\.(proxyman|router|dispatcher|policy|stats|dns)[a-z_.]{0,30}/
  condition:
    is_elf and #a > 5 and #b > 5 and #c > 5
}

rule net_bin_proxynames {
  meta:
    category = "proxy"
    reason = "Program with the names of several proxy protocols"
    level = "strong"
    scope = "binary"
  strings:
    $a1 = "xtls-rprx-vision"
    $a2 = "2022-blake3-aes-128-gcm"
    $a3 = "chacha20-ietf-poly1305"
    $a4 = "hysteria2"
    $a5 = "shadowtls"
    $a6 = "vless"
    $a7 = "vmess"
    $a8 = "dokodemo"
    $a9 = "tuic"
    $a10 = "trojan"
  condition:
    is_elf and ($a1 or $a2 or $a8 or $a5) and 6 of them
}

rule net_bin_cloudflarednames {
  meta:
    category = "tunnel"
    reason = "Tunnel program (cloudflared / Argo)"
    level = "certain"
    scope = "binary"
    reference = "https://github.com/cloudflare/cloudflared"
  strings:
    $a = "argotunnel.com"
    $b = "trycloudflare.com"
    $c = "origincert"
    $d = "no-autoupdate"
    $e = "cf-cloudflared"
    $f = "_origintunneld._tcp"
  condition:
    is_elf and $a and 3 of them
}

rule net_bin_nezhagrpc {
  meta:
    category = "remote"
    reason = "Remote control agent (Nezha protocol)"
    level = "certain"
    scope = "binary,memory"
    reference = "https://github.com/nezhahq/agent"
  strings:
    $a = "/proto.NezhaService/ReportSystemState"
    $b = "/proto.NezhaService/RequestTask"
    $c = "/proto.NezhaService/ReportSystemInfo"
    $d = "nezha_proto"
    $e = "nezha_grpc.pb.go"
  condition:
    3 of ($a,$b,$c) and any of ($d,$e)
}

rule net_rust_shadowsocks {
  meta:
    category = "proxy"
    reason = "Proxy program (Shadowsocks, Rust)"
    level = "certain"
    scope = "binary,memory"
    reference = "https://github.com/shadowsocks/shadowsocks-rust"
  strings:
    $a = /shadowsocks-service(-[0-9.]+)?\/src\/(server|local|net|acl|manager)\//
    $b = /shadowsocks(-[0-9.]+)?\/src\/(relay|config|context|net|dns_resolver)/
    $c = "shadowsocks_service::"
    $d1 = "shadowsocks-service/src/config.rs"
    $d2 = "shadowsocks-service/src/server/tcprelay.rs"
    $d3 = "shadowsocks-service/src/server/udprelay.rs"
    $d4 = "shadowsocks-service/src/server/server.rs"
    $d5 = "shadowsocks-service/src/net/utils.rs"
    $d6 = "shadowsocks-service/src/local/net/udp/association.rs"
    $d7 = "shadowsocks-service/src/acl/mod.rs"
    $d8 = "shadowsocks-service/src/local/dns/upstream.rs"
  condition:
    (is_elf and ((#a > 5 and #b > 2) or (#a > 2 and #c > 5))) or 4 of ($d*)
}

rule net_rust_tuic {
  meta:
    category = "proxy"
    reason = "Proxy core (TUIC)"
    level = "certain"
    scope = "binary,memory"
    reference = "https://github.com/tuic-protocol/tuic"
  strings:
    $a = "tuic_server::connection"
    $b = "tuic-server/src/"
    $c = "tuic/src/marshal.rs"
    $d = "tuic/src/unmarshal.rs"
    $e = "tuic-quinn/src/"
    $f = "tuic_client::"
    $g = /wind-tuic-[0-9.]+\/src\/[a-z_\/]{3,30}\.rs/
    $h = /tuic-(core|client|server|quinn)-[0-9.]+\/src\//
  condition:
    4 of ($a,$b,$c,$d,$e,$f) or (is_elf and (3 of ($a,$b,$c,$d,$e,$f) or #g > 5 or #h > 5))
}

rule net_rust_relay {
  meta:
    category = "tunnel"
    reason = "Tunnel or relay program (realm, bore, rathole, wstunnel, playit, EasyTier)"
    level = "certain"
    scope = "binary"
    reference = "https://github.com/erebe/wstunnel"
  strings:
    $a = /realm_(core|io|syscall)(-[0-9.]+)?\/src\/[a-z_\/]{2,30}\.rs/
    $a2 = "realm_core::"
    $b = /bore_cli::(client|server|shared|auth)/
    $c = /rathole::(client|server|transport|protocol|config)/
    $d = "wstunnel::protocols::"
    $d2 = "wstunnel::tunnel::"
    $e = "playit_agent_core"
    $f = /easytier::(connector|peers|gateway|tunnel|instance|common)/
    $f2 = /easytier\/src\/[a-z_\/]{3,40}\.rs/
  condition:
    is_elf and ((#a > 3 and $a2) or #b > 2 or #c > 3 or (#d + #d2 > 4) or #e > 8 or #f > 5 or #f2 > 5)
}

rule net_rust_ngroklib {
  meta:
    category = "tunnel"
    reason = "ngrok tunnel library"
    level = "strong"
    scope = "binary"
    reference = "https://github.com/ngrok/ngrok-rust"
  strings:
    $a = /ngrok-[0-9.]+\/src\/(session|tunnel|forwarder|internals|config)/
  condition:
    is_elf and #a > 4
}

rule net_rust_boringtun {
  meta:
    category = "vpn"
    reason = "VPN program (boringtun WireGuard)"
    level = "certain"
    scope = "binary,memory"
    reference = "https://github.com/cloudflare/boringtun"
  strings:
    $a = /boringtun(-[0-9.]+)?\/src\/(noise|device)\/[a-z_\/]{2,30}\.rs/
    $b = "boringtun::noise"
    $c = "boringtun::device"
    $d1 = "boringtun/src/noise/handshake.rs"
    $d2 = "boringtun/src/noise/session.rs"
    $d3 = "boringtun/src/noise/mod.rs"
    $d4 = "boringtun/src/device/mod.rs"
  condition:
    3 of ($d*) or (is_elf and (#a > 2 or (#b > 2 and $c)))
}

rule net_rust_relay_memory {
  meta:
    category = "tunnel"
    reason = "Running tunnel program (rathole, EasyTier, wstunnel), also when its file is packed"
    level = "certain"
    scope = "memory"
    reference = "https://github.com/rathole-org/rathole"
  strings:
    $a1 = "rathole::client"
    $a2 = "rathole::server"
    $a3 = "rathole::transport"
    $a4 = "rathole::config_watcher"
    $a5 = "rathole::protocol"
    $b1 = "easytier::connector"
    $b2 = "easytier::peers"
    $b3 = "easytier::gateway"
    $b4 = "easytier::tunnel"
    $b5 = "easytier::instance"
    $c1 = "wstunnel::protocols"
    $c2 = "wstunnel::tunnel::client"
    $c3 = "wstunnel::tunnel::server"
    $c4 = "wstunnel::tunnel::transport"
  condition:
    4 of ($a*) or 4 of ($b*) or 4 of ($c*)
}

rule net_rust_sshx {
  meta:
    category = "remote"
    reason = "Terminal sharing program (sshx)"
    level = "certain"
    scope = "binary"
    reference = "https://github.com/ekzhang/sshx"
  strings:
    $a = "sshx::controller"
    $b = "sshx::runner"
    $c = "sshx::terminal"
    $d = "sshx.SshxService"
    $e = "https://sshx.io"
    $f = "sshx_core"
  condition:
    is_elf and 2 of them
}

rule net_rust_rustdesk {
  meta:
    category = "remote"
    reason = "Remote desktop server (RustDesk)"
    level = "certain"
    scope = "binary"
    reference = "https://github.com/rustdesk/rustdesk-server"
  strings:
    $a = "hbbs::rendezvous_server"
    $b = "hbbr::relay_server"
    $c = "hbb_common"
    $d = "RustDesk Relay Server"
    $e = "info@rustdesk.com"
  condition:
    is_elf and 2 of them
}

rule net_c_trojan {
  meta:
    category = "proxy"
    reason = "Proxy core (trojan)"
    level = "certain"
    scope = "binary"
    reference = "https://github.com/trojan-gfw/trojan"
  strings:
    $a = "not trojan request, connecting to "
    $b = "valid trojan request structure but possibly incorrect password ("
    $c = "Welcome to trojan "
  condition:
    is_elf and 2 of them
}

rule net_c_naiveproxy {
  meta:
    category = "proxy"
    reason = "Proxy core (NaiveProxy)"
    level = "certain"
    scope = "binary"
    reference = "https://github.com/klzgrad/naiveproxy"
  strings:
    $a = "net/tools/naive/naive_connection.cc"
    $b = "net/tools/naive/naive_proxy.cc"
    $c = "--insecure-concurrency=<N>"
  condition:
    is_elf and 2 of them
}

rule net_c_shadowsockslibev {
  meta:
    category = "proxy"
    reason = "Proxy program (Shadowsocks, C)"
    level = "certain"
    scope = "binary"
    reference = "https://github.com/shadowsocks/shadowsocks-libev"
  strings:
    $a = "shadowsocks-libev"
    $b = "aead_get_cipher_type(): Illegal method"
    $c = "xchacha20-ietf-poly1305"
    $d = "/tmp/shadowsocks.%s"
    $e = "SS_REMOTE_HOST"
    $f = "ss-server"
  condition:
    is_elf and 3 of them
}

rule net_c_smallproxies {
  meta:
    category = "proxy"
    reason = "Proxy server program (3proxy, Dante, Squid, Tinyproxy, microsocks, Privoxy, redsocks)"
    level = "certain"
    scope = "binary"
    reference = "https://github.com/3proxy/3proxy"
  strings:
    $a1 = "a - anonymous proxy"
    $a2 = "3proxy.cfg"
    $a3 = "Use IP:port for connect back proxy instead of listen port"
    $b1 = "sockd_negotiate.c"
    $b2 = "socksmethod"
    $b3 = "clientmethod"
    $c1 = "SquidMain"
    $c2 = "No http_access configuration found"
    $c3 = "Initializing cache_peer "
    $d1 = "Initializing tinyproxy ..."
    $d2 = "Found upstream proxy %s %s:%d for %s"
    $d3 = "/etc/tinyproxy/tinyproxy.conf"
    $e1 = "MicroSocks SOCKS5 Server"
    $e2 = "option -1 activates auth_once mode"
    $f1 = "tried to use Privoxy as"
    $f2 = "# This is the Privoxy control interface."
    $g1 = "/etc/redsocks.conf"
    $g2 = "redsocks_conn"
  condition:
    is_elf and (2 of ($a*) or 2 of ($b*) or 2 of ($c*) or 2 of ($d*) or all of ($e*) or all of ($f*) or all of ($g*))
}

rule net_c_tor {
  meta:
    category = "proxy"
    reason = "Tor relay or client"
    level = "certain"
    scope = "binary"
    reference = "https://gitlab.torproject.org/tpo/core/tor"
  strings:
    $a = "AlternateDirAuthority"
    $b = "HiddenServiceDir"
    $c = "DirAuthorityFallbackRate"
    $d = "ExitPolicyRejectPrivate"
  condition:
    is_elf and 3 of them
}

rule net_c_openvpn {
  meta:
    category = "vpn"
    reason = "VPN program (OpenVPN)"
    level = "certain"
    scope = "binary"
    reference = "https://github.com/OpenVPN/openvpn"
  strings:
    $a = "tls-crypt-v2 client key"
    $b = "--route-gateway"
    $c = "Initialization Sequence Completed"
    $d = "TLS Error: TLS key negotiation failed to occur within %d seconds"
    $e = "PUSH_REPLY"
  condition:
    is_elf and 3 of them
}

rule net_c_vpnmisc {
  meta:
    category = "vpn"
    reason = "VPN program (ZeroTier, SoftEther, n2n, OpenConnect, strongSwan, tinc, iodine)"
    level = "certain"
    scope = "binary"
    reference = "https://github.com/zerotier/ZeroTierOne"
  strings:
    $a1 = "ZeroTierOne"
    $a2 = "N8ZeroTier"
    $a3 = "zerotier-one.port"
    $b1 = "SoftEther VPN Server"
    $b2 = "SoftEther VPN Bridge"
    $b3 = "hamcore.se2"
    $c1 = "(when supernodes are running on dynamic IPs)"
    $c2 = "Going via supernode [src_mac="
    $d1 = "ocserv-secmod died unexpectedly"
    $d2 = "/etc/ocserv/ocserv.conf"
    $e1 = "iodine IP over DNS tunneling server"
    $f1 = "Starting IKE charon daemon"
    $g1 = "tincd %s (%s %s, protocol %d.%d) starting"
    $g2 = "tinc-up"
    $g3 = "No other tincd is running."
    $g4 = "/etc/tinc/%s"
  condition:
    is_elf and (($a2 and ($a1 or $a3)) or 2 of ($b*) or all of ($c*) or all of ($d*) or $e1 or $f1 or 2 of ($g*))
}

rule net_miner_xmrig {
  meta:
    category = "mining"
    reason = "Crypto miner (XMRig or a copy)"
    level = "certain"
    scope = "binary,memory"
    reference = "https://github.com/xmrig/xmrig"
  strings:
    $a1 = "--randomx-wrmsr"
    $a2 = "--randomx-no-rdmsr"
    $a3 = "--randomx-1gb-pages"
    $a4 = "--randomx-cache-qos"
    $a5 = "--donate-over-proxy"
    $a6 = "--cpu-max-threads-hint"
    $a7 = "--huge-pages-jit"
    $a8 = "donate.ssl.xmrig.com"
    $a9 = "donate.v2.xmrig.com"
    $a10 = "cryptonight-heavy/tube"
    $a11 = "cryptonight-pico/trtl"
    $a12 = "cn-heavy/xhv"
    $a13 = "randomx/wow"
  condition:
    5 of them
}

rule net_miner_other {
  meta:
    category = "mining"
    reason = "Crypto miner"
    level = "certain"
    scope = "binary"
    reference = "https://github.com/pooler/cpuminer"
  strings:
    $s1 = "stratum+tcp://"
    $s2 = "stratum+ssl"
    $s3 = "stratum2+tcp"
    $s4 = "mining.subscribe"
    $s5 = "mining.authorize"
    $s6 = "mining.submit"
    $s7 = "mining.notify"
    $s8 = "mining.set_difficulty"
    $h1 = "ethash"
    $h2 = "kawpow"
    $h3 = "scrypt"
    $h4 = "randomx"
    $h5 = "sha256d"
    $h6 = "cryptonight"
    $h7 = "khash/s"
    $h8 = "MH/s"
    $h9 = "srbminer_proprietary"
    $x1 = "randomx_calculate_hash"
    $x2 = "randomx_create_vm"
    $x3 = "RandomX\x03\x00"
    $x4 = "cryptonight_hash"
  condition:
    is_elf and (3 of ($s*) and any of ($h*) or $h9 or ($x3 and any of ($x1,$x2)) or ($x4 and any of ($s*)))
}

rule net_miner_stratum_code {
  meta:
    category = "mining"
    reason = "Crypto miner (Stratum pool protocol)"
    level = "certain"
    scope = "source,package"
    reference = "https://github.com/slushpool/stratumprotocol"
  strings:
    $a = "mining.subscribe"
    $b = "mining.authorize"
    $c = "mining.submit"
    $d = "mining.notify"
  condition:
    not is_elf and filesize < 3MB and 3 of them
}

rule net_miner_pool_login {
  meta:
    category = "mining"
    reason = "Crypto miner (pool login and hash code)"
    level = "certain"
    scope = "source,package"
    reference = "https://github.com/cazala/coin-hive"
  strings:
    $l1 = /["']?method["']?\s*:\s*["']login["']/
    $l2 = /["']?method["']?\s*:\s*["']submit["']/
    $j1 = "job_id"
    $j2 = "nonce"
    $h1 = /cryptonight|randomx|cn_slow_hash|argon2id_chukwa/ nocase
    $h2 = "hashrate" nocase
    $d1 = "server.duinocoin.com"
    $d2 = /["'(]JOB,/
    $d3 = "DUCO-S1"
    $w1 = "coinhive.min.js" nocase
    $w2 = "CoinHive.Anonymous"
    $w3 = "CoinHive.User"
    $k = /\b_?hash_cn\b/
  condition:
    not is_elf and filesize < 3MB and (($l1 and $l2 and $j1 and $j2 and any of ($h*)) or ($d2 and ($d1 or $d3)) or ($w1 and any of ($w2,$w3)) or ($k and ($j1 or #k > 2)))
}

rule net_miner_wasm {
  meta:
    category = "mining"
    reason = "Crypto miner (WebAssembly hash module)"
    level = "certain"
    scope = "source,package,binary"
    reference = "https://github.com/notgiven688/webminerpool"
  strings:
    $m = { 00 61 73 6D 01 00 00 00 }
    $a = "cryptonight" nocase
    $b = "randomx_" nocase
    $c = "hash_cn"
  condition:
    $m at 0 and any of ($a,$b,$c)
}

rule net_miner_config {
  meta:
    category = "mining"
    reason = "Crypto miner configuration (XMRig)"
    level = "certain"
    scope = "source"
    reference = "https://github.com/xmrig/xmrig"
  strings:
    $a = /["']donate-level["']\s*:\s*[0-9]/
    $b = /["']randomx["']\s*:\s*\{/
    $c = /["']pools["']\s*:\s*\[/
    $d = /["']rig-id["']\s*:/
    $e = /["']donate-over-proxy["']\s*:/
    $f = /["']huge-pages["']\s*:/
  condition:
    filesize < 1MB and $c and 3 of ($a,$b,$d,$e,$f)
}

rule net_miner_command {
  meta:
    category = "mining"
    reason = "Miner start command with a pool or wallet"
    level = "strong"
    scope = "source"
    reference = "https://github.com/xmrig/xmrig"
  strings:
    $a = "--donate-level"
    $b = /stratum\+(tcp|ssl):\/\/[a-z0-9.\-]{4,60}:[0-9]{2,5}/
    $c = /(wallet|user|login)["'=:\s,]{1,6}[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}/ nocase
    $d = /(moneroocean\.stream|supportxmr\.com|nanopool\.org|2miners\.com|unmineable\.com|herominers\.com|minexmr\.com|hashvault\.pro|nicehash\.com|c3pool\.(com|org)|zpool\.ca|woolypooly\.com):[0-9]{2,5}/
    $e = /spawn|exec|subprocess|os\.system|nohup|#!\/bin/
    $f = "xmrig/xmrig/releases/download"
  condition:
    filesize < 2MB and $e and 2 of ($a,$b,$c,$d,$f)
}

rule net_miner_memory {
  meta:
    category = "mining"
    reason = "Running miner (job messages of a pool)"
    level = "certain"
    scope = "memory"
  strings:
    $j = /"method":\s?"job",\s?"params":\s?\{[^}]{0,200}"blob":\s?"[0-9a-f]{140,}/
    $n = /"method":\s?"mining\.notify",\s?"params":\s?\["[^"]{1,40}",\s?"[0-9a-f]{56,}/
    $s = /"method":\s?"(mining\.)?submit",\s?"params":/
    $l = /"method":\s?"(login|mining\.authorize)",\s?"params":/
  condition:
    (#j > 2 or #n > 2) and #s > 2 and $l
}

rule net_script_vless_js {
  meta:
    category = "proxy"
    reason = "Proxy server in JavaScript (VLESS protocol)"
    level = "certain"
    scope = "source,package"
    reference = "https://github.com/eooce/node-ws"
  strings:
    $v1 = /slice\(\s*17\s*,\s*18\s*\)/
    $v2 = /readUInt8\(\s*(17|0x11)\s*\)\s*\+\s*(19|0x13)\b/
    $v3 = /\[\s*(17|0x11)\s*\]\s*\+\s*(19|0x13)\b/
    $v4 = /18\s*\+\s*[A-Za-z_$]{1,30}\s*,\s*18\s*\+\s*[A-Za-z_$]{1,30}\s*\+\s*1/
    $v5 = /subarray\(\s*17\s*,\s*18\s*\)/
    $v6 = /\[\s*17\s*\]\s*;/
    $z = /=\s*[A-Za-z_$]{1,30}\[\s*(17|0x11)\s*\]\s*[;,]\s*[^;=]{0,40}=\s*(18|0x12)\s*\+/
    $u1 = /(slice|subarray)\(\s*1\s*,\s*(17|0x11)\s*\)/
    $u2 = /substr\(\s*[a-z]\s*\*\s*2\s*,\s*2\s*\)\s*,\s*16\s*\)/
    $u3 = "processVlessHeader"
    $u4 = /\bATYP\b/
    $u5 = /address_?type/ nocase
    $n1 = /\b(net|tls)\.(connect|createConnection)\(/
    $n2 = "createConnection("
    $n3 = "cloudflare:sockets"
    $n4 = /connect\(\s*\{\s*(host|hostname|port)/
    $w1 = "createWebSocketStream"
    $w2 = "WebSocket"
    $w3 = /xhttp/ nocase
  condition:
    filesize < 8MB and not is_elf and any of ($n*) and any of ($w*) and ($z or (any of ($v*) and 2 of ($u*)))
}

rule net_script_wstunnel_js {
  meta:
    category = "proxy"
    reason = "Proxy server in JavaScript (WebSocket to TCP with a UUID check)"
    level = "certain"
    scope = "source,package"
    reference = "https://github.com/vevc/nodejs-vless"
  strings:
    $a = /=\s*([A-Za-z_$]{1,30}\.)?createWebSocketStream\(\s*[A-Za-z_$]{1,30}\s*[,)]/
    $b = /\bnet\.(connect|createConnection)\(/
    $c = /readUInt16BE\(/
    $d = /replace\(\s*\/-\/g\s*,\s*["'`]{2}\s*\)/
    $e = /vless/ nocase
    $f = /\.pipe\(/
  condition:
    filesize < 5MB and not is_elf and $a and $b and $c and $f and any of ($d,$e)
}

rule net_proto_shadowsocks {
  meta:
    category = "proxy"
    reason = "Shadowsocks implementation"
    level = "certain"
    scope = "source,package,binary"
    reference = "https://shadowsocks.org/doc/aead.html"
  strings:
    $a = "ss-subkey"
    $b = "shadowsocks 2022 session subkey"
  condition:
    any of them
}

rule net_proto_vmess {
  meta:
    category = "proxy"
    reason = "VMess implementation"
    level = "certain"
    scope = "source,package,binary"
    reference = "https://xtls.github.io/development/protocols/vmess.html"
  strings:
    $a = "c48619fe-8f02-49e0-b9e9-edf763e17e21"
    $b = "VMess AEAD KDF"
    $c = "AES Auth ID Encryption"
    $d = "AEAD Resp Header Key"
    $e = "VMess Header AEAD Key"
  condition:
    2 of them
}

rule net_proto_wireguard {
  meta:
    category = "vpn"
    reason = "WireGuard implementation"
    level = "certain"
    scope = "source,package,binary"
    reference = "https://www.wireguard.com/protocol/"
  strings:
    $a = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
    $b = "WireGuard v1 zx2c4 Jason@zx2c4.com"
  condition:
    all of them
}

rule net_proto_wireguard_memory {
  meta:
    category = "vpn"
    reason = "Running WireGuard program"
    level = "certain"
    scope = "memory"
    reference = "https://www.wireguard.com/protocol/"
  strings:
    $a = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
    $b = "WireGuard v1 zx2c4 Jason@zx2c4.com"
    $c = "mac1----"
    $d = "cookie--"
  condition:
    all of them
}

rule net_proto_mtproxy {
  meta:
    category = "proxy"
    reason = "Telegram proxy server (MTProto)"
    level = "certain"
    scope = "source,package,binary"
    reference = "https://github.com/alexbers/mtprotoproxy"
  strings:
    $a = "core.telegram.org/getProxySecret"
    $b = "core.telegram.org/getProxyConfig"
  condition:
    all of them
}

rule net_script_trojan_js {
  meta:
    category = "proxy"
    reason = "Proxy server in JavaScript (Trojan protocol)"
    level = "certain"
    scope = "source,package"
    reference = "https://github.com/eooce/node-ws"
  strings:
    $a = /createHash\(\s*["'`]sha224["'`]\s*\)/
    $a2 = "sha224" nocase
    $b = /(slice|subarray)\(\s*0\s*,\s*(56|0x38)\s*\)/
    $c = /\b(net|tls)\.(connect|createConnection)\(/
    $c2 = "cloudflare:sockets"
    $d = "WebSocket"
    $e = /\b(56|0x38)\b/
  condition:
    filesize < 5MB and not is_elf and any of ($a*) and $b and any of ($c*) and ($d or #e > 1)
}

rule net_script_vless_trojan_python {
  meta:
    category = "proxy"
    reason = "Proxy server in Python (VLESS or Trojan protocol)"
    level = "certain"
    scope = "source,package"
    reference = "https://github.com/eooce/python-ws"
  strings:
    $v1 = /\[\s*1\s*:\s*17\s*\]/
    $v2 = /\[\s*17\s*\]/
    $v3 = /\+\s*19\b/
    $t1 = "sha224("
    $t2 = /\[\s*(0\s*)?:\s*56\s*\]/
    $n1 = "open_connection("
    $n2 = "create_connection("
    $n3 = ".connect(("
    $u1 = /struct\.unpack\(\s*["'][!>]H["']/
    $u2 = "int.from_bytes("
  condition:
    filesize < 8MB and not is_elf and any of ($n*) and any of ($u*) and (all of ($v*) or all of ($t*))
}

rule net_script_anytls {
  meta:
    category = "proxy"
    reason = "Proxy server in JavaScript (AnyTLS protocol)"
    level = "certain"
    scope = "source,package"
    reference = "https://github.com/eooce/serverless-anytls"
  strings:
    $a = /cmd_?waste/ nocase
    $b = /cmd_?syn\b/ nocase
    $c = /cmd_?psh\b/ nocase
    $d = /cmd_?update_?padding/ nocase
    $e = "createServer"
  condition:
    filesize < 3MB and not is_elf and $e and all of ($a,$b,$c,$d)
}

rule net_script_socks5_server {
  meta:
    category = "proxy"
    reason = "SOCKS5 proxy server written by hand"
    level = "certain"
    scope = "source"
    reference = "https://www.rfc-editor.org/rfc/rfc1928"
  strings:
    $r1 = /0x0?5\s*,\s*0x0?0\s*,\s*0x0?0\s*,\s*0x0?1\b/
    $r2 = "[5, 0, 0, 1"
    $r4 = "[5,0,0,1"
    $r3 = "\\x05\\x00\\x00\\x01"
    $l1 = "createServer("
    $l2 = "start_server("
    $l3 = ".listen("
    $l4 = "ThreadingTCPServer"
    $l5 = "net.Listen("
    $c1 = /net\.(connect|createConnection|Socket)\(/
    $c2 = "open_connection("
    $c3 = "create_connection("
    $c4 = ".connect(("
    $c5 = "net.Dial"
    $c6 = "createConnection("
    $t1 = /\.pipe\(|pipeline\(/
    $t2 = ".recv("
    $t3 = ".read("
    $t4 = "io.Copy"
  condition:
    filesize < 5MB and not is_elf and any of ($r*) and any of ($l*) and any of ($c*) and any of ($t*)
}

rule net_script_httpconnect_server {
  meta:
    category = "proxy"
    reason = "HTTP proxy server written by hand (CONNECT)"
    level = "certain"
    scope = "source"
    reference = "https://www.rfc-editor.org/rfc/rfc9110#CONNECT"
  strings:
    $r1 = /HTTP\/1\.[01] 200 Connection [Ee]stablished/
    $r2 = /HTTP\/1\.[01] 200 (OK)?(\\r\\n){2}/
    $h1 = /\.on\(\s*["'`]connect["'`]\s*,\s*(async\s*)?(function\s*[a-zA-Z_]{0,30}\s*)?\(\s*[a-zA-Z_$]{1,30}\s*,\s*[a-zA-Z_$]{1,30}\s*,\s*[a-zA-Z_$]{1,30}\s*\)/
    $h2 = /(==|===|startswith\(|startsWith\(|case)\s*b?["'`]CONNECT/
    $l1 = "createServer("
    $l2 = "start_server("
    $l3 = "ThreadingTCPServer"
    $l4 = "HTTPServer("
    $l5 = /\.listen\(\s*[0-9a-zA-Z_]{0,30}\s*\)/
    $c1 = /net\.(connect|createConnection|Socket)\(/
    $c2 = "open_connection("
    $c3 = "create_connection("
    $c4 = ".connect(("
    $c5 = "createConnection("
  condition:
    filesize < 5MB and not is_elf and any of ($l*) and any of ($c*) and (($r1 and $h1) or (filesize < 300KB and any of ($r*) and any of ($h*)))
}

rule net_pkg_proxyserver {
  meta:
    category = "proxy"
    reason = "Proxy server package"
    level = "strong"
    scope = "package"
    reference = "https://www.npmjs.com/package/proxy-chain"
  strings:
    $m1 = /"name"\s*:\s*"(proxy-chain|socksv5|simple-socks|socks5-server|node-socks-server|hoxy|http-mitm-proxy|anyproxy|mproxy|transparent-proxy|node-shadowsocks|shadowsocks|shadowsocks-js|@pondwader\/socks5-server|proxy)"/
    $m2 = /\nName: (proxy\.py|pproxy|shadowsocks|shadowproxy|mitmproxy|asyncio-socks-server|pysocks5|proxybroker2?|mtprotoproxy)\r?\n/ nocase
    $r1 = /HTTP\/1\.[01] 200 Connection [Ee]stablished/
    $r2 = /0x0?5\s*,\s*0x0?0\s*,\s*0x0?0\s*,\s*0x0?1\b/
    $l1 = "createServer("
    $l2 = "start_server("
    $c1 = /\bnet\.(connect|createConnection)\(/
    $c2 = "open_connection("
    $c3 = "createConnection("
    $t = "```"
  condition:
    not is_elf and filesize < 3MB and ((filesize < 400KB and ($m1 or $m2)) or (any of ($r*) and any of ($l*) and any of ($c*) and not $t))
}

rule net_pkg_tunnelclient {
  meta:
    category = "tunnel"
    reason = "Tunnel package (localtunnel, ngrok, cloudflared, tunnelmole, wstunnel)"
    level = "strong"
    scope = "source,package"
    reference = "https://www.npmjs.com/package/localtunnel"
  strings:
    $m1 = /"name"\s*:\s*"(localtunnel|ngrok|@ngrok\/ngrok|cloudflared|untun|node-cloudflared-tunnel|tunnelmole|wstunnel|chisel-tunnel|@expo\/ngrok)"/
    $m2 = /\nName: (pyngrok|ngrok|pycloudflared|flask-cloudflared|flask-ngrok|sshuttle)\r?\n/ nocase
    $c1 = "cloudflare/cloudflared/releases"
    $c2 = /spawn|exec|subprocess|os\.system|chmod/
    $c3 = /["'\s](tunnel["',\s]+--url|tunnel["',\s]+(--[a-z\-]+["',\s]+){1,4}run)/
    $s1 = /ssh\s[^\n]{0,80}-R\s?[^\n]{0,60}(serveo\.net|localhost\.run|pinggy\.io|a\.pinggy|nokey@)/
  condition:
    not is_elf and filesize < 3MB and ((filesize < 100KB and ($m1 or $m2)) or ($c1 and $c2) or ($c3 and $c2) or $s1)
}

rule net_kit_argo {
  meta:
    category = "proxy"
    reason = "Ready made proxy script (Argo / Nezha / sing-box kit)"
    level = "certain"
    scope = "source,package"
    reference = "https://github.com/eooce/nodejs-argo"
  strings:
    $a1 = "ARGO_DOMAIN"
    $a2 = "ARGO_AUTH"
    $a3 = "ARGO_PORT"
    $a4 = "NEZHA_SERVER"
    $a5 = "NEZHA_KEY"
    $a6 = "NEZHA_PORT"
    $a7 = "CFIP"
    $a8 = "CFPORT"
    $a9 = "trycloudflare.com"
    $a10 = "--edge-ip-version auto"
    $a11 = "ssss.nyc.mn"
    $a12 = "oooen.com"
    $a13 = "/api/delete-nodes"
    $a14 = "/api/add-subscriptions"
    $a15 = "oooo.serv00.net/add-url"
    $a16 = "HY2_PORT"
    $a17 = "REALITY_PORT"
    $a18 = "TUIC_PORT"
    $a19 = "WSPATH"
    $l1 = /(vless|vmess|trojan|hysteria2|tuic|ss):\/\/["'`]?\s*(\$|\{|\+|%s|"\s*\+)/
    $l2 = "argotunnel.com"
    $l3 = "xtls-rprx-vision"
    $l4 = "NZ_CLIENT_SECRET"
  condition:
    not is_elf and filesize < 5MB and (5 of ($a*) or (3 of ($a*) and any of ($l*)))
}

rule net_kit_oneclick {
  meta:
    category = "proxy"
    reason = "One-click proxy installer (sing-box / Xray)"
    level = "certain"
    scope = "source"
    reference = "https://github.com/yonggekkk/argosbx"
  strings:
    $d1 = /(XTLS\/Xray-core|v2fly\/v2ray-core|SagerNet\/sing-box|apernet\/hysteria|MetaCubeX\/mihomo|EAimTY\/tuic|juicity\/juicity|p4gefau1t\/trojan-go|klzgrad\/naiveproxy|shadowsocks\/shadowsocks-rust|go-gost\/gost)\/releases/
    $x1 = /chmod\s*\(|chmod \+?[x0-7]|chmodSync|os\.chmod/
    $x2 = /spawn\(|exec\(|execSync|subprocess|nohup|systemctl|os\.system/
    $c1 = /["'\\]inbounds/
    $c2 = /["'\\]outbounds/
    $c3 = /vless|vmess|hysteria2|trojan|tuic|shadowsocks/
  condition:
    not is_elf and filesize < 3MB and $x1 and $x2 and $c3 and ($d1 or all of ($c1,$c2))
}

rule net_kit_config {
  meta:
    category = "proxy"
    reason = "Configuration of a proxy core"
    level = "strong"
    scope = "source"
    reference = "https://github.com/XTLS/Xray-examples"
  strings:
    $i = /["']?inbounds["']?\s*:\s*\[/
    $o = /["']?outbounds["']?\s*:\s*\[/
    $p1 = /["']?protocol["']?\s*:\s*["'](vless|vmess|trojan|shadowsocks|socks|dokodemo-door|freedom)["']/
    $p2 = /["']?type["']?\s*:\s*["'](vless|vmess|trojan|shadowsocks|hysteria2?|tuic|naive|anytls|mixed|socks|shadowtls)["']/
    $k1 = "streamSettings"
    $k2 = "decryption"
    $k3 = /["']?listen_port["']?\s*:/
    $y1 = /\nproxy-groups:/
    $y2 = /\nproxies:/
    $y3 = /\n(mixed-port|redir-port|socks-port|external-controller):/
  condition:
    not is_elf and filesize < 5MB and (($i and $o and ($p1 or $p2) and any of ($k*)) or ($y1 and $y2 and $y3))
}

rule net_kit_sharelinks {
  meta:
    category = "proxy"
    reason = "Creates proxy share links (vless://, vmess://, trojan://)"
    level = "hint"
    scope = "source"
  strings:
    $l1 = /(vless|trojan|hysteria2|tuic):\/\/(\$\{|\{|%s|["'`]\s*\+)/
    $l2 = /vmess:\/\/(\$\{|\{|%s|["'`]\s*\+)/
  condition:
    not is_elf and filesize < 3MB and any of them
}

rule net_kit_hiddendownload {
  meta:
    category = "proxy"
    reason = "Script downloads a program under a random name and runs it in the background"
    level = "strong"
    scope = "source"
    reference = "https://github.com/eooce/nodejs-argo"
  strings:
    $c = /chmod(Sync)?\(\s*[^,\n]{1,60},\s*(0o?)?7[0-7]{2}|chmod (\+x|7[0-7]{2}) /
    $n = /nohup [^\n]{1,120}>\s?\/dev\/null 2>&1 &/
    $r = /abcdefghijklmnopqrstuvwxyz/
    $r2 = "Math.random()"
    $r3 = "random.choice"
    $r4 = "/dev/urandom"
    $d1 = "createWriteStream("
    $d2 = "iter_content("
    $d3 = /curl -[a-zA-Z]{1,6}o? |wget /
  condition:
    not is_elf and filesize < 3MB and $c and $n and any of ($r*) and any of ($d*)
}

rule net_kit_vpnconfig {
  meta:
    category = "vpn"
    reason = "VPN configuration (WireGuard or OpenVPN)"
    level = "strong"
    scope = "source"
    reference = "https://www.wireguard.com"
  strings:
    $a1 = /(^|\n)\[Interface\]\s/
    $a2 = /\nPrivateKey\s*=\s*[A-Za-z0-9+\/]{43}=/
    $a3 = /\n\[Peer\]\s/
    $a4 = /\n(AllowedIPs|Endpoint)\s*=/
    $b1 = "-----BEGIN OpenVPN Static key V1-----"
    $b2 = /\n(dev tun|proto udp|tls-auth|tls-crypt|remote-cert-tls server)/
  condition:
    not is_elf and filesize < 200KB and (all of ($a*) or ($b1 and #b2 > 1))
}

rule net_kit_tunnelconfig {
  meta:
    category = "tunnel"
    reason = "Tunnel configuration (frp, cloudflared, ngrok)"
    level = "strong"
    scope = "source"
    reference = "https://github.com/fatedier/frp"
  strings:
    $a1 = /(^|\n)\s*(serverAddr|server_addr)\s*=/
    $a2 = /\n\s*(serverPort|server_port)\s*=/
    $a3 = /\n\s*(remotePort|remote_port|customDomains|custom_domains)\s*=/
    $b1 = /\n?credentials-file:\s/
    $b2 = /\ningress:\s/
    $b3 = /(^|\n)tunnel:\s/
    $c1 = /(^|\n)\s*authtoken:\s/
    $c2 = /\n(tunnels|endpoints):\s/
  condition:
    not is_elf and filesize < 200KB and (all of ($a*) or all of ($b*) or all of ($c*))
}

rule net_mem_proxyscript {
  meta:
    category = "proxy"
    reason = "Proxy script or proxy configuration in a running program"
    level = "strong"
    scope = "memory"
  strings:
    $v1 = /slice\(\s?17\s?,\s?18\s?\)/ ascii wide
    $v2 = "createWebSocketStream(" ascii wide
    $v3 = /substr\(\s?i\s?\*\s?2\s?,\s?2\s?\),\s?16\)/ ascii wide
    $c1 = /"inbounds":\s?\[\s?\{/ ascii wide
    $c2 = /"outbounds":\s?\[\s?\{/ ascii wide
    $c3 = /"(streamSettings|wsSettings|realitySettings|listen_port|decryption)":/ ascii wide
    $e1 = "ARGO_AUTH" ascii wide
    $e2 = "NEZHA_SERVER" ascii wide
    $e3 = "--edge-ip-version auto" ascii wide
    $e4 = "SUB_PATH" ascii wide
    $e5 = "CFIP" ascii wide
  condition:
    (all of ($v*) and (all of ($c*) or 3 of ($e*))) or (all of ($c*) and 4 of ($e*))
}

rule net_ddos_nodeflood {
  meta:
    category = "ddos"
    reason = "Attack script (HTTP flood through proxies, Node.js)"
    level = "certain"
    scope = "source,package"
    reference = "https://github.com/slobbered/Layer7-DDos-Methods"
  strings:
    $f1 = "cluster.fork("
    $f2 = /process\.argv\[\s*[4-9]\s*\]/
    $f3 = /defaultMaxListeners\s*=\s*0|setMaxListeners\(\s*0\s*\)/
    $f4 = /readFileSync\([^)\n]{0,60}(prox|argv\[)|prox[a-z]{0,8}\s*=\s*[^\n]{0,20}readFileSync\(/ nocase
    $f5 = /["'`]CONNECT /
    $f6 = /:authority|http2\.connect\(|createConnection:/
    $f7 = /ciphers|sigalgs|ecdhCurve/
    $f8 = /on\(\s*["'](uncaughtException|unhandledRejection)["']\s*,\s*(function\s*\([a-z, ]{0,20}\)|\(?[a-z, ]{0,20}\)?\s*=>)\s*\{\s*\}/
    $f9 = /user-?agents?/ nocase
    $f10 = /cloudscraper|cf_clearance|cf-bypass|uambypass/ nocase
    $f11 = /(attack|flood)(ing)? (started|sent|launched|start)/ nocase
    $f12 = /setInterval\(\s*[A-Za-z_$]{0,20}(flood|attack|runFlooder)/ nocase
    $f13 = /usage[^\n]{0,60}(target|url|host)[^\n]{0,30}(time|duration)/ nocase
    $f14 = /process\.argv\[\s*[23]\s*\]/
    $f15 = "GREASE:X25519"
    $f16 = "SSL_OP_NO_TICKET"
  condition:
    not is_elf and filesize < 3MB and ($f2 or $f14) and ($f4 or $f5 or $f10 or $f11 or $f12) and 7 of them
}

rule net_ddos_nodeflood_suspect {
  meta:
    category = "ddos"
    reason = "Script that looks like an HTTP flood tool"
    level = "strong"
    scope = "source,package"
  strings:
    $f1 = "cluster.fork("
    $f2 = /process\.argv\[\s*[4-9]\s*\]/
    $f3 = /defaultMaxListeners\s*=\s*0|setMaxListeners\(\s*0\s*\)/
    $f4 = /readFileSync\([^)\n]{0,60}(prox|argv\[)|prox[a-z]{0,8}\s*=\s*[^\n]{0,20}readFileSync\(/ nocase
    $f5 = /["'`]CONNECT /
    $f6 = /cloudscraper|cf_clearance|cf-bypass|uambypass/ nocase
    $f7 = /BYPASS_PACKET_SEND|REQ_PACKET_SENDED|runFlooder|TLS_FLOOD|HTTP-?DDOS|\bflooder\b/ nocase
    $f8 = /["'](random-useragent|user-agents|random-referer|fake-useragent)["']/
  condition:
    not is_elf and filesize < 3MB and 4 of them
}

rule net_ddos_pythonflood {
  meta:
    category = "ddos"
    reason = "Attack script (packet flood, Python)"
    level = "certain"
    scope = "source,package"
    reference = "https://github.com/palahsu/DDoS-Ripper"
  strings:
    $r1 = /(random\._?urandom|os\.urandom|randbytes)\(\s*(10[0-9]{2}|1[1-9][0-9]{2}|[2-9][0-9]{3}|[1-9][0-9]{4})\s*\)/
    $r2 = "random._urandom("
    $s1 = /SOCK_DGRAM|SOCK_RAW/
    $s2 = /\.sendto\(/
    $l1 = /while (True|1|time)/
    $t1 = /threads?|port|packets? sent|sent/ nocase
  condition:
    not is_elf and filesize < 2MB and any of ($r*) and $s1 and $s2 and $l1 and $t1
}

rule net_ddos_toolkit {
  meta:
    category = "ddos"
    reason = "Attack toolkit (MHDDoS, KARMA, GoldenEye, HULK, Slowloris)"
    level = "certain"
    scope = "source,package"
    reference = "https://github.com/MatrixTM/MHDDoS"
  strings:
    $a1 = "LAYER7_METHODS"
    $a2 = "LAYER4_METHODS"
    $b1 = /X-a["':]/
    $b2 = /keep-?alive headers/ nocase
    $b3 = /slowloris/ nocase
    $c1 = "buildblock("
    $c2 = /httpcall\(|HTTPThread/
    $c3 = "HULK Attack"
    $c4 = "GoldenEye"
    $c5 = "JOIN_TIMEOUT"
    $d1 = /def (attack|launch|run)[A-Za-z_]*(cfb|pxcfb|cfreq|cfsoc|pxsky|sky|stellar|raw|http2|spoof)\b/ nocase
    $g1 = /def [a-z0-9_]{0,12}(udp|syn|http2?|tcp|icmp|xmlrpc|websocket|minecraft)_?flood/
    $g2 = /SOCK_DGRAM|SOCK_RAW|scapy|slowloris/
    $e1 = "dgeneric_it("
    $e3 = /my_bots\(|bot_hammering|bot_rippering/
  condition:
    not is_elf and filesize < 3MB and (all of ($a*) or ($b1 and $b2) or ($b1 and $b3 and $b2) or ($c1 and any of ($c2,$c3,$c4,$c5)) or ($c4 and $c5) or #d1 > 4 or ($e1 and $e3) or (#g1 > 3 and $g2))
}

rule net_ddos_methodlist {
  meta:
    category = "ddos"
    reason = "List of attack methods or an attack panel"
    level = "strong"
    scope = "source,package"
  strings:
    $m1 = /["'`](CF-?BYPASS|CFBUAM|UAM-?BYPASS|CFB|TLS-?BYPASS|HTTP-?BYPASS|HTTPS?-?SPOOF|HTTP-?RAW|HTTPS?-?FLOOD|HTTP-?RAPID|RAPID-?RESET|HTTP-?STORM|TLS-?FLOOD|TLS-?VIP|BROWSER-?BYPASS)["'`]/ nocase
    $m2 = /["'`](OVH-?(UDP|TCP|BYPASS)?|UDP-?(FLOOD|BYPASS|PPS)|TCP-?(FLOOD|BYPASS|AMP)|SYN-?FLOOD|CLDAP|CHARGEN|MEMCACHED?|DNS-?AMP|NTP-?AMP|STDHEX|HOME-?HOLDER|FIVEM-?KILL|KILLALL)["'`]/ nocase
    $p1 = /\/api\/attack\b/
    $p2 = /attack_id|maxAttacks|max_concurrents?|concurrents/
    $p3 = /(target|host)[^\n]{0,60}(time|duration)[^\n]{0,60}method/ nocase
  condition:
    not is_elf and filesize < 3MB and ((#m1 > 2 and #m2 > 1) or #m1 > 5 or ($p1 and $p2 and $p3))
}

rule net_ddos_binary {
  meta:
    category = "ddos"
    reason = "Attack program (packet or HTTP flood)"
    level = "certain"
    scope = "binary"
    reference = "https://github.com/antirez/hping"
  strings:
    $a1 = "%s/.hpingrc"
    $a2 = "hping statistic ---"
    $b1 = "slow body a.k.a R-U-Dead-Yet"
    $b2 = "slow headers a.k.a. Slowloris"
    $c1 = "StresserUS"
    $d1 = "attack_udp_generic"
    $d2 = "attack_tcp_syn"
    $d3 = "attack_method_udp"
    $d4 = "/bin/busybox"
    $e1 = "main.httpFlood"
    $e2 = "main.udpFlood"
    $e3 = "main.tcpFlood"
    $e4 = "main.synFlood"
    $f1 = "main.startRapidReset"
  condition:
    is_elf and (all of ($a*) or all of ($b*) or #c1 > 1 or ($d4 and any of ($d1,$d2,$d3)) or 2 of ($e*) or ($f1 and any of ($e*)))
}

rule net_scan_binary {
  meta:
    category = "scanner"
    reason = "Network scanner or password guessing program (masscan, zmap, nmap, hydra, medusa, ncrack)"
    level = "certain"
    scope = "binary"
    reference = "https://github.com/robertdavidgraham/masscan"
  strings:
    $a1 = "https://github.com/robertdavidgraham/masscan"
    $a2 = "masscan --nmap"
    $a3 = "doesn't know how to format packets for this interface"
    $b1 = "--list-probe-modules"
    $b2 = "--cooldown-time=secs"
    $b3 = "zmap.conf"
    $c1 = "# Nmap done at %s"
    $c2 = "NSE_DESTRUCTOR"
    $c3 = "Specify custom Nmap data file location"
    $d1 = "hydra -P pass.txt"
    $d2 = "http-proxy-urlenum"
    $d3 = "hydra.restore"
    $e1 = "MEDUSA_MODULE_NAME"
    $e2 = "# Medusa has finished"
    $f1 = "# Ncrack done at"
    $f2 = "Specify custom Ncrack data file location"
  condition:
    is_elf and (2 of ($a*) or 2 of ($b*) or 2 of ($c*) or 2 of ($d*) or all of ($e*) or all of ($f*))
}

rule net_scan_script {
  meta:
    category = "scanner"
    reason = "Script that scans networks or guesses passwords"
    level = "strong"
    scope = "source,package"
  strings:
    $m1 = /masscan\s[^\n]{0,80}(-p\s?[0-9]|--rate)/
    $m2 = /zmap\s[^\n]{0,40}-p\s?[0-9]{2,5}/
    $x1 = /spawn|exec|subprocess|os\.system|#!\/bin/
    $b1 = "AuthenticationException"
    $b2 = "SSHClient("
    $b3 = /for\s+[a-z_]{1,20}\s+in\s+(passwords|passlist|wordlist|combos?)/
    $n1 = /"name"\s*:\s*"evilscan"/
  condition:
    not is_elf and filesize < 2MB and ((any of ($m*) and $x1) or all of ($b*) or ($n1 and filesize < 50KB))
}

rule net_remote_binary {
  meta:
    category = "remote"
    reason = "Remote terminal or remote desktop server (ttyd, tmate, VNC)"
    level = "certain"
    scope = "binary"
    reference = "https://github.com/tsl0922/ttyd"
  strings:
    $a1 = "ttyd is a tool for sharing terminal over the web"
    $a2 = "ttyd/%s (libwebsockets/%s)"
    $b1 = "TMATE_IN_EXEC_CMD"
    $b2 = "tmate.io"
    $b3 = "tmate-server-host"
    $b4 = "TMATE_OUT_SYNC_LAYOUT"
    $c1 = "x11vnc_xdisplay"
    $c2 = "XserverDesktop.cc"
    $c3 = "Copyright (C) 1999-2021 TigerVNC Team"
    $c4 = "XDM-AUTHORIZATION-1"
    $c5 = "-rfbauth passwd-file"
    $c6 = "KasmVNC"
  condition:
    is_elf and (all of ($a*) or 2 of ($b*) or 2 of ($c*) or #c1 > 5)
}

rule net_remote_sshserver {
  meta:
    category = "remote"
    reason = "SSH server program (Dropbear, OpenSSH)"
    level = "strong"
    scope = "binary"
    reference = "https://matt.ucc.asn.au/dropbear/dropbear.html"
  strings:
    $a1 = "/etc/dropbear/dropbear_rsa_host_key"
    $a2 = "/etc/dropbear/dropbear_ed25519_host_key"
    $b1 = "sshd: no hostkeys available -- exiting."
    $b2 = "PermitRootLogin"
    $b3 = "AuthorizedKeysCommandUser"
  condition:
    is_elf and (all of ($a*) or all of ($b*))
}

rule net_remote_reverseshell {
  meta:
    category = "remote"
    reason = "Reverse shell"
    level = "certain"
    scope = "source,package"
    reference = "https://attack.mitre.org/techniques/T1059/"
  strings:
    $p1 = /os\.dup2\(\s*[a-z_]{1,20}\.fileno\(\)\s*,\s*[012]\s*\)/
    $p2 = "SOCK_STREAM"
    $p3 = /["'](\/bin\/(ba|z|da)?sh|sh|bash)["']/
    $n1 = /(net|tls)\.(Socket|connect|createConnection)\(/
    $n2 = /spawn\(\s*["'`](\/bin\/(ba|z)?sh|bash|sh|cmd\.exe)["'`]/
    $n3 = /\.pipe\(\s*[a-zA-Z_$]{1,20}\.stdin\s*\)/
    $n4 = /\.stdout\.pipe\(\s*[a-zA-Z_$]{1,20}\s*\)/
  condition:
    not is_elf and filesize < 2MB and ((#p1 > 1 and $p2 and $p3) or all of ($n*))
}

rule net_remote_shellcommand {
  meta:
    category = "remote"
    reason = "Command that opens a remote shell"
    level = "strong"
    scope = "source"
    reference = "https://attack.mitre.org/techniques/T1059/004/"
  strings:
    $a = /(ba)?sh\s+-i\s*[0-9]?[>&]{1,2}\s*\/dev\/tcp\//
    $b = /mkfifo\s[^\n]{1,60}\|\s?\/bin\/(ba)?sh\s+-i/
    $c = /curl\s[^\n|]{0,40}sshx\.io\/get/
    $d = /\n(client_secret|server):\s[^\n]{4,80}/
    $d2 = /\ndisable_command_execute:\s/
    $f1 = "NZ_CLIENT_SECRET"
    $f2 = "NZ_SERVER"
    $f3 = "nezha"
    $e = /\bttyd\s+(-[a-zA-Z]\s+\S+\s+){0,5}(-W\s+)?(ba)?sh\b/
  condition:
    not is_elf and filesize < 1MB and ($a or $b or $c or (#d > 1 and $d2) or $e or all of ($f*))
}

rule net_remote_webterminal {
  meta:
    category = "remote"
    reason = "Web terminal (node-pty with a web server)"
    level = "strong"
    scope = "source"
    reference = "https://github.com/microsoft/node-pty"
  strings:
    $a = /(require\(|from\s)["'`](node-pty|@lydell\/node-pty|@homebridge\/node-pty-prebuilt-multiarch)["'`]/
    $b = /WebSocket|socket\.io|\.listen\(/
    $c = /pty\.spawn\(|\.spawn\(/
    $d = ".onData("
  condition:
    not is_elf and filesize < 2MB and $a and $b and $c and $d
}

rule net_vps_proot {
  meta:
    category = "vps"
    reason = "VPS emulation program (PRoot)"
    level = "strong"
    scope = "binary"
    reference = "https://github.com/proot-me/proot"
  strings:
    $a = "fake_id0"
    $b = "kompat"
    $c = "PROOT_NO_SECCOMP"
    $d = "PROOT_TMP_DIR"
    $e = "proot error: "
    $f = "proot info: "
    $g = "PROOT_LOADER"
  condition:
    is_elf and 3 of them
}

rule net_vps_script {
  meta:
    category = "vps"
    reason = "VPS emulation script (freeroot, PRoot, udocker)"
    level = "strong"
    scope = "source"
    reference = "https://github.com/foxytouxxx/freeroot"
  strings:
    $a1 = /proot(-\$?\{?[A-Za-z_0-9]{1,12}\}?)?["'\s\\][^\n]{0,20}/
    $a2 = "--rootfs="
    $a3 = /-0 -w ["']?\/root/
    $a4 = /-b \/(dev|sys|proc)\b/
    $a6 = "PROOT_TMP_DIR"
    $a5 = "--kill-on-exit"
    $b1 = /ubuntu-base-[0-9$]|alpine-minirootfs|debian-rootfs|images\.linuxcontainers\.org|proot-distro/
    $c1 = "udocker"
    $c2 = /udocker[^\n]{0,60}(pull|run|create)\s/
  condition:
    not is_elf and filesize < 3MB and (($a1 and 2 of ($a2,$a3,$a4,$a5)) or ($a1 and $b1 and any of ($a2,$a3,$a4,$a5)) or ($a1 and $a6) or all of ($c*))
}

rule net_packed_upx {
  meta:
    category = "evasion"
    reason = "Program packed with UPX, its contents are hidden"
    level = "strong"
    scope = "binary"
    reference = "https://github.com/upx/upx"
  strings:
    $a = "UPX!"
    $b = "$Info: This file is packed with the UPX"
  condition:
    is_elf and ($b or $a in (0..2048) or $a in (filesize-512..filesize))
}

rule net_packed_unknown {
  meta:
    category = "evasion"
    reason = "Program is packed or encrypted (no sections, random contents)"
    level = "strong"
    scope = "binary"
  strings:
    $a = "UPX!"
  condition:
    is_elf and filesize > 300KB and uint8(4) == 2 and uint16(60) == 0 and not $a in (0..2048) and not $a in (filesize-512..filesize) and math.entropy(filesize \ 2, 131072) > 7.8
}
