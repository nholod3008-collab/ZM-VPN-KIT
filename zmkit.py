"""Generate an isolated IPv4 WireGuard or AmneziaWG 3.1 server and individual client profiles."""
import argparse
import base64
import ipaddress
import json
import os
from pathlib import Path
import re
import socket

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding, PrivateFormat, PublicFormat, NoEncryption,
)

NETWORK = "10.207.63"
DIRECT = ("ru", "su", "xn--p1ai", "vk.com", "yandex.com", "ok.ru")
IMAGE = """FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends wireguard-tools iproute2 iptables && rm -rf /var/lib/apt/lists/*
COPY start.sh /start.sh
ENTRYPOINT ["/bin/sh", "/start.sh"]
"""
START = """set -eu
ip link add zm0 type wireguard
wg setconf zm0 /keys/server.conf
"""
COMMON = """ip address add 10.207.63.1/24 dev zm0
ip link set zm0 mtu 1380 up
iptables -P FORWARD DROP
iptables -A FORWARD -i eth0 -o zm0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
for net in 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 198.18.0.0/15 224.0.0.0/3; do
    iptables -A FORWARD -i zm0 -d "$net" -j DROP
done
iptables -A INPUT -i zm0 -j DROP
iptables -A FORWARD -i zm0 -o eth0 -s 10.207.63.0/24 -j ACCEPT
iptables -t nat -A POSTROUTING -o eth0 -s 10.207.63.0/24 -j MASQUERADE
"""


AWG = "amneziawg-3.1"
WG = "wireguard"
AWG_IMAGE = """FROM golang:1.25-bookworm AS builder
WORKDIR /src
RUN git init && git remote add origin https://github.com/amnezia-vpn/amneziawg-go.git && \
    git fetch --depth 1 origin 1015ffbe5c7c17b1911521bdd9c8f63b8bfc5c11 && git checkout --detach FETCH_HEAD && \
    CGO_ENABLED=0 go build -mod=readonly -o /amneziawg-go .
WORKDIR /tools
RUN git init && git remote add origin https://github.com/amnezia-vpn/amneziawg-tools.git && \
    git fetch --depth 1 origin ee0f0a9aa34ff0a0da4b3433b9512781cfe02843 && git checkout --detach FETCH_HEAD && \
    make -C src wg
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends iproute2 iptables && rm -rf /var/lib/apt/lists/*
COPY --from=builder /amneziawg-go /usr/local/bin/amneziawg-go
COPY --from=builder /tools/src/wg /usr/local/bin/awg
COPY start.sh /start.sh
ENTRYPOINT ["/bin/sh", "/start.sh"]
"""
AWG_START = """set -eu
amneziawg-go -f zm0 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
trap 'exit 0' TERM INT
i=0
until awg show zm0 listen-port >/dev/null 2>&1; do
    kill -0 "$pid"
    i=$((i + 1))
    [ "$i" -lt 100 ] || exit 1
    sleep 0.1
done
awg setconf zm0 /keys/server.conf
"""


def awg_parameters():
    header, _ = keypair()
    return f"""Jc = 4
Jmin = 10
Jmax = 50
S1 = 12
S2 = 12
S3 = 12
S4 = 12
H1 = 1
H2 = 2
H3 = 3
H4 = 4
HeaderProtectionKey = {header}
RandomTrailers = 1
"""


def keypair():
    key = X25519PrivateKey.generate()
    private = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return tuple(base64.b64encode(k).decode("ascii") for k in (private, public))


def validate(host, port, names):
    if not 1024 <= port <= 65535:
        raise ValueError("Invalid UDP port")
    if len(host) > 253 or not re.fullmatch(r"[a-z]{2,63}", host.split(".")[-1]) or "." not in host:
        raise ValueError("Expected DNS name")
    for label in host.split("."):
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label):
            raise ValueError("Invalid DNS label")
    if not 1 <= len(names) <= 253 or len(set(names)) != len(names):
        raise ValueError("Expected 1..253 distinct client names")
    if any(not re.fullmatch("[a-z][a-z0-9_-]{0,29}", n) for n in names):
        raise ValueError("Invalid client name")


def verify_dns(host, expected):
    address = ipaddress.IPv4Address(expected)
    if not address.is_global or address.is_multicast:
        raise ValueError("Expected public IPv4")
    records = {r[4][0] for r in socket.getaddrinfo(host, None, type=socket.SOCK_DGRAM)}
    if records != {str(address)}:
        raise ValueError("DNS mismatch or additional A/AAAA records")


def generate(target, host, port, names, protocol=WG):
    if protocol not in (WG, AWG):
        raise ValueError("Unsupported protocol")
    awg = protocol == AWG
    params = awg_parameters() if awg else ""
    network = "10.207.64" if awg else NETWORK
    tool = "awg" if awg else "wg"
    devices = '    devices: ["/dev/net/tun:/dev/net/tun"]\n' if awg else ""
    validate(host, port, names)
    target = Path(target)
    target.mkdir(mode=0o700)
    def write(path, data):
        with (target / path).open("x", encoding="utf-8") as file:
            os.fchmod(file.fileno(), 0o600)
            file.write(data)
    for folder in ("build", "keys", "clients"):
        (target / folder).mkdir(mode=0o700)
    write("build/Dockerfile", AWG_IMAGE if awg else IMAGE)
    start = (AWG_START if awg else START) + COMMON.replace(NETWORK, network)
    start += 'wait "$pid"\n' if awg else 'exec sleep infinity\n'
    write("build/start.sh", start)
    write("compose.yaml", f"""services:
  vpn:
    build: ./build
{devices}    cap_add: [NET_ADMIN]
    security_opt: ["no-new-privileges:true"]
    ports: ["0.0.0.0:{port}:{port}/udp"]
    sysctls:
      net.ipv4.ip_forward: "1"
    volumes: ["./keys:/keys:ro"]
    restart: unless-stopped
    healthcheck:
      test: ["CMD", "{tool}", "show", "zm0", "listen-port"]
      interval: 30s
      timeout: 5s
      retries: 3
""")
    secret, public = keypair()
    server = f"[Interface]\nPrivateKey = {secret}\nListenPort = {port}\n{params}"
    write("direct.txt", "\n".join(DIRECT) + "\n")
    for index, name in enumerate(names, 2):
        private, peer = keypair()
        ip = f"{network}.{index}"
        server += f"\n[Peer]\n# {name}\nPublicKey = {peer}\nAllowedIPs = {ip}/32\n"
        write(f"clients/{name}.conf", f"""[Interface]
PrivateKey = {private}
Address = {ip}/32
MTU = 1380
{params}
[Peer]
PublicKey = {public}
Endpoint = {host}:{port}
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
""")
        if awg:
            continue
        proxy = {"name": "ZM", "type": "wireguard", "server": host,
                 "port": port, "ip": ip, "private-key": private,
                 "public-key": public, "allowed-ips": ["0.0.0.0/0"],
                 "udp": True, "mtu": 1380}
        rules = [f"DOMAIN-SUFFIX,{d},DIRECT" for d in DIRECT]
        rules += ["GEOIP,RU,DIRECT", "MATCH,ZM"]
        write(f"clients/{name}.yaml", json.dumps({
            "mixed-port": 7890, "allow-lan": False, "mode": "rule",
            "ipv6": False, "proxies": [proxy], "rules": rules
        }, indent=2) + "\n")
    write("keys/server.conf", server)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("host")
    cli.add_argument("expected_ipv4")
    cli.add_argument("names", nargs="+")
    cli.add_argument("--protocol", choices=(WG, AWG), default=WG)
    cli.add_argument("--port", type=int)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    if args.port is None:
        args.port = 51973 if args.protocol == AWG else 51972
    validate(args.host, args.port, args.names)
    verify_dns(args.host, args.expected_ipv4)
    if (args.out.resolve().is_relative_to(Path(__file__).resolve().parent)
            or any((p / ".git").exists() for p in args.out.resolve().parents)):
        cli.error("Use a private directory outside the repository")
    generate(args.out, args.host, args.port, args.names, args.protocol)
    print("Profiles created. No network settings changed.")
