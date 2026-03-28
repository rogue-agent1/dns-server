#!/usr/bin/env python3
"""dns_server - Minimal DNS server with hosts file."""
import argparse, socket, struct, sys

def parse_hosts(path):
    hosts = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"): continue
            parts = line.split()
            ip = parts[0]
            for name in parts[1:]: hosts[name.lower()] = ip
    return hosts

def build_response(query, hosts):
    if len(query) < 12: return None
    txid = query[:2]
    flags = b"\x81\x80"
    qdcount = struct.unpack("!H", query[4:6])[0]
    pos = 12; labels = []
    while pos < len(query):
        l = query[pos]; pos += 1
        if l == 0: break
        labels.append(query[pos:pos+l].decode()); pos += l
    name = ".".join(labels).lower()
    qtype = struct.unpack("!H", query[pos:pos+2])[0]
    pos += 4  # qtype + qclass
    ip = hosts.get(name)
    if ip and qtype == 1:
        resp = txid + flags + struct.pack("!HHH", qdcount, 1, 0) + struct.pack("!H", 0)
        resp += query[12:pos]
        resp += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4)
        resp += socket.inet_aton(ip)
        print(f"  {name} -> {ip}")
        return resp
    else:
        resp = txid + b"\x81\x83" + struct.pack("!HHHH", qdcount, 0, 0, 0)
        resp += query[12:pos]
        print(f"  {name} -> NXDOMAIN")
        return resp

def main():
    p = argparse.ArgumentParser(description="Mini DNS server")
    p.add_argument("-f","--hosts", default="/etc/hosts")
    p.add_argument("-p","--port", type=int, default=5353)
    a = p.parse_args()
    hosts = parse_hosts(a.hosts)
    print(f"DNS on :{a.port} ({len(hosts)} entries)")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", a.port))
    while True:
        data, addr = sock.recvfrom(512)
        resp = build_response(data, hosts)
        if resp: sock.sendto(resp, addr)

if __name__ == "__main__": main()
