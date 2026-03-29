#!/usr/bin/env python3
"""Minimal DNS server with zone files, caching, and record types."""
import sys, struct, socket

class DNSRecord:
    def __init__(self, name, rtype, value, ttl=300):
        self.name, self.rtype, self.value, self.ttl = name, rtype, value, ttl

class DNSZone:
    def __init__(self, domain): self.domain = domain; self.records = []
    def add(self, name, rtype, value, ttl=300):
        self.records.append(DNSRecord(name, rtype, value, ttl))
    def query(self, name, rtype):
        return [r for r in self.records if r.name == name and r.rtype == rtype]

class DNSCache:
    def __init__(self): self.cache = {}
    def get(self, key): return self.cache.get(key)
    def put(self, key, records): self.cache[key] = records

class DNSServer:
    def __init__(self): self.zones = {}; self.cache = DNSCache()
    def add_zone(self, zone): self.zones[zone.domain] = zone
    def resolve(self, name, rtype="A"):
        cached = self.cache.get((name, rtype))
        if cached: return cached, "cache"
        for domain, zone in self.zones.items():
            if name.endswith(domain) or name == domain:
                results = zone.query(name, rtype)
                if results: self.cache.put((name, rtype), results); return results, "authoritative"
        return [], "nxdomain"
    def encode_name(self, name):
        parts = name.split('.'); encoded = b''
        for p in parts: encoded += bytes([len(p)]) + p.encode()
        return encoded + b'\x00'

def main():
    server = DNSServer()
    zone = DNSZone("example.com")
    zone.add("example.com", "A", "93.184.216.34")
    zone.add("example.com", "AAAA", "2606:2800:220:1:248:1893:25c8:1946")
    zone.add("example.com", "MX", "mail.example.com", 3600)
    zone.add("example.com", "NS", "ns1.example.com")
    zone.add("www.example.com", "A", "93.184.216.34")
    zone.add("www.example.com", "CNAME", "example.com")
    server.add_zone(zone)
    queries = [("example.com","A"),("www.example.com","A"),("example.com","MX"),
               ("example.com","AAAA"),("unknown.com","A"),("example.com","A")]
    for name, rtype in queries:
        results, source = server.resolve(name, rtype)
        if results:
            for r in results: print(f"  {name} {rtype} -> {r.value} (TTL={r.ttl}, {source})")
        else: print(f"  {name} {rtype} -> {source}")

if __name__ == "__main__": main()
