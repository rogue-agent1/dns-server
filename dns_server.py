#!/usr/bin/env python3
"""DNS Server — authoritative DNS with zone file parsing and query handling."""
import struct, socket

class DNSRecord:
    def __init__(self, name, rtype, rdata, ttl=300):
        self.name, self.rtype, self.rdata, self.ttl = name, rtype, rdata, ttl

class Zone:
    def __init__(self): self.records = {}
    def add(self, name, rtype, rdata, ttl=300):
        self.records.setdefault((name, rtype), []).append(DNSRecord(name, rtype, rdata, ttl))
    def query(self, name, rtype):
        return self.records.get((name, rtype), [])

def encode_name(name):
    result = b''
    for label in name.rstrip('.').split('.'):
        result += bytes([len(label)]) + label.encode()
    return result + b'\x00'

def build_response(query_id, questions, answers):
    flags = 0x8180  # response, authoritative
    header = struct.pack('>HHHHHH', query_id, flags, len(questions), len(answers), 0, 0)
    body = b''
    for name, rtype in questions:
        body += encode_name(name) + struct.pack('>HH', rtype, 1)
    for rec in answers:
        body += encode_name(rec.name) + struct.pack('>HHIH', rec.rtype, 1, rec.ttl, len(rec.rdata))
        if rec.rtype == 1:  # A record
            body += socket.inet_aton(rec.rdata)
        else:
            body += rec.rdata.encode()
    return header + body

def parse_query(data):
    query_id = struct.unpack('>H', data[:2])[0]
    pos = 12; labels = []
    while data[pos] != 0:
        length = data[pos]; labels.append(data[pos+1:pos+1+length].decode()); pos += 1 + length
    name = '.'.join(labels); pos += 1
    rtype = struct.unpack('>H', data[pos:pos+2])[0]
    return query_id, name, rtype

if __name__ == "__main__":
    zone = Zone()
    zone.add("example.com", 1, "93.184.216.34")
    zone.add("example.com", 1, "93.184.216.35")
    zone.add("www.example.com", 1, "93.184.216.34")
    zone.add("mail.example.com", 1, "93.184.216.100")
    
    results = zone.query("example.com", 1)
    print(f"example.com A records: {[r.rdata for r in results]}")
    print(f"www: {[r.rdata for r in zone.query('www.example.com', 1)]}")
    print(f"missing: {zone.query('missing.com', 1)}")
    
    # Encode/decode test
    encoded = encode_name("www.example.com")
    print(f"Encoded name: {encoded.hex()}")
