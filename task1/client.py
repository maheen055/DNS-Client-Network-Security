#!/usr/bin/env python3
from __future__ import annotations
"""
Task 1: DNS Client Starter Code

This file provides the basic structure for implementing a DNS client
that can query a DNS server and cache responses.

Allowed libraries: socket, struct, time, random, sys, os, pickle
"""
import socket, struct, time, random, sys, os, pickle

#configuration
SERVER_IP = "10.0.0.2"   #h2 in mininet. We can't use the host names, because they aren't resolvable yet!
DNS_PORT   = 53          #dns port
TIMEOUT_S  = 3.0         #socket timeout

#cache configuration
CACHE_FILE = "/tmp/dns_cache.pkl"
CACHE = {}  #in-memory cache: (name, type, class) -> (ip_str, expiry_epoch)

def encode_qname(name: str) -> bytes:
    """
    Encode a domain name into DNS wire format.
    
    Example: "google.com" -> b'\x06google\x03com\x00'
    Each label is prefixed by its length byte, terminated with \x00
    
    Args:
        name: Domain name to encode (e.g., "google.com")
        
    Returns:
        bytes: Encoded domain name in DNS wire format
    """
    #ensure name ends with '.'
    if not name.endswith('.'):
        name = name + '.'
    
    result = b''
    labels = name.split('.')
    
    for label in labels:
        if label:  #skip empty labels
            #pack length byte + label bytes
            result += bytes([len(label)]) + label.encode('ascii')
    
    #end with null byte
    result += b'\x00'
    return result

def decode_qname(buf: bytes, off: int) -> tuple[str, int]:
    """
    Decode a domain name from DNS wire format, handling compression pointers.
    
    Args:
        buf: DNS packet buffer
        off: Offset where name starts
        
    Returns:
        tuple: (decoded_name_with_dot, new_offset)
    """
    labels = []
    original_off = off
    jumped = False
    max_jumps = 20  #prevent infinite loops
    jumps = 0
    
    while True:
        if off >= len(buf):
            raise ValueError("Buffer overflow while decoding name")
        
        length = buf[off]
        
        #check for compression pointer (top 2 bits set: 0xc0)
        if length >= 0xC0:
            if off + 1 >= len(buf):
                raise ValueError("Incomplete compression pointer")
            
            #extract pointer offset
            pointer = ((length & 0x3F) << 8) | buf[off + 1]
            
            if not jumped:
                original_off = off + 2
                jumped = True
            
            off = pointer
            jumps += 1
            
            if jumps > max_jumps:
                raise ValueError("Too many compression jumps")
            continue
        
        #end of name
        if length == 0:
            if not jumped:
                original_off = off + 1
            break
        
        #regular label
        if off + 1 + length > len(buf):
            raise ValueError("Label extends beyond buffer")
        
        label = buf[off + 1:off + 1 + length].decode('ascii')
        labels.append(label)
        off += 1 + length
    
    #join labels with '.' and ensure it ends with '.'
    name = '.'.join(labels)
    if name:
        name += '.'
    else:
        name = '.'
    
    return (name, original_off)

def build_query(name: str) -> bytes:
    """
    Build a DNS query packet for an A record.
    
    DNS packet structure:
    - Header (12 bytes): TID, FLAGS, QDCOUNT, ANCOUNT, NSCOUNT, ARCOUNT
    - Question: QNAME, QTYPE (1 for A), QCLASS (1 for IN)
    
    Args:
        name: Domain name to query
        
    Returns:
        bytes: Complete DNS query packet
    """
    #TODO: implement dns query packet construction
    #step 1: build the dns header (12 bytes)
    #use struct.pack("!HHHHHH", tid, flags, qdcount, ancount, nscount, arcount)
    #- tid: generate random transaction id with random.randint(0, 0xffff)
    #- flags: 0x0100 for standard recursive query (rd bit set)
    #- qdcount: 1 (we have one question)
    #- ancount, nscount, arcount: all 0 for a query
    
    #step 2: build the question section
    #- encode the domain name using encode_qname()
    #- append qtype (2 bytes, value 1 for a record): struct.pack("!H", 1)
    #- append qclass (2 bytes, value 1 for in): struct.pack("!H", 1)
    
    #step 3: concatenate header + question and return
    
    tid = random.randint(0, 0xffff)

    flags = 0x0100
    qdcount = 1
    ancount = 0
    nscount = 0
    arcount = 0
    
    header = struct.pack(
        "!HHHHHH",
        tid,
        flags,
        qdcount,
        ancount,
        nscount,
        arcount
    )
    
    qname = encode_qname(name)
    qtype = struct.pack("!H", 1)
    qclass = struct.pack("!H", 1)
    
    return header + qname + qtype + qclass

def parse_response_for_a(packet: bytes) -> tuple[str, int]:
    """
    Parse DNS response packet to extract the first A record.
    
    Args:
        packet: DNS response packet
        
    Returns:
        tuple: (ip_address, ttl)
        
    Raises:
        ValueError: If no A record found or packet is malformed
    """
    if len(packet) < 12:
        raise ValueError("Packet too short")
    
    #parse header to get answer count
    tid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", packet[:12])
    
    if ancount == 0:
        raise ValueError("No answers in response")
    
    #skip header
    offset = 12
    
    #skip question section(s)
    for _ in range(qdcount):
        #skip qname
        _, offset = decode_qname(packet, offset)
        #skip qtype and qclass (4 bytes)
        offset += 4
    
    #parse answer section(s) - find first a record
    for _ in range(ancount):
        #parse name
        _, offset = decode_qname(packet, offset)
        
        #parse type, class, ttl, rdlength
        if offset + 10 > len(packet):
            raise ValueError("Truncated answer section")
        
        atype, aclass, ttl, rdlen = struct.unpack("!HHIH", packet[offset:offset+10])
        offset += 10
        
        #check if this is an a record (type=1, class=1)
        if atype == 1 and aclass == 1:
            if rdlen != 4:
                raise ValueError(f"Invalid A record length: {rdlen}")
            if offset + 4 > len(packet):
                raise ValueError("Truncated A record data")
            
            #extract ip address (4 bytes)
            ip_bytes = packet[offset:offset+4]
            ip_str = ".".join(str(b) for b in ip_bytes)
            return (ip_str, ttl)
        else:
            #skip this record's rdata
            offset += rdlen
    
    raise ValueError("No A record found in response")

def load_cache():
    """
    Load cache from persistent storage.
    Remove expired entries during load.
    """
    global CACHE
    if not os.path.exists(CACHE_FILE):
        return
    
    try:
        with open(CACHE_FILE, "rb") as f:
            CACHE = pickle.load(f)
        
        #remove expired entries
        current_time = now()
        expired_keys = [k for k, (ip, expiry) in CACHE.items() if current_time >= expiry]
        for k in expired_keys:
            del CACHE[k]
            
    except Exception as e:
        print(f"[cache] Failed to load cache: {e}", file=sys.stderr)
        CACHE = {}

def save_cache():
    """
    Save current cache to persistent storage.
    """
    try:
        with open(CACHE_FILE, "wb") as f:
            pickle.dump(CACHE, f)
    except Exception as e:
        print(f"[cache] Failed to save cache: {e}", file=sys.stderr)

def now() -> float:
    """Get current timestamp."""
    return time.time()

def cached_lookup(name: str) -> tuple[str, int] | None:
    """
    Check cache for a valid (non-expired) entry.
    
    Args:
        name: Domain name to lookup
        
    Returns:
        tuple: (ip_address, seconds_remaining) if found and valid
        None: If not found or expired
    """
    #ensure name ends with '.'
    if not name.endswith('.'):
        name = name + '.'
    
    key = (name, 1, 1)  #(name, type=a, class=in)
    
    if key not in CACHE:
        return None
    
    ip, expiry = CACHE[key]
    current_time = now()
    
    if current_time >= expiry:
        #expired - remove from cache
        del CACHE[key]
        return None
    
    remaining = int(expiry - current_time)
    return (ip, remaining)

def store_cache(name: str, ip: str, ttl: int):
    """
    Store DNS response in cache with expiration time.
    
    Args:
        name: Domain name
        ip: Resolved IP address
        ttl: Time-to-live in seconds
    """
    #ensure name ends with '.'
    if not name.endswith('.'):
        name = name + '.'
    
    key = (name, 1, 1)  #(name, type=a, class=in)
    expiry_time = now() + ttl
    CACHE[key] = (ip, expiry_time)

def main():
    """
    Main client function.
    Usage: python3 client.py <hostname>
    """
    if len(sys.argv) != 2:
        print(f"Usage: python3 {sys.argv[0]} <hostname>")
        sys.exit(1)
    
    name = sys.argv[1]
    
    #ensure name ends with '.'
    if not name.endswith('.'):
        name = name + '.'
    
    #load cache from persistent storage
    load_cache()
    
    #check cache for valid entry
    cached_result = cached_lookup(name)
    
    if cached_result is not None:
        ip, remaining = cached_result
        print(f"[cache] {name} -> {ip} (expires in {remaining}s)")
        return
    
    #cache miss - query the server
    #TODO: implement dns query to server
    #step 1: build the dns query packet using build_query()
    #step 2: create a udp socket with socket.socket(socket.af_inet, socket.sock_dgram)
    #step 3: set socket timeout to timeout_s using sock.settimeout()
    #step 4: record start time using now() for latency calculation
    #step 5: send query to (server_ip, dns_port) using sock.sendto()
    #step 6: receive response using sock.recvfrom(4096)
    #step 7: calculate latency in milliseconds: (now() - start_time) * 1000
    #step 8: close the socket
    #step 9: parse response using parse_response_for_a() to get (ip, ttl)
    #step 10: store in cache using store_cache() and save_cache()
    #step 11: print result: f"[server] {name} -> {ip} (ttl={ttl}) {latency_ms:.1f} ms"
    #
    #handle exceptions:
    #- socket.timeout: print error and exit(1)
    #- other exceptions: print error and exit(1)
    try:
        query = build_query(name)
    
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(TIMEOUT_S)
    
        start_time = now()
    
        sock.sendto(query, (SERVER_IP, DNS_PORT))
        response, _ = sock.recvfrom(4096)
    
        latency_ms = (now() - start_time) * 1000
    
        sock.close()
    
        ip, ttl = parse_response_for_a(response)
    
        store_cache(name, ip, ttl)
        save_cache()
    
        print(f"[server] {name} -> {ip} (ttl={ttl}) {latency_ms:.1f} ms")
    
    except socket.timeout:
        print("[error] DNS query timed out", file=sys.stderr)
        sys.exit(1)
    
    except Exception as e:
        print(f"[error] {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
