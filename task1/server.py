from __future__ import annotations
# Static DNS mapping for lab use
STATIC_DNS = {
    "example.com.": "93.184.216.34",
    "google.com.": "142.250.72.14",
    "yahoo.com.": "74.6.231.20",
    "bing.com.": "204.79.197.200",
    "microsoft.com.": "40.113.200.201",
    "apple.com.": "17.253.144.10",
    "amazon.com.": "205.251.242.103",
    "facebook.com.": "157.240.229.35",
    "twitter.com.": "104.244.42.1",
    "linkedin.com.": "108.174.10.10",
    "wikipedia.org.": "208.80.154.224",
    "reddit.com.": "151.101.65.140",
    "github.com.": "140.82.113.3",
    "stackoverflow.com.": "151.101.1.69",
    "nytimes.com.": "151.101.1.164",
    "cnn.com.": "151.101.65.67",
    "espn.com.": "199.181.132.250",
    "bbc.co.uk.": "151.101.0.81",
    "mit.edu.": "23.77.240.24",
    "stanford.edu.": "171.67.215.200",
    "berkeley.edu.": "169.229.216.200",
    "utoronto.ca.": "128.100.166.120",
    "uwaterloo.ca.": "129.97.208.23",
    "ycombinator.com.": "104.16.99.52",
    "duckduckgo.com.": "40.114.177.156",
    "openai.com.": "104.18.12.123",
    # these are all example IPs and will not correspond to actual current IPs
}

def resolve_domain(domain):
    # Ensure domain ends with '.'
    if not domain.endswith('.'):
        domain = domain + '.'
    return STATIC_DNS.get(domain, None)
#!/usr/bin/env python3
"""
DNS Server Starter Code

This file provides a simple DNS server that forwards all queries to
an upstream DNS server (like Google's 8.8.8.8).

You don't need to modify this file for Task 1.

Allowed libraries: socket, struct, time, sys
"""
import socket, struct, time, sys

#configuration
LISTEN_IP = "0.0.0.0"    #listen on all interfaces
DNS_PORT  = 53           #dns port
UPSTREAM  = ("8.8.8.8", 53)  #upstream dns server for recursive queries

#cache for upstream query results: (name, type, class) -> (ip, expiry_epoch, original_ttl)
CACHE = {}

def encode_qname(name: str) -> bytes:
    """
    Encode a domain name into DNS wire format.
    
    Args:
        name: Domain name to encode
        
    Returns:
        bytes: Encoded domain name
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
    Decode a domain name from DNS wire format with compression support.
    
    Args:
        buf: DNS packet buffer
        off: Offset where name starts
        
    Returns:
        tuple: (decoded_name, new_offset)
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

def forward_upstream_and_cache(query: bytes) -> bytes:
    """
    Forward query to upstream DNS server and cache the result.
    
    Args:
        query: Original DNS query packet
        
    Returns:
        bytes: DNS response from upstream server
    """
    #create udp socket with timeout
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(5.0)
    
    try:
        #send query to upstream server
        sock.sendto(query, UPSTREAM)
        
        #receive response
        response, _ = sock.recvfrom(4096)
        
        #parse response to extract and cache a records
        try:
            #parse header
            tid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", response[:12])
            
            offset = 12
            
            #skip question section
            for _ in range(qdcount):
                qname, offset = decode_qname(response, offset)
                offset += 4  #skip qtype and qclass
            
            #parse answer section for a records
            for _ in range(ancount):
                aname, offset = decode_qname(response, offset)
                
                if offset + 10 > len(response):
                    break
                
                atype, aclass, ttl, rdlen = struct.unpack("!HHIH", response[offset:offset+10])
                offset += 10
                
                if atype == 1 and aclass == 1 and rdlen == 4:
                    #a record found
                    ip_bytes = response[offset:offset+4]
                    ip_str = ".".join(str(b) for b in ip_bytes)
                    
                    #store in cache
                    store_cache(aname, ip_str, ttl)
                
                offset += rdlen
        
        except Exception as e:
            #parsing failed, but still return the response
            print(f"[warning] Failed to parse upstream response for caching: {e}", file=sys.stderr)
        
        return response
        
    except socket.timeout:
        raise Exception("Upstream query timeout")
    finally:
        sock.close()

def from_cache(name: str) -> tuple[str, int] | None:
    """
    Check server cache for a valid entry.
    
    Args:
        name: Domain name to lookup
        
    Returns:
        tuple: (ip, remaining_ttl) if found and valid
        None: If not found or expired
    """
    if not name.endswith('.'):
        name = name + '.'
    
    key = (name, 1, 1)  #(name, type=a, class=in)
    
    if key not in CACHE:
        return None
    
    ip, expiry, original_ttl = CACHE[key]
    current_time = time.time()
    
    if current_time >= expiry:
        #expired - remove from cache
        del CACHE[key]
        return None
    
    remaining = int(expiry - current_time)
    return (ip, remaining)

def store_cache(name: str, ip: str, ttl: int):
    """
    Store upstream query result in server cache.
    
    Args:
        name: Domain name
        ip: Resolved IP address
        ttl: Original TTL from upstream response
    """
    if not name.endswith('.'):
        name = name + '.'
    
    key = (name, 1, 1)  #(name, type=a, class=in)
    expiry = time.time() + ttl
    CACHE[key] = (ip, expiry, ttl)

def build_response_from_cache(query: bytes, qname: str, ip: str, ttl: int) -> bytes:
    """
    Build a DNS response from cached data.
    
    Args:
        query: Original query packet
        qname: Queried domain name
        ip: IP address to return
        ttl: TTL value
        
    Returns:
        bytes: Complete DNS response packet
    """
    #extract transaction id from query
    tid = struct.unpack("!H", query[0:2])[0]
    
    #build response header (qr=1, rd=1, ra=1)
    #flags: 0x8180 = response with recursion available
    header = struct.pack("!HHHHHH", tid, 0x8180, 1, 1, 0, 0)
    
    #copy question section from query (starts at byte 12)
    #find end of question section
    offset = 12
    _, offset = decode_qname(query, offset)
    offset += 4  #skip qtype and qclass
    question = query[12:offset]
    
    #build answer section with compression pointer to question (0xc00c)
    #name: compression pointer
    answer = struct.pack("!H", 0xC00C)
    #type=1 (a), class=1 (in), ttl, rdlength=4
    answer += struct.pack("!HHIH", 1, 1, ttl, 4)
    #ip address as 4 bytes
    ip_parts = [int(x) for x in ip.split('.')]
    answer += bytes(ip_parts)
    
    return header + question + answer

def serve_loop():
    """
    Main server loop - listen for queries and respond appropriately.
    """
    print(f"[server] DNS server starting on {LISTEN_IP}:{DNS_PORT}")
    
    #create udp socket and bind to dns port
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    
    try:
        sock.bind((LISTEN_IP, DNS_PORT))
    except OSError as e:
        print(f"[error] Failed to bind to port {DNS_PORT}: {e}", file=sys.stderr)
        print(f"[error] You may need to run with sudo: sudo python3 {sys.argv[0]}", file=sys.stderr)
        sys.exit(1)
    
    print(f"[server] Listening on {LISTEN_IP}:{DNS_PORT}")
    print(f"[server] Forwarding queries to {UPSTREAM[0]}:{UPSTREAM[1]}")
    
    try:
        while True:
            #receive query
            query, client_addr = sock.recvfrom(4096)
            
            if len(query) < 12:
                print(f"[error] Received malformed query from {client_addr}", file=sys.stderr)
                continue
            
            try:
                #parse header
                tid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", query[:12])
                
                if qdcount == 0:
                    continue
                
                #parse question section to get domain name
                qname, offset = decode_qname(query, 12)
                qtype, qclass = struct.unpack("!HH", query[offset:offset+4])
                
                #only handle a record queries (type=1, class=1)
                if qtype != 1 or qclass != 1:
                    print(f"[server] Unsupported query type={qtype} class={qclass} from {client_addr}")
                    continue
                
                print(f"[query] {qname} from {client_addr[0]}:{client_addr[1]}")
                
                # Check static DNS mapping first
                static_ip = resolve_domain(qname)
                if static_ip is not None:
                    print(f"[static] {qname} -> {static_ip}")
                    response = build_response_from_cache(query, qname, static_ip, 300)  # 5 min TTL
                    sock.sendto(response, client_addr)
                    continue

                #check server cache next
                cached_result = from_cache(qname)
                if cached_result is not None:
                    ip, remaining = cached_result
                    print(f"[cache] {qname} -> {ip} (expires in {remaining}s)")
                    response = build_response_from_cache(query, qname, ip, remaining)
                    sock.sendto(response, client_addr)
                    continue

                #not in static or cache - forward to upstream
                print(f"[upstream] Forwarding query for {qname} to {UPSTREAM[0]}")
                try:
                    response = forward_upstream_and_cache(query)
                    sock.sendto(response, client_addr)
                    print(f"[upstream] Sent response for {qname} to {client_addr[0]}:{client_addr[1]}")
                except Exception as e:
                    print(f"[error] Upstream query failed for {qname}: {e}", file=sys.stderr)
            
            except Exception as e:
                print(f"[error] Error processing query from {client_addr}: {e}", file=sys.stderr)
    
    except KeyboardInterrupt:
        print("\n[server] Shutting down...")
    finally:
        sock.close()

if __name__ == "__main__":
    serve_loop()
