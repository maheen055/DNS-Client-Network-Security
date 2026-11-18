#!/usr/bin/env python3
from __future__ import annotations
"""
ECE 358 Lab - Task 2: Secure DNS Client (Student Version)

OBJECTIVE:
You have a working DNS client with Caching (from Task 1).
However, we are now using an untrusted network.
You must implement Integrity Checking (HMAC) to prevent 
"Cache Poisoning" attacks from malicious resolvers.

YOUR TODOs:
1. Copy your Task 1 implementations for query building, network communication, and cache checking.
2. Implement `verify_hmac_signature`.
3. Update `process_response` to verify the signature BEFORE caching.
"""
import socket, struct, sys, os, pickle, hmac, hashlib, random, time

# configuration
SECRET = b'shared_secret_key_ece358'
CACHE_FILE = "/tmp/dns_cache_secure.pkl"
CACHE = {}

# --- HELPER FUNCTIONS (PROVIDED & TODO) ---
def build_query(name):
    if not name.endswith('.'):
        name += '.'

    tid = random.randint(0, 0xffff)
    flags = 0x0100

    header = struct.pack("!HHHHHH", tid, flags, 1, 0, 0, 0)

    qname = b''
    for label in name.split('.'):
        if label:
            qname += bytes([len(label)]) + label.encode('ascii')
    qname += b'\x00'

    return header + qname + struct.pack("!HH", 1, 1)

def load_cache():
    global CACHE
    if os.path.exists(CACHE_FILE):
        try:
            with open(CACHE_FILE, "rb") as f: CACHE = pickle.load(f)
        except: CACHE = {}

def store_cache(name, ip):
    """Saves a verified record to the cache."""
    if not name.endswith('.'): name += '.'
    CACHE[name] = (ip, time.time() + 300) # 300s TTL
    with open(CACHE_FILE, "wb") as f: pickle.dump(CACHE, f)
    print(f"[cache] STORED SECURELY: {name} -> {ip}")

def check_cache(name):
    if not name.endswith('.'):
        name += '.'

    if name in CACHE:
        ip, expiry = CACHE[name]

        if time.time() < expiry:
            return ip
        else:
            del CACHE[name]

    return None

# --- STUDENT SECTION ---

def verify_hmac_signature(domain, ip, signature):
    data = (domain + ip).encode('utf-8')
    expected_sig = hmac.new(
        SECRET,
        data,
        hashlib.sha256
    ).hexdigest()

    return hmac.compare_digest(expected_sig, signature)

def process_response(packet):
    """
    Parses the response and decides whether to accept and cache it.
    Returns the IP if valid, or None if rejected.
    """
    # 1. parse the DNS Packet (Simplified logic provided)
    if len(packet) < 64: return None
    
    # the signature is the LAST 64 bytes
    received_sig = packet[-64:].decode('ascii')
    dns_payload = packet[:-64]
    
    # extract IP (Simplified: last 4 bytes of payload)
    ip_bytes = dns_payload[-4:]
    ip = ".".join(str(b) for b in ip_bytes)
    
    # we need the domain name to verify the signature. 
    domain = sys.argv[1] 
    if not domain.endswith('.'): domain += '.'

    print(f"[client] Received response: {domain} -> {ip}")
    print(f"[client] Verifying HMAC: {received_sig}...")

    # TODO: CALL verify_hmac_signature HERE
    # If valid: Return the IP (so it gets cached)
    # If invalid: Print a warning and Return None (Prevent Poisoning)
    
    # STUDENT TODO: Change this to return None if validation fails!
    if verify_hmac_signature(domain, ip, received_sig):
        return ip
    else:
        return None
    return ip 

# --- MAIN LOOP ---
def main():
    if len(sys.argv) < 3:
        print("Usage: python3 client_secure.py <domain> <server_ip>")
        sys.exit(1)
        
    domain = sys.argv[1]
    server_ip = sys.argv[2]
    
    load_cache()
    
    # 1. check Cache
    cached_ip = check_cache(domain)
    if cached_ip:
        print(f"[client] Cache Hit: {domain} -> {cached_ip}")
        return

    # 2. query server (or attacker)
    print(f"[client] Cache Miss. Querying {server_ip}...")
    
    # TODO: Replace this with your solution to Task 1 for the DNS query to the server
    # 1. Create a UDP socket with a timeout
    # 2. Send the built query to (server_ip, 53)
    # 3. Receive the response data
    
    # Placeholder for the received data to ensure the script compiles and runs
    try:
        query = build_query(domain)
    
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(3.0)
    
        sock.sendto(query, (server_ip, 53))
        data, _ = sock.recvfrom(4096)
    
        sock.close()
    
        if data:
            valid_ip = process_response(data)
    
            if valid_ip:
                print("[client] Integrity Verified.")
                store_cache(domain, valid_ip)
            else:
                print("[client] SECURITY ALERT: Signature mismatch.")
    
    except Exception as e:
        print(f"[error] {e}")

if __name__ == "__main__":
    main()