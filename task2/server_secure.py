#!/usr/bin/env python3
from __future__ import annotations
"""
ECE 358 Lab - Task 2: Secure Authoritative Server (h2)

Serves static records with an HMAC-SHA256 signature appended.
"""
import socket, struct, hmac, hashlib

LISTEN_IP = "0.0.0.0"
DNS_PORT  = 53
SECRET = b'shared_secret_key_ece358'

# the Source of Truth
# static DNS mapping for lab use (signed responses)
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
    # Add more as needed
}

def sign_record(domain, ip):
    """Creates an HMAC signature for the Domain+IP pair."""
    data = (domain + ip).encode('utf-8')
    return hmac.new(SECRET, data, hashlib.sha256).hexdigest()

def build_signed_response(query, domain, ip):
    tid = query[:2]
    # header: ID, Flags(Response), QD=1, AN=1
    header = tid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
    
    # question Copy
    offset = 12
    while True:
        length = query[offset]
        if length == 0: offset += 1; break
        offset += 1 + length
    question = query[12:offset+4]
    
    # answer: Name(ptr), Type(A), Class(IN), TTL(300), Len(4)
    answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 300, 4)
    answer += bytes([int(x) for x in ip.split('.')])
    
    # security: Append the HMAC signature
    sig = sign_record(domain, ip).encode('ascii')
    
    return header + question + answer + sig

def main():
    print(f"Authoritative Server listening on {DNS_PORT}...")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((LISTEN_IP, DNS_PORT))
    
    while True:
        try:
            query, addr = sock.recvfrom(4096)
            # minimal parsing to extract domain for lookup
            offset = 12
            labels = []
            while True:
                length = query[offset]
                if length == 0: break
                labels.append(query[offset+1:offset+1+length].decode('ascii'))
                offset += 1 + length
            domain = ".".join(labels) + "."
            
            if domain in STATIC_DNS:
                ip = STATIC_DNS[domain]
                resp = build_signed_response(query, domain, ip)
                sock.sendto(resp, addr)
                print(f"[server] Served signed record: {domain} -> {ip}")
        except Exception: pass

if __name__ == "__main__":
    main()