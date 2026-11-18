
# DNS Client & Network Security

### DNS Resolution, UDP Socket Programming & Cache-Poisoning Protection

A Python-based DNS client implementing domain-name resolution, DNS query processing, TTL-based caching, and response authentication using HMAC.

This project explores the Domain Name System (DNS), application-layer networking, and security mechanisms designed to identify unauthorized DNS responses.

## Overview

The Domain Name System translates human-readable domain names into IP addresses, enabling communication across the Internet.

This project focuses on implementing DNS client functionality using UDP sockets while exploring caching, query processing, and authentication mechanisms that improve the reliability and security of domain-name resolution.

**Key objectives:**
- Implement DNS communication using Python UDP sockets.
- Construct and process DNS queries and responses.
- Resolve domain names into IP addresses.
- Implement TTL-based DNS caching.
- Explore DNS cache-poisoning vulnerabilities.
- Implement HMAC-based response authentication.

## Key Features

### 1. DNS Query Processing

Implements client-side DNS communication using UDP sockets.

Core functionality includes:

- DNS query generation
- Domain-name encoding and parsing
- DNS response processing
- Extraction of domain-resolution information

### 2. TTL-Based DNS Caching

Implements local caching of DNS responses to reduce unnecessary network requests.

Cached records are associated with a Time to Live (TTL), allowing the client to determine when cached information expires and a new DNS query is required.

**Caching workflow:**

1. Check whether the requested domain exists in the cache.
2. Validate the cached record's TTL.
3. Return valid cached information when available.
4. Perform a DNS lookup when the record is missing or expired.
5. Update the cache with the response information.

### 3. DNS Security & Authentication

Explores DNS cache-poisoning attacks, where unauthorized responses attempt to introduce incorrect DNS records into a client's cache.

Implements HMAC-based authentication to help verify DNS responses and identify responses that fail authentication checks.

This authentication approach is intended for a controlled environment where communicating components share the required authentication key; it is not a replacement for standard public DNS security mechanisms.

### 4. Network Simulation

Uses Python, UDP sockets, and Mininet to explore DNS client behaviour in a simulated networking environment.

The project focuses on application-layer communication, DNS resolution, caching, and response validation.

## Technologies

| Technology | Purpose |
|---|---|
| Python | DNS client implementation |
| UDP Sockets | Network communication |
| DNS | Domain-name resolution |
| HMAC | Message authentication |
| Mininet | Network simulation |
| Linux | Development and testing |

## System Architecture

```text
              USER REQUEST
                   |
                   v
               DNS CLIENT
                   |
                   v
              CACHE LOOKUP
                   |
          +--------+--------+
          |                 |
       Cache Hit        Cache Miss
          |                 |
          v                 v
     Check TTL         Build DNS Query
          |                 |
          v                 v
     Return Valid       UDP Socket
       Record                |
                             v
                         DNS SERVER
                             |
                             v
                       DNS Response
                             |
                             v
                    Authentication Check
                             |
                    +--------+--------+
                    |                 |
                  Valid             Invalid
                    |                 |
                    v                 v
               Update Cache     Reject Response
                    |
                    v
                Return Result
```

## DNS Resolution Workflow

1. Receive a request to resolve a domain name.
2. Search the local DNS cache for an existing record.
3. Check whether the cached record is still valid.
4. If required, construct and transmit a DNS query over UDP.
5. Receive and parse the DNS response.
6. Verify response authenticity using the project's authentication mechanism.
7. Cache valid records according to their TTL.
8. Return the resolved domain information.

## Testing & Validation

The project can be evaluated through several networking and security scenarios:

- Successful domain-name resolution
- DNS query and response parsing
- Cache hits and cache misses
- TTL expiration
- Handling of invalid or unauthorized DNS responses
- HMAC verification
- DNS cache-poisoning attempts

Actual test commands, screenshots, and results should be documented alongside the source code.

## Engineering Concepts Demonstrated

- Computer networking
- Application-layer protocols
- UDP socket programming
- Client-server communication
- DNS packet processing
- DNS caching
- Time-to-live management
- Message authentication
- Network security
- Protocol testing and debugging

## Future Improvements

Potential extensions include:

- Support for additional DNS record types
- Expanded automated unit testing
- DNS response-time benchmarking
- Cache hit-rate analysis
- Additional malformed-packet handling
- Comparison with DNSSEC-based validation

## Author

**Maheen Shoaib**  
Electrical Engineering, University of Waterloo

[GitHub](https://github.com/maheen055) |
[LinkedIn](https://linkedin.com/in/maheenshoaib)

---

*Exploring network protocols, reliable name resolution, and secure communication.*
