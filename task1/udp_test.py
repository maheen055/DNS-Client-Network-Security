#!/usr/bin/env python3
from __future__ import annotations
"""
ECE 358 Lab - UDP Communication Test

Simple UDP test to verify Mininet networking setup and DNS connectivity.
Run before implementing DNS to ensure connectivity works.

Usage:
    Test UDP echo: python3 udp_test.py
    Test real DNS: python3 udp_test.py dns
"""
import socket
import sys
import struct

def test_udp_echo():
    """Test basic UDP connectivity with echo server/client."""
    print("=" * 60)
    print("UDP Echo Test")
    print("=" * 60)
    print("\nThis test verifies basic UDP communication.")
    print("Instructions:")
    print("  1. On server host (h2): python3 udp_test.py server")
    print("  2. On client host (h1): python3 udp_test.py client <server_ip>")
    print("\nNote: Replace <server_ip> with the actual IP of h2")
    print("=" * 60)

def test_real_dns():
    """Test actual DNS resolution to verify internet connectivity."""
    print("=" * 60)
    print("Real DNS Resolution Test")
    print("=" * 60)
    
    # Test domains
    test_domains = [
        "google.com",
        "example.com",
        "uwaterloo.ca"
    ]
    
    print("\nTesting DNS resolution for common domains...")
    print("This verifies your VM/Mininet has internet access.\n")
    
    for domain in test_domains:
        try:
            # Use system DNS resolver
            result = socket.getaddrinfo(domain, None, socket.AF_INET)
            ip = result[0][4][0]
            print(f"{domain:20s} -> {ip}")
        except socket.gaierror as e:
            print(f"{domain:20s} -> FAILED ({e})")
        except Exception as e:
            print(f"{domain:20s} -> ERROR ({e})")
    
    print("\n" + "=" * 60)
    print("If all domains resolved successfully, your setup can")
    print("access real DNS servers (like 8.8.8.8).")
    print("Your DNS lab server can now forward queries upstream!")
    print("=" * 60)

def run_echo_server(host="0.0.0.0", port=9999):
    """UDP echo server for connectivity testing."""
    print(f"[UDP Server] Starting on {host}:{port}")
    
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))
    
    print("[UDP Server] Listening for messages...")
    print("[UDP Server] Press Ctrl+C to stop\n")
    
    try:
        while True:
            data, addr = sock.recvfrom(1024)
            message = data.decode('utf-8')
            print(f"[UDP Server] Received from {addr[0]}:{addr[1]}: {message}")
            
            # Echo back
            response = f"Echo: {message}"
            sock.sendto(response.encode('utf-8'), addr)
            print(f"[UDP Server] Sent: {response}\n")
            
    except KeyboardInterrupt:
        print("\n[UDP Server] Shutting down...")
    finally:
        sock.close()

def run_echo_client(server_ip, port=9999):
    """UDP client for connectivity testing."""
    print(f"[UDP Client] Connecting to {server_ip}:{port}")
    
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(3.0)
    
    try:
        # Send test message
        message = "Hello from client"
        sock.sendto(message.encode('utf-8'), (server_ip, port))
        print(f"[UDP Client] Sent: {message}")
        
        # Wait for response
        data, addr = sock.recvfrom(1024)
        response = data.decode('utf-8')
        print(f"[UDP Client] Received from {addr[0]}:{addr[1]}: {response}")
        
        if "Echo:" in response:
            print("\n✓ UDP communication working!")
        else:
            print("\n✗ Unexpected response")
            
    except socket.timeout:
        print("\n✗ Timeout - no response from server")
        print("  Check that server is running and IP is correct")
    except Exception as e:
        print(f"\n✗ Error: {e}")
    finally:
        sock.close()

def main():
    if len(sys.argv) < 2:
        print("Usage:")
        print("  Test DNS resolution:  python3 udp_test.py dns")
        print("  UDP echo server:      python3 udp_test.py server")
        print("  UDP echo client:      python3 udp_test.py client <server_ip>")
        print("\nRecommended: Start with 'dns' test to verify internet access")
        sys.exit(1)
    
    mode = sys.argv[1].lower()
    
    if mode == 'dns':
        test_real_dns()
    elif mode == 'server':
        run_echo_server()
    elif mode == 'client':
        if len(sys.argv) < 3:
            print("Error: Client mode requires server IP")
            print("Usage: python3 udp_test.py client <server_ip>")
            sys.exit(1)
        server_ip = sys.argv[2]
        run_echo_client(server_ip)
    else:
        print(f"Unknown mode: {mode}")
        print("Valid modes: dns, server, client")
        sys.exit(1)

if __name__ == "__main__":
    main()