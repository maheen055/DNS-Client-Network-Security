from __future__ import annotations
"""
UDP server that implements a very small subset of TCP behavior:
- 3-way handshake (SYN, SYN-ACK, ACK)
- In-order delivery with ACKs
- FIN close
Writes received bytes to an output file.
"""

import argparse, socket, select, time, os
from common import Segment, make_synack, make_ack, make_fin, SYN, ACK, FIN, MAX_SEG_DATA

def server(host: str, port: int, outfile: str, verbose: bool):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))
    sock.setblocking(False)

    expected_seq = 0 # client starts with segment 0 even for SYN packet
    handshake_done = False
    client_addr = None
    out = open(outfile, "wb")

    print(f"[server] listening on {host}:{port}, writing to {outfile}")

    try:
        while True:
            r, _, _ = select.select([sock], [], [], 0.5)
            if not r:
                continue

            data, addr = sock.recvfrom(4096 + 32)
            seg = Segment.unpack(data)

            if not handshake_done:
                # Expect SYN from any client
                if seg.is_syn():
                    client_addr = addr
                    synack = make_synack(seq=1000, ack=seg.seq)
                    sock.sendto(synack.pack(), client_addr)
                    if verbose:
                        print(f"[server] <- SYN {seg.seq}  -> SYN-ACK seq=1000 ack={seg.seq}")
                    continue

                # Accept handshake completion from established client
                if client_addr and addr == client_addr:
                    if seg.is_ack() or len(seg.data) > 0:
                        if verbose:
                            print(f"[server] <- Handshake complete (ack={seg.ack}, data_len={len(seg.data)})")
                        handshake_done = True
                        
                        # Pure ACK: consume it and wait for next packet
                        if len(seg.data) == 0:
                            continue
                        
                        # Packet carries payload: DO NOT continue!
                        # Fall through directly to the data handler below.
                else:
                    continue

            # Only accept from the established client
            if addr != client_addr:
                continue

            # FIN handling
            if seg.is_fin():
                if verbose:
                    print(f"[server] <- FIN seq={seg.seq} ack={seg.ack}")
                # ACK the FIN and send our FIN
                finack = make_ack(ack=seg.seq + 1, seq=2000)
                sock.sendto(finack.pack(), client_addr)
                time.sleep(0.05)
                myfin = make_fin(seq=2001, ack=seg.seq + 1)
                sock.sendto(myfin.pack(), client_addr)
                if verbose:
                    print(f"[server] -> ACK({seg.seq+1}), FIN")
                break

            # Data segment
            if len(seg.data) > 0:
                if seg.seq == expected_seq:
                    out.write(seg.data)
                    expected_seq += len(seg.data)
                    if verbose:
                        print(f"[server] <- DATA seq={seg.seq} len={len(seg.data)}  [accepted] next={expected_seq}")
                else:
                    if verbose:
                        print(f"[server] <- DATA seq={seg.seq} [out-of-order, expected {expected_seq}] (ignored)")
                # Always ACK last contiguous byte received
                ack = make_ack(ack=expected_seq)
                sock.sendto(ack.pack(), client_addr)
                if verbose:
                    print(f"[server] -> ACK {expected_seq}")

    finally:
        out.close()
        sock.close()
        print("[server] closed")

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=9000)
    ap.add_argument("--out", default="received.bin")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()
    server(args.host, args.port, args.out, args.verbose)
