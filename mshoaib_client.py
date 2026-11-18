import socket
import time
import argparse
from common import *

class Sender:
    def __init__(self, server_ip, server_port, infile, mss, verbose=False):
        self.server_addr = (server_ip, server_port)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(0.01)

        self.mss = mss
        self.verbose = verbose
        self.infile = infile

        self.cwnd = 1
        self.ssthresh = 4

        self.send_base = 0
        self.next_seq = 0
        self.highest_sent = 0
        self.unacked = {}

        self.dup_ack_count = 0
        self.in_fast_recovery = False

        self.RTO = RTO_INITIAL

        log_init("cwnd.log")

    # Handles the entire client-side three-way handshake per the requirements in Task 1 in the lab manual
    
    def handshake(self):
        for attempt in range(3):
            syn = make_syn(seq=0)
            self.sock.sendto(syn.pack(), self.server_addr)
    
            self.sock.settimeout(0.3)
    
            try:
                while True:
                    data, addr = self.sock.recvfrom(4096)
                    segment = Segment.unpack(data)
    
                    if (addr == self.server_addr
                            and segment.is_syn()
                            and segment.is_ack()):
    
                        ack = make_ack(ack=segment.seq + 1)
                        self.sock.sendto(ack.pack(), self.server_addr)
    
                        print("connection established")
                        self.sock.settimeout(0.01)
                        return
    
            except socket.timeout:
                print("timeout during handshake")
    
        print("all handshake attempts failed")
        raise SystemExit(1)

    # Sends self.infile using a sliding window with Go-Back-N lost packet recovery (see Computer Networking, 8e,
    # Kurose and Ross, Section 3.4 for the theory, especially 3.4.3. However, in Section 3.4, sequence numbers
    # are assumed to be sequential. You must implement sequence numbering using TCP-Style byte-stream sequence numbering instead)
    # When complete, this function should send the file segment by segment, handling ACKs, timeouts, and retransmissions.
    # Therefore, this is a function you will be working on throughout multiple tasks. It is a VERY good idea to
    # write helper functions.

    def send_file(self):
        with open(self.infile, "rb") as f:
            file_data = f.read()
    
        file_size = len(file_data)
    
        while self.send_base < file_size or self.unacked:
    
            window_limit_bytes = int(self.cwnd) * self.mss
    
            inflight_bytes = sum(
                len(packet[0].data)
                for packet in self.unacked.values()
            )
    
            
            while (
                self.next_seq < file_size
                and inflight_bytes < window_limit_bytes
            ):
                chunk_size = min(
                    self.mss,
                    file_size - self.next_seq
                )

                if inflight_bytes + chunk_size > window_limit_bytes:
                    break

                chunk = file_data[
                    self.next_seq:self.next_seq + chunk_size
                ]

                segment = make_data(self.next_seq, chunk)

                self.sock.sendto(
                    segment.pack(), self.server_addr
                )

                if self.next_seq >= self.highest_sent:
                    print(f"sending segment {self.next_seq}")

                self.unacked[self.next_seq] = (
                    segment, time.monotonic()
                )

                self.next_seq += len(chunk)
                self.highest_sent = max(
                    self.highest_sent, self.next_seq
                )
                inflight_bytes += len(chunk)

    
            try:
                data, addr = self.sock.recvfrom(4096)
    
                if addr == self.server_addr:
                    ack_segment = Segment.unpack(data)
    
                    if ack_segment.is_ack():
                        self.handle_ack(ack_segment.ack)
    
            except socket.timeout:
                pass
                
            if self.unacked:
                oldest_seq = min(self.unacked.keys())
                segment, sent_time = self.unacked[oldest_seq]

                if time.monotonic() - sent_time >= self.RTO:

                    self.ssthresh = max(1, int(self.cwnd) // 2)
                    print(f"ssthresh = {int(self.ssthresh)}")

                    self.cwnd = 1
                    print("cwnd = 1")

                    print(f"timeout. retransmitting from {oldest_seq}")

                    self.in_fast_recovery = False
                    self.dup_ack_count = 0

                    log_cwnd("cwnd.log", self.cwnd)

                    self.next_seq = oldest_seq
                    self.unacked.clear()


    # Upon receiving ACK from the receiver, determines appropriate action to take and handles it appropriately
    # Per the requirements in Task 3 in the lab manual (Note: this is a prerequisite to fully completing Task 2 as well,
    # since you can't properly send the whole file if you aren't removing acknowledged segments from your window)

    def handle_ack(self, ack):
        if self.send_base < ack <= self.highest_sent:

            for seq in list(self.unacked.keys()):
                segment, timestamp = self.unacked[seq]

                if seq + len(segment.data) <= ack:
                    del self.unacked[seq]

            self.send_base = ack
            self.next_seq = max(self.next_seq, ack)
            self.dup_ack_count = 0

            print(f"all segments up to {ack} removed")

            if self.in_fast_recovery:
                print("nonduplicate ACK received. exiting fast recovery")

                self.cwnd = self.ssthresh
                print(f"cwnd = {int(self.cwnd)}")

                self.in_fast_recovery = False

            else:
                if self.cwnd < self.ssthresh:
                    self.cwnd += 1
                else:
                    self.cwnd += 1.0 / int(self.cwnd)

            log_cwnd("cwnd.log", self.cwnd)

        elif ack == self.send_base and self.unacked:

            self.dup_ack_count += 1

            if self.dup_ack_count == 3:
                print(f"3 duplicate ACKs received for {ack}")
                self.fast_retransmit(self.send_base)

            elif self.dup_ack_count > 3 and self.in_fast_recovery:
                print(
                    f"{self.dup_ack_count} duplicate ACKs received for {ack}"
                )

                self.cwnd += 1
                print(f"cwnd = {int(self.cwnd)}")

                log_cwnd("cwnd.log", self.cwnd)



    # Implements Fast Retransmit (as discussed in Kurose and Ross, Section 3.5.4) 

    def fast_retransmit(self, lost_seq):
        if lost_seq not in self.unacked:
            return
            
        self.ssthresh = max(1, int(self.cwnd) // 2)
        print(f"ssthresh = {int(self.ssthresh)}")

        self.cwnd = self.ssthresh + 3
        print(f"cwnd = {int(self.cwnd)}")

        self.in_fast_recovery = True

        segment, timestamp = self.unacked[lost_seq]

        self.sock.sendto(segment.pack(), self.server_addr)

        self.unacked[lost_seq] = (
            segment, time.monotonic()
        )

        log_cwnd("cwnd.log", self.cwnd)


    # Send a FIN segment to the server and appropriately handle any cleanup necessary
    def connection_teardown(self):
        fin = make_fin(seq=self.next_seq)
        self.sock.sendto(fin.pack(), self.server_addr)
        self.sock.close()

    def run(self):
        self.handshake()
        self.send_file()
        self.connection_teardown()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--in", dest="infile", required=True)
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args()
    
    MSS = 1500 #an approximately correct value for MSS. Do not change this.

    s = Sender(args.server, args.port, args.infile, MSS, verbose=args.verbose)
    s.run()

"""
# How to make Timeout work without using hardware timers

We will NOT be using hardware timers for this lab. Instead, consider that you have several functions that loop. This is especially true for send_file. The simplest way to do this is to keep track of
the time by first importing the datetime library (from datetime import datetime). At the start of the loop, compare datetime.now() to your timeout value. If timeout is exceeded, handle it appropriately.

Although this isn't exactly how you should do it, the point is to handle the timeout, not to handle it with kernel-level precision!

"""