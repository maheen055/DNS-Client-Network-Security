"""
common.py
Common utilities and packet definitions for a TCP-over-UDP implementation.
"""
from __future__ import annotations
import struct
import time
from dataclasses import dataclass

# Wire format constants
# Header: | seq (32b) | ack (32b) | flags (8b) | datalen (16b) |
# Network byte order (big-endian)
_HDR_FMT = "!IIBH"
_HDR_LEN = struct.calcsize(_HDR_FMT)

# Flag bitmasks
SYN = 0x01
ACK = 0x02
FIN = 0x04

# Aliases for backward compatibility with older lab descriptions
FLAG_SYN = SYN
FLAG_ACK = ACK
FLAG_FIN = FIN

# Transmission constants
MAX_SEG_DATA = 1024
RTO_INITIAL = 1.0  # Initial retransmission timeout in seconds


@dataclass
class Segment:
    seq: int = 0
    ack: int = 0
    flags: int = 0
    data: bytes = b""

    def pack(self) -> bytes:
        dl = len(self.data)
        hdr = struct.pack(_HDR_FMT, self.seq, self.ack, self.flags, dl)
        return hdr + self.data

    @staticmethod
    def unpack(buf: bytes) -> Segment:
        if len(buf) < _HDR_LEN:
            raise ValueError(f"Buffer too small for header ({len(buf)} < {_HDR_LEN} bytes)")
        seq, ack, flags, dl = struct.unpack(_HDR_FMT, buf[:_HDR_LEN])
        data = buf[_HDR_LEN:_HDR_LEN + dl]
        if len(data) != dl:
            raise ValueError(f"Segment data truncated: expected {dl} bytes, got {len(data)}")
        return Segment(seq=seq, ack=ack, flags=flags, data=data)

    def is_syn(self) -> bool:
        return bool(self.flags & SYN)

    def is_ack(self) -> bool:
        return bool(self.flags & ACK)

    def is_fin(self) -> bool:
        return bool(self.flags & FIN)

    def with_flags(self, flags: int) -> Segment:
        self.flags = flags
        return self


# Factory functions returning Segment instances
def make_syn(seq: int) -> Segment:
    return Segment(seq=seq, ack=0, flags=SYN, data=b"")

def make_synack(seq: int, ack: int) -> Segment:
    return Segment(seq=seq, ack=ack, flags=SYN | ACK, data=b"")

def make_ack(ack: int, seq: int = 0) -> Segment:
    return Segment(seq=seq, ack=ack, flags=ACK, data=b"")

def make_fin(seq: int, ack: int = 0) -> Segment:
    return Segment(seq=seq, ack=ack, flags=FIN, data=b"")

def make_data(seq: int, data: bytes, ack: int = 0) -> Segment:
    return Segment(seq=seq, ack=ack, flags=0, data=data)


# Utilities
def chunkify(data: bytes, size: int):
    """Yield successive chunks of size from data."""
    for i in range(0, len(data), size):
        yield data[i:i + size]

def log_init(filename: str = "cwnd.log") -> None:
    """Initializes/resets the congestion window log file with CSV headers."""
    with open(filename, "w") as f:
        f.write("timestamp,cwnd\n")

def log_cwnd(filename: str, cwnd: float) -> None:
    """Appends an entry to the congestion window log."""
    with open(filename, "a") as f:
        f.write(f"{time.time()},{cwnd:.2f}\n")