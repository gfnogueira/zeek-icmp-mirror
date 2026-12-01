"""Writes a small pcap of ICMP echo traffic for the tests.

  python3 make_pcap.py normal out.pcap   replies mirror the requests, 56 and 1400 byte payloads
  python3 make_pcap.py tunnel out.pcap   8 byte requests, 140 byte replies with other bytes
"""
import struct
import sys


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def packet(src, dst, kind, ident, seq, payload):
    icmp = struct.pack("!BBHHH", kind, 0, 0, ident, seq) + payload
    icmp = icmp[:2] + struct.pack("!H", checksum(icmp)) + icmp[4:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp), 0, 0, 64, 1, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return b"\0" * 12 + b"\x08\x00" + ip + icmp


def ramp(size):
    return bytes(i % 256 for i in range(size))


def build(mode):
    a, b = bytes([10, 0, 0, 1]), bytes([1, 1, 1, 1])
    frames, t = [], 1700000000.0
    if mode == "normal":
        sizes = [(56, 5), (1400, 3)]
        pairs = [(ramp(size), ramp(size)) for size, n in sizes for _ in range(n)]
    else:
        pairs = [(bytes([i]) * 8, bytes((i * 7 + k) % 256 for k in range(140))) for i in range(20)]
    for seq, (sent, got) in enumerate(pairs):
        frames.append((t, packet(a, b, 8, 77, seq, sent)))
        frames.append((t + 0.01, packet(b, a, 0, 77, seq, got)))
        t += 1.0
    return frames


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("normal", "tunnel"):
        sys.exit(__doc__)
    with open(sys.argv[2], "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, data in build(sys.argv[1]):
            f.write(struct.pack("<IIII", int(ts), int(ts % 1 * 1e6), len(data), len(data)) + data)


if __name__ == "__main__":
    main()
