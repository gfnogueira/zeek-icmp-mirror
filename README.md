# zeek-icmp-mirror

**A Zeek package that flags ICMP echo replies that are not a copy of their request.**

Status: work in progress. Tested on Zeek 9.0.1 in Docker, see the table below.

A real ping always echoes the payload back. A tunnel does not: it sends a small
request and gets data in the reply. Suricata cannot compare the two packets. Zeek
can, because it sees both events.

| | |
| --- | --- |
| **What it does** | Stores each echo request payload, compares it with the reply, raises a `Reply_Differs` notice |
| **Needs** | Zeek 6 or newer, `zkg` to install |
| **Origin** | Closes a limit listed in [ping-of-doom](https://github.com/gfnogueira/ping-of-doom) |

## Plan

| Step | State |
| --- | --- |
| Script in `scripts/main.zeek` | Written |
| Run on the ping-of-doom capture (2502 packets) | Done: one `Reply_Differs` notice for the host pair (request 8 bytes, reply 140 bytes) |
| Run on normal echo, including 1400 byte payloads | Done on a synthetic pcap (`tests/make_normal_pcap.py`): no notice |
| Run on a real ping capture from a laptop (macOS) | Done: 25 pings to 1.1.1.1 and 8.8.8.8, payloads of 56, 1000 and 1400 bytes, no notice. The Python detector in ping-of-doom marks the large ones as `notice` on size |
| Measure false positives | Not done |
| Install with `zkg` and list in the package index | Not done |

## Use it on your own machines only

> Run this on traffic you are allowed to inspect.

MIT
