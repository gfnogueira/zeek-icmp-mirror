# zeek-icmp-mirror

**A Zeek package that flags ICMP echo replies that are not a copy of their request.**

![tests](https://github.com/gfnogueira/zeek-icmp-mirror/actions/workflows/test.yml/badge.svg)
![license](https://img.shields.io/badge/license-MIT-blue)
![zeek](https://img.shields.io/badge/zeek-9.0-blue)

A real ping always echoes the payload back. A tunnel does not: it sends a small
request and gets data in the reply. Suricata cannot compare the two packets. Zeek
can, because it sees both events.

| | |
| --- | --- |
| **What it does** | Stores each echo request payload, compares it with the reply, raises a `Reply_Differs` notice |
| **Needs** | Zeek and `zkg`. Tested on Zeek 9.0.1, other versions not tested yet |
| **Origin** | Closes a limit listed in [ping-of-doom](https://github.com/gfnogueira/ping-of-doom) |

## Install

```sh
zkg install https://github.com/gfnogueira/zeek-icmp-mirror
```

Then run Zeek as usual, on a live interface or on a capture:

```sh
zeek -C -r capture.pcap packages
cat notice.log
```

You get one `IcmpMirror::Reply_Differs` notice per pair of hosts per hour. The
package has no build step, so `zkg` runs no code from this repo. If you do not have
Zeek installed, the same commands work in the `zeek/zeek` Docker image.

## Tests

```sh
./tests/run.sh
```

It builds two small captures, one normal ping and one tunnel, runs the package in
Docker and checks that only the tunnel raises a notice. CI runs the same script and
installs the package with `zkg`.

## Status

| Step | State |
| --- | --- |
| Script in `scripts/main.zeek` | Written |
| Run on the ping-of-doom capture (2502 packets) | Done: one `Reply_Differs` notice for the host pair (request 8 bytes, reply 140 bytes) |
| Run on normal echo, including 1400 byte payloads | Done on a synthetic pcap (`tests/make_pcap.py`): no notice |
| Run on a real ping capture from a laptop (macOS) | Done: 25 pings to 1.1.1.1 and 8.8.8.8, payloads of 56, 1000 and 1400 bytes, no notice. The Python detector in ping-of-doom marks the large ones as `notice` on size |
| Measure false positives | Not done |
| Install with `zkg` | Done, from the GitHub repo, on Zeek 9.0.1 in Docker |
| List in the package index | Not done |

## Use it on your own machines only

> Run this on traffic you are allowed to inspect.

MIT
