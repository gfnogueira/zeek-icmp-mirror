#!/bin/sh
# Runs the package on two generated captures and checks the result.
# Needs Docker and the zeek/zeek image.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

zeek() {  # zeek <capture>, run inside a scratch directory
  docker run --rm -v "$here/../scripts:/pkg:ro" -v "$work:/data" -w /data/run \
    zeek/zeek:latest zeek -C -r "/data/$1" /pkg/__load__.zeek
}

check() {  # check <mode> <expect>
  mkdir -p "$work/run" && rm -rf "$work"/run/*
  python3 "$here/make_pcap.py" "$1" "$work/$1.pcap"
  zeek "$1.pcap" >/dev/null
  if [ "$2" = notice ]; then
    grep -q "IcmpMirror::Reply_Differs" "$work/run/notice.log" || { echo "FAIL $1: no notice"; exit 1; }
  else
    [ ! -e "$work/run/notice.log" ] || { echo "FAIL $1: unexpected notice"; exit 1; }
  fi
  echo "ok   $1"
}

check normal none
check tunnel notice
