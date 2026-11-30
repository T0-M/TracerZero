#!/usr/bin/env python3
"""Generate small test fixtures for the unit tests (no network needed).

  test-city.mmdb      GeoIP2-City style database for a few IPv4 networks
  test-asn.mmdb       GeoLite2-ASN style database
  test-city.mmdb.gz   gzip of the city database (DB-IP download format)
  test-city.tar.gz    tar.gz with GeoLite2-City_20261101/GeoLite2-City.mmdb
                      (MaxMind download format)

Usage: make_test_data.py <out_dir>
"""
import gzip
import io
import os
import struct
import sys
import tarfile


# --- MaxMind DB data section encoder --------------------------------------
def _ctrl(type_id, size):
    out = bytearray()
    if type_id <= 7:
        first = type_id << 5
        ext = b""
    else:
        first = 0
        ext = bytes([type_id - 7])
    if size < 29:
        out.append(first | size)
        out += ext
    elif size < 29 + 256:
        out.append(first | 29)
        out += ext
        out.append(size - 29)
    elif size < 285 + 65536:
        out.append(first | 30)
        out += ext
        out += struct.pack(">H", size - 285)
    else:
        out.append(first | 31)
        out += ext
        out += struct.pack(">I", size - 65821)[1:]
    return bytes(out)


def _uint(type_id, v):
    b = v.to_bytes((v.bit_length() + 7) // 8, "big") if v else b""
    return _ctrl(type_id, len(b)) + b


def enc(v):
    if isinstance(v, bool):
        return _ctrl(14, 1 if v else 0)
    if isinstance(v, str):
        b = v.encode()
        return _ctrl(2, len(b)) + b
    if isinstance(v, float):
        return _ctrl(3, 8) + struct.pack(">d", v)
    if isinstance(v, tuple) and v[0] == "u16":
        return _uint(5, v[1])
    if isinstance(v, tuple) and v[0] == "u64":
        return _uint(9, v[1])
    if isinstance(v, int):
        return _uint(6, v)
    if isinstance(v, dict):
        out = _ctrl(7, len(v))
        for k, val in v.items():
            out += enc(k) + enc(val)
        return out
    if isinstance(v, list):
        out = _ctrl(11, len(v))
        for x in v:
            out += enc(x)
        return out
    raise TypeError(v)


def ip4(s):
    a, b, c, d = (int(x) for x in s.split("."))
    return (a << 24) | (b << 16) | (c << 8) | d


def build_mmdb(db_type, networks):
    """networks: list of (cidr, record dict). IPv4 only, record size 24."""
    data = bytearray()
    root = {}
    for cidr, rec in networks:
        net, plen = cidr.split("/")
        plen = int(plen)
        off = len(data)
        data += enc(rec)
        node = root
        n = ip4(net)
        for i in range(plen):
            bit = (n >> (31 - i)) & 1
            if i == plen - 1:
                node[bit] = ("data", off)
            else:
                nxt = node.get(bit)
                if not isinstance(nxt, dict):
                    nxt = {}
                    node[bit] = nxt
                node = nxt
    # number internal nodes breadth-first
    order, queue = [], [root]
    while queue:
        n = queue.pop(0)
        order.append(n)
        for bit in (0, 1):
            if isinstance(n.get(bit), dict):
                queue.append(n[bit])
    index = {id(n): i for i, n in enumerate(order)}
    node_count = len(order)

    def rec_val(r):
        if r is None:
            return node_count
        if isinstance(r, dict):
            return index[id(r)]
        return node_count + 16 + r[1]

    tree = bytearray()
    for n in order:
        for bit in (0, 1):
            tree += rec_val(n.get(bit)).to_bytes(3, "big")
    meta = {
        "binary_format_major_version": ("u16", 2),
        "binary_format_minor_version": ("u16", 0),
        "build_epoch": ("u64", 1764547200),  # 2025-12-01
        "database_type": db_type,
        "description": {"en": "TracerZero test database"},
        "ip_version": ("u16", 4),
        "languages": ["en"],
        "node_count": node_count,
        "record_size": ("u16", 24),
    }
    return bytes(tree) + b"\x00" * 16 + bytes(data) + b"\xab\xcd\xefMaxMind.com" + enc(meta)


CITY = [
    ("1.0.0.0/24", {
        "city": {"names": {"en": "Sydney"}},
        "country": {"iso_code": "AU", "names": {"en": "Australia"}},
        "location": {"latitude": -33.8688, "longitude": 151.2093},
    }),
    ("203.0.113.0/24", {
        "city": {"names": {"en": "Melbourne"}},
        "country": {"iso_code": "AU", "names": {"en": "Australia"}},
        "subdivisions": [{"names": {"en": "Victoria"}}],
        "location": {"latitude": -37.8136, "longitude": 144.9631},
    }),
    ("198.51.100.0/24", {
        "city": {"names": {"en": "Los Angeles"}},
        "country": {"iso_code": "US", "names": {"en": "United States"}},
        "location": {"latitude": 34.0522, "longitude": -118.2437},
    }),
    ("192.0.2.0/24", {
        "country": {"iso_code": "GB", "names": {"en": "United Kingdom"}},
        "location": {"latitude": 51.5072, "longitude": -0.1276},
    }),
]

ASN = [
    ("203.0.113.0/24", {"autonomous_system_number": 64500, "autonomous_system_organization": "Example ISP"}),
    ("198.51.100.0/24", {"autonomous_system_number": 64501, "autonomous_system_organization": "Example Transit"}),
]


def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    city = build_mmdb("DBIP-City-Lite", CITY)
    asn = build_mmdb("DBIP-ASN-Lite", ASN)
    open(os.path.join(out, "test-city.mmdb"), "wb").write(city)
    open(os.path.join(out, "test-asn.mmdb"), "wb").write(asn)
    with gzip.open(os.path.join(out, "test-city.mmdb.gz"), "wb") as f:
        f.write(city)
    with tarfile.open(os.path.join(out, "test-city.tar.gz"), "w:gz") as t:
        for name, payload in (("GeoLite2-City_20261101/LICENSE.txt", b"test licence\n"),
                              ("GeoLite2-City_20261101/GeoLite2-City.mmdb", city)):
            ti = tarfile.TarInfo(name)
            ti.size = len(payload)
            t.addfile(ti, io.BytesIO(payload))


if __name__ == "__main__":
    main()
