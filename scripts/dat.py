"""Reads and writes the geosite.dat and geoip.dat files Xray and V2Ray use."""

import ipaddress

KINDS = ("keyword", "regexp", "domain", "full")


def _varint(data, at):
    value = shift = 0
    while True:
        byte = data[at]
        at += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, at
        shift += 7


def _fields(data):
    at = 0
    while at < len(data):
        key, at = _varint(data, at)
        wire = key & 7
        if wire == 0:
            value, at = _varint(data, at)
        elif wire == 2:
            size, at = _varint(data, at)
            value = data[at:at + size]
            if len(value) != size:
                raise ValueError("truncated .dat file")
            at += size
        else:
            raise ValueError(f"unexpected wire type {wire}")
        yield key >> 3, value


def _number(value):
    out = bytearray()
    while value > 127:
        out.append(value & 127 | 128)
        value >>= 7
    out.append(value)
    return bytes(out)


def _bytes(field, value):
    return _number(field << 3 | 2) + _number(len(value)) + value


def read(path):
    """Maps each lower-case category to its undecoded entry."""
    entries = {}
    for field, entry in _fields(memoryview(path.read_bytes())):
        if field != 1:
            continue
        code = next(bytes(value).decode() for number, value in _fields(entry) if number == 1)
        entries[code.lower()] = bytes(entry)
    return entries


def write(path, entries):
    path.write_bytes(b"".join(_bytes(1, entries[code]) for code in sorted(entries)))


def domains(entry):
    """The entry's rules as (kind, value) pairs."""
    rules = set()
    for number, value in _fields(memoryview(entry)):
        if number == 2:
            rule = dict(_fields(value))
            rules.add((KINDS[rule.get(1, 0)], bytes(rule[2]).decode().lower()
                       if rule.get(1, 0) != 1 else bytes(rule[2]).decode()))
    return rules


def networks(entry):
    result = []
    for number, value in _fields(memoryview(entry)):
        if number == 2:
            cidr = dict(_fields(value))
            result.append(ipaddress.ip_network((bytes(cidr[1]), cidr.get(2, 0))))
    return result


def domain_entry(code, rules):
    out = [_bytes(1, code.upper().encode())]
    for kind, value in rules:
        number = KINDS.index(kind)
        body = (b"\x08" + _number(number) if number else b"") + _bytes(2, value.encode())
        out.append(_bytes(2, body))
    return b"".join(out)


def network_entry(code, nets):
    out = [_bytes(1, code.upper().encode())]
    for net in nets:
        out.append(_bytes(2, _bytes(1, net.network_address.packed) + b"\x10" + _number(net.prefixlen)))
    return b"".join(out)
