"""Writes the lists in the formats of the different clients."""

import hashlib
import json
import subprocess

import dat


def lines(path, values):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(f"{value}\n" for value in values), encoding="utf-8", newline="\n")


def classical(rules, networks, resolve=""):
    """Clash, Surge, Shadowrocket and Loon rule lines."""
    names = {"domain": "DOMAIN-SUFFIX", "full": "DOMAIN", "keyword": "DOMAIN-KEYWORD"}
    for kind, value in rules:
        if kind in names:  # these clients have no common regular expression rule
            yield f"{names[kind]},{value}"
    for net in networks:
        yield f"{'IP-CIDR' if net.version == 4 else 'IP-CIDR6'},{net}{resolve}"


def sing_box_source(rules=(), networks=()):
    keys = {"domain": "domain_suffix", "full": "domain", "keyword": "domain_keyword", "regexp": "domain_regex"}
    rule = {}
    for kind, value in rules:
        rule.setdefault(keys[kind], []).append(value)
    if networks:
        rule["ip_cidr"] = [str(net) for net in networks]
    return {"version": 2, "rules": [rule]}


def mikrotik(code, ipv4, ipv6):
    for family, nets in (("ip", ipv4), ("ipv6", ipv6)):
        yield f"/{family} firewall address-list"
        yield f"remove [find list=direct-{code}]"
        for net in nets:
            yield f"add list=direct-{code} address={net}"


def convert(binary, *command):
    subprocess.run([binary, *map(str, command)], check=True, stdout=subprocess.DEVNULL)


def write_country(dist, code, result, sing_box, mihomo):
    networks = result["ipv4"] + result["ipv6"]
    sets = {f"{code}": result["domains"]}
    if result["exceptions"]:
        sets[f"{code}-exceptions"] = result["exceptions"]
    for name, rules in sets.items():
        lines(dist / "text" / f"{name}-domains.txt", (f"{kind}:{value}" for kind, value in rules))
        source = dist / "sing-box" / f"geosite-{name}.json"
        source.parent.mkdir(exist_ok=True)
        source.write_text(json.dumps(sing_box_source(rules)), encoding="utf-8")
        if sing_box:
            convert(sing_box, "rule-set", "compile", "--output", source.with_suffix(".srs"), source)
        plain = dist / "mihomo" / f"geosite-{name}.txt"
        lines(plain, (("+." if kind == "domain" else "") + value
                      for kind, value in rules if kind in ("domain", "full")))
        if mihomo:
            convert(mihomo, "convert-ruleset", "domain", "text", plain, plain.with_suffix(".mrs"))

    lines(dist / "text" / f"{code}-ipv4.txt", result["ipv4"])
    lines(dist / "text" / f"{code}-ipv6.txt", result["ipv6"])
    source = dist / "sing-box" / f"geoip-{code}.json"
    source.write_text(json.dumps(sing_box_source(networks=networks)), encoding="utf-8")
    if sing_box:
        convert(sing_box, "rule-set", "compile", "--output", source.with_suffix(".srs"), source)
    plain = dist / "mihomo" / f"geoip-{code}.txt"
    lines(plain, networks)
    if mihomo:
        convert(mihomo, "convert-ruleset", "ipcidr", "text", plain, plain.with_suffix(".mrs"))

    lines(dist / "clash" / f"{code}.yaml",
          ["payload:", *(f"  - {rule}" for rule in classical(result["domains"], networks))])
    lines(dist / "surge" / f"{code}.list", classical(result["domains"], networks, ",no-resolve"))
    lines(dist / "nginx" / f"{code}.conf", (f"allow {net};" for net in networks))
    lines(dist / "mikrotik" / f"{code}.rsc", mikrotik(code, result["ipv4"], result["ipv6"]))
    amnezia = dist / "amnezia" / f"{code}-ipv4.json"
    amnezia.parent.mkdir(exist_ok=True)
    amnezia.write_text(json.dumps([{"hostname": str(net), "ip": ""} for net in result["ipv4"]], indent=2) + "\n",
                       encoding="utf-8")


def write_all(dist, config, sources, results, pick, sing_box, mihomo):
    # The full files start from the Iranian ones, which carry every v2fly
    # category, every country's addresses and the advertising and malware lists.
    geosite, geoip = dict(sources["iran"]["geosite"]), dict(sources["iran"]["geoip"])
    for reference in config["extra_geosite"]:
        code = reference.split(":", 1)[1]
        geosite[code] = pick(sources, "geosite", reference)
    for reference in config["extra_geoip"]:
        code = reference.split(":", 1)[1]
        geoip[code] = pick(sources, "geoip", reference)

    direct_sites, direct_ips = {}, {}
    for code, spec in config["countries"].items():
        result, category = results[code], spec["category"]
        direct_sites[category] = dat.domain_entry(category, result["domains"])
        if result["exceptions"]:
            name = f"{category}-exceptions"
            direct_sites[name] = dat.domain_entry(name, result["exceptions"])
        direct_ips[code] = dat.network_entry(code, result["ipv4"] + result["ipv6"])
        write_country(dist, code, result, sing_box, mihomo)

    dat.write(dist / "geosite.dat", {**geosite, **direct_sites})
    dat.write(dist / "geoip.dat", {**geoip, **direct_ips})
    dat.write(dist / "geosite-direct.dat", direct_sites)
    dat.write(dist / "geoip-direct.dat", direct_ips)
    for path in sorted(dist.glob("*.dat")):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        path.with_name(path.name + ".sha256sum").write_text(f"{digest}  {path.name}\n")
