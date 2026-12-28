"""Builds the direct-routing lists of every country in countries.json.

  data/<cc>/   the lists as text, committed, so a project can pin a commit
  dist/        every format, published as a release

Nothing in data/ changes unless every country passes its checks.
"""

import argparse
import concurrent.futures
import datetime
import hashlib
import ipaddress
import json
from pathlib import Path
import shutil
import sys
import tempfile
import time
import urllib.request

import dat
import formats

ROOT = Path(__file__).resolve().parents[1]
FILES = ("domains", "ipv4", "ipv6")


def fetch(url):
    with urllib.request.urlopen(url, timeout=120) as response:
        return response.read()


def download(repo, name, folder):
    """Downloads one release file and checks it against its published SHA-256."""
    base = f"https://github.com/{repo}/releases/latest/download/{name}"
    path = folder / name
    for attempt in range(3):
        try:
            # A release published between the two requests shows up as a mismatch.
            expected = fetch(base + ".sha256sum").split()[0].decode().lower()
            if not path.exists() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
                path.write_bytes(fetch(base))
            if hashlib.sha256(path.read_bytes()).hexdigest() == expected:
                return expected
            error = ValueError(f"{base}: SHA-256 mismatch")
        except OSError as problem:
            error = problem
        time.sleep(5 * (attempt + 1))
    raise error


def load_sources(config, cache):
    jobs = {}
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        for source, spec in config["sources"].items():
            folder = cache / source
            folder.mkdir(parents=True, exist_ok=True)
            for name in spec["files"]:
                jobs[source, name] = pool.submit(download, spec["repo"], name, folder)
        hashes = {key: job.result() for key, job in jobs.items()}
    return {
        source: {"geosite": dat.read(cache / source / "geosite.dat"),
                 "geoip": dat.read(cache / source / "geoip.dat"),
                 "sha256": {name: hashes[source, name] for name in spec["files"]}}
        for source, spec in config["sources"].items()
    }


def pick(sources, kind, reference):
    source, category = reference.split(":", 1)
    try:
        return sources[source][kind][category]
    except KeyError:
        raise ValueError(f"{reference}: not in the {kind}.dat of {source}") from None


def read_custom(path):
    """Hand-written rules: one domain a line, '#' comments, optional 'full:' prefix."""
    rules = set()
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.split("#", 1)[0].strip().lower()
            if line:
                kind, _, value = line.rpartition(":")
                if kind not in ("", "full", "domain"):
                    raise ValueError(f"{path}: unsupported rule {line!r}")
                rules.add((kind or "domain", value))
    return rules


def parents(domain):
    labels = domain.split(".")
    return (".".join(labels[at:]) for at in range(1, len(labels)))


def suffixes(rules):
    return {value for kind, value in rules if kind == "domain"}


def covers(rules, domain, tails=None):
    tails = suffixes(rules) if tails is None else tails
    return ("full", domain) in rules or domain in tails or any(p in tails for p in parents(domain))


def prune(rules):
    """Drops the names a suffix rule already covers, and sorts."""
    tails = suffixes(rules)
    return sorted(
        (kind, value) for kind, value in rules
        if kind in ("keyword", "regexp") or
        (not any(p in tails for p in parents(value)) and not (kind == "full" and value in tails))
    )


def country_domains(sources, spec, custom):
    """The direct rules, and the blocked names those rules would wrongly send direct."""
    rules, blocked, keep = set(), set(), set()
    for reference in spec["domains"]:
        rules |= dat.domains(pick(sources, "geosite", reference))
    for reference in spec.get("blocked", []):
        blocked |= dat.domains(pick(sources, "geosite", reference))
    for reference in spec.get("blocked_keep", []):
        keep |= dat.domains(pick(sources, "geosite", reference))
    keep |= read_custom(custom / "direct.txt")
    rules |= read_custom(custom / "direct.txt")
    excluded = read_custom(custom / "exclude.txt")

    kept, tails = suffixes(keep), suffixes(blocked | excluded)
    # Only a name in `keep` itself outranks a block. A bare top-level domain
    # there must not wave through every blocked site under it.
    kept = {name for name in kept if "." in name}
    drop = {rule for rule in rules
            if rule[0] in ("domain", "full") and not covers(keep, rule[1], kept)
            and covers(blocked | excluded, rule[1], tails)}
    drop |= {rule for rule in rules if rule[1] in {value for _, value in excluded}}
    rules -= drop
    direct = suffixes(rules)
    exceptions = {rule for rule in blocked | excluded
                  if rule[0] in ("domain", "full") and covers(rules, rule[1], direct)
                  and not covers(keep, rule[1], kept)}
    return prune(rules), prune(exceptions)


def country_networks(sources, spec):
    nets = [net for reference in spec["ips"] for net in dat.networks(pick(sources, "geoip", reference))]
    return tuple(list(ipaddress.collapse_addresses(n for n in nets if n.version == version))
                 for version in (4, 6))


def check(code, spec, config, result, previous):
    """Every reason this country's lists must not be published."""
    problems = []
    rules = set(result["domains"])
    tails = suffixes(rules)
    networks = result["ipv4"] + result["ipv6"]
    inside = lambda ip: any(ipaddress.ip_address(ip) in net for net in networks)
    for name in FILES:
        count, least = len(result[name]), spec["min"][name]
        if count < least:
            problems.append(f"{code}: {count} {name} rules, expected at least {least}")
        before = previous.get(name, 0)
        if count < before * (100 - config["max_drop_percent"]) / 100:
            problems.append(f"{code}: {name} fell from {before} to {count}")
    for domain in config["never_direct"]:
        if covers(rules, domain, tails):
            problems.append(f"{code}: {domain} would go direct")
    for domain in spec["direct"]:
        if not covers(rules, domain, tails):
            problems.append(f"{code}: {domain} is missing")
    for ip in config["never_direct_ips"]:
        if inside(ip):
            problems.append(f"{code}: {ip} would go direct")
    for ip in spec["direct_ips"]:
        if not inside(ip):
            problems.append(f"{code}: {ip} is missing")
    return problems


def write_lines(path, lines):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8", newline="\n")


def write_data(folder, results):
    for code, result in results.items():
        write_lines(folder / code / "domains.txt", (f"{k}:{v}" for k, v in result["domains"]))
        write_lines(folder / code / "ipv4.txt", result["ipv4"])
        write_lines(folder / code / "ipv6.txt", result["ipv6"])
        if result["exceptions"]:
            write_lines(folder / code / "exceptions.txt", (f"{k}:{v}" for k, v in result["exceptions"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--cache", type=Path, help="keep downloads here and reuse the ones still current")
    parser.add_argument("--data", type=Path, default=ROOT / "data")
    parser.add_argument("--dist", type=Path, default=ROOT / "dist")
    parser.add_argument("--allow-drop", action="store_true", help="accept lists that shrank a lot")
    parser.add_argument("--sing-box", help="sing-box binary, for .srs files")
    parser.add_argument("--mihomo", help="mihomo binary, for .mrs files")
    args = parser.parse_args()
    config = json.loads((ROOT / "countries.json").read_text(encoding="utf-8"))
    if args.allow_drop:
        config["max_drop_percent"] = 100
    manifest_path = args.data / "manifest.json"
    previous = json.loads(manifest_path.read_text())["countries"] if manifest_path.exists() else {}

    with tempfile.TemporaryDirectory() as temporary:
        sources = load_sources(config, args.cache or Path(temporary))

    results, problems = {}, []
    for code, spec in config["countries"].items():
        rules, exceptions = country_domains(sources, spec, ROOT / "custom" / code)
        ipv4, ipv6 = country_networks(sources, spec)
        results[code] = {"domains": rules, "exceptions": exceptions, "ipv4": ipv4, "ipv6": ipv6}
        problems += check(code, spec, config, results[code], previous.get(code, {}))
    if problems:
        sys.exit("Not published:\n  " + "\n  ".join(problems))

    shutil.rmtree(args.dist, ignore_errors=True)
    args.dist.mkdir(parents=True)
    formats.write_all(args.dist, config, sources, results, pick, args.sing_box, args.mihomo)

    staged = args.data.with_name(args.data.name + ".new")
    shutil.rmtree(staged, ignore_errors=True)
    write_data(staged, results)
    manifest = {
        "updated": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d"),
        "sources": {name: {"repo": spec["repo"], "sha256": sources[name]["sha256"]}
                    for name, spec in config["sources"].items()},
        "countries": {code: {name: len(result[name]) for name in (*FILES, "exceptions")}
                      for code, result in results.items()},
        "files": {str(path.relative_to(staged).as_posix()): hashlib.sha256(path.read_bytes()).hexdigest()
                  for path in sorted(staged.rglob("*.txt"))},
    }
    (staged / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    shutil.copy(staged / "manifest.json", args.dist)
    shutil.rmtree(args.data, ignore_errors=True)
    staged.rename(args.data)

    print("| Country | Domains | Exceptions | IPv4 | IPv6 |\n| --- | ---: | ---: | ---: | ---: |")
    for code, counts in manifest["countries"].items():
        print(f"| {config['countries'][code]['name']} | {counts['domains']} | {counts['exceptions']} "
              f"| {counts['ipv4']} | {counts['ipv6']} |")


if __name__ == "__main__":
    main()
