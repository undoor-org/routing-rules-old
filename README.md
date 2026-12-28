# Routing rules

Lists of the domains and IP addresses that should connect **directly**, without
the VPN, for people in **Iran, China, Russia and Turkey**. They are rebuilt every
week and published for Xray, sing-box, Clash/Mihomo, Surge, AmneziaVPN, MikroTik
and nginx.

[فارسی](#فارسی)

## Files

Links have the form
`https://raw.githubusercontent.com/undoor-org/routing-rules/release/<file>`.
Every weekly version also stays available under
[Releases](https://github.com/undoor-org/routing-rules/releases).

| File | For | Contents |
| --- | --- | --- |
| `geosite-direct.dat`, `geoip-direct.dat` | Xray, V2Ray | Only the direct lists of the four countries; small |
| `geosite.dat`, `geoip.dat` | Xray, V2Ray | Those lists, every v2fly category, every country's addresses, and the advertising and malware lists |
| `text/<cc>-domains.txt`, `-ipv4.txt`, `-ipv6.txt` | Anything | Plain text |
| `sing-box/geosite-<cc>.srs`, `geoip-<cc>.srs` | sing-box | Compiled rule sets, with the JSON source beside them |
| `mihomo/geosite-<cc>.mrs`, `geoip-<cc>.mrs` | Mihomo | Compiled rule sets, with the text source beside them |
| `clash/<cc>.yaml` | Clash, Mihomo | Classical rule provider |
| `surge/<cc>.list` | Surge, Shadowrocket, Loon | Rule list |
| `amnezia/<cc>-ipv4.json` | AmneziaVPN | Split tunnelling import |
| `mikrotik/<cc>.rsc` | RouterOS | Address list `direct-<cc>` |
| `nginx/<cc>.conf` | nginx | `allow` lines |

`<cc>` is `ir`, `cn`, `ru` or `tr`. Regular expression rules exist only in the
`.dat`, text and sing-box files.

## Xray categories

| Country | Domains | Addresses |
| --- | --- | --- |
| Iran | `geosite:category-ir` | `geoip:ir` |
| China | `geosite:cn` | `geoip:cn` |
| Russia | `geosite:category-ru` | `geoip:ru` |
| Turkey | `geosite:category-tr` | `geoip:tr` |

**Exceptions.** All of `.ru` is in the Russian list, but thousands of `.ru` sites
are blocked in Russia and do not open directly. They are in
`geosite:category-ru-exceptions` (`ru-exceptions` in the other formats). Put it
before the direct rule. The same sites can still match `geoip:ru`, so the order
matters there too:

```json
[
  { "domain": ["geosite:category-ru-exceptions"], "outboundTag": "proxy" },
  { "domain": ["geosite:category-ru"], "outboundTag": "direct" },
  { "ip": ["geoip:ru"], "outboundTag": "direct" }
]
```

## Pinning a version

`data/` on the `main` branch holds the lists as text, with the source hashes and
rule counts in `data/manifest.json`. It is committed, never force-pushed, so a
project can pin a commit (for example as a git submodule) and build offline.

## Sources

| Country | Domains | Addresses |
| --- | --- | --- |
| Iran | [FDeghy/Iran-v2ray-rules](https://github.com/FDeghy/Iran-v2ray-rules) | the same |
| China | [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) | the same |
| Russia | [runetfreedom/russia-v2ray-rules-dat](https://github.com/runetfreedom/russia-v2ray-rules-dat) | the same |
| Turkey | [`custom/tr/direct.txt`](custom/tr/direct.txt), kept by hand | Loyalsoldier/v2ray-rules-dat |

An update is published only when every download matches its SHA-256 and every
country passes its checks: enough rules, no sudden drop, known local sites
present, and no blocked or foreign service such as Telegram or Google in a
direct list. Otherwise the previous version stays.

## Changing the lists

- **Add or remove a domain:** edit `custom/<cc>/direct.txt` or `custom/<cc>/exclude.txt`.
- **Add a country:** add it to `countries.json`, with a `custom/<cc>/` folder if needed.
- **Build locally** (Python 3.9 or later, no packages): `python3 scripts/build.py --cache .cache`
- **Test:** `python3 -m unittest discover -s tests`

## License

[GPL-3.0](LICENSE). This is a modified fork of
[FDeghy/Iran-v2ray-rules](https://github.com/FDeghy/Iran-v2ray-rules), itself a
fork of [Chocolate4U/Iran-v2ray-rules](https://github.com/Chocolate4U/Iran-v2ray-rules).
Since December 2026 it combines the published files of the projects above instead
of building from their raw sources. Thanks to them and to
[v2fly/domain-list-community](https://github.com/v2fly/domain-list-community),
[iran-hosted-domains](https://github.com/bootmortis/iran-hosted-domains) and
[dnsmasq-china-list](https://github.com/felixonmars/dnsmasq-china-list).

The upstream address data includes GeoLite2 data created by MaxMind, available
from [maxmind.com](https://www.maxmind.com), and IP2Location LITE data available
from [lite.ip2location.com](https://lite.ip2location.com).

## فارسی

<div dir="rtl">

لیست دامنه‌ها و آی‌پی‌هایی که در **ایران، چین، روسیه و ترکیه** باید مستقیم و بدون VPN باز شوند. لیست‌ها هر هفته ساخته می‌شوند و برای Xray، ‏sing-box، ‏Clash، ‏Surge، ‏AmneziaVPN، میکروتیک و nginx آماده‌اند.

- فقط لیست‌های مستقیم، با حجم کم: `geosite-direct.dat` و `geoip-direct.dat`
- فایل کامل با همهٔ دسته‌ها: `geosite.dat` و `geoip.dat`
- برای ایران در Xray از `geosite:category-ir` و `geoip:ir` استفاده کنید.
- برای پیشنهاد دامنه، فایل `custom/ir/direct.txt` را ویرایش کنید و Pull Request بفرستید.

</div>
