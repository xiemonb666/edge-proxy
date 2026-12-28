"""Shared allowlist for the generated profile and optional local calibrator."""


def rulesets():
    # Both Verge/Mihomo and Clash Mi can load a named MRS provider even if
    # their GUI has never populated local GeoSite or MMDB databases.
    base = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/"
    providers = {}
    for tag, rule, behavior in (
        ("SitesCN", "geosite/cn", "domain"),
        ("IPCN", "geoip/cn", "ipcidr"),
        ("SitesPrivate", "geosite/private", "domain"),
        ("SitesWorld", "geosite/geolocation-!cn", "domain"),
    ):
        providers[tag] = {
            "type": "http",
            "behavior": behavior,
            "format": "mrs",
            "url": base + rule + ".mrs",
            "path": "./rules/edge-" + tag + ".mrs",
            "interval": 604800,
            "proxy": "AnyTLS · Dual",
        }
    return providers
