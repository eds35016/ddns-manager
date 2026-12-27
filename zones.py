"""The managed Cloudflare domains (config key ``cloudflare_zones``).

Cloudflare calls a domain a "zone"; the GUI says "domain", the code follows
Cloudflare. Each entry is a dict:

    id                  Cloudflare Zone ID
    name                domain name ("" until it has been looked up)
    api_token           only set for a domain the shared token doesn't cover
    tracked_record_ids  A/AAAA record IDs kept updated with the public IP
"""

import cloudflare_client as cf
import config_store


def all_zones(config):
    return config.get("cloudflare_zones") or []


def find(config, zone_id):
    return next((z for z in all_zones(config) if z["id"] == zone_id), None)


def token_for(config, zone):
    """The domain's own token, or the shared one."""
    return zone.get("api_token") or config.get("cloudflare_api_token") or ""


def connected(config):
    """Domains that have a token to work with."""
    return [z for z in all_zones(config) if token_for(config, z)]


def tracking(config):
    """Connected domains with at least one record to keep updated."""
    return [z for z in connected(config) if z.get("tracked_record_ids")]


def tracked_count(config):
    return sum(len(z["tracked_record_ids"]) for z in tracking(config))


def label(zone):
    """What to call the domain in the GUI and in notifications."""
    return zone.get("name") or f"zone {zone['id'][:8]}…"


def owns(name, record_name):
    """True if record_name is the domain itself or something below it."""
    return record_name == name or record_name.endswith("." + name)


def lookup_name(token, zone_id, records):
    """The domain name behind a Zone ID, or "" if there's no way to tell.

    Reading the zone itself may need more than the DNS-only token this app
    recommends, so fall back to the domain all of its records sit under."""
    try:
        return cf.get_zone(token, zone_id)["name"]
    except cf.CloudflareError:
        names = {r["name"] for r in records}
        shortest = min(names, key=len, default="")
        # A lone "home.example.com" doesn't say where the domain starts.
        certain = len(names) > 1 or shortest.count(".") == 1
        return shortest if certain and all(owns(shortest, n) for n in names) \
            else ""


def ensure_name(config, zone, records):
    """Fill in the name of a domain that was saved without one, which is how
    the single domain of an older config arrives."""
    if zone.get("name"):
        return
    name = lookup_name(token_for(config, zone), zone["id"], records)
    if not name:
        return
    zone["name"] = name

    def edit(zones):
        for z in zones:
            if z["id"] == zone["id"] and not z.get("name"):
                z["name"] = name
    config_store.edit_zones(edit)
