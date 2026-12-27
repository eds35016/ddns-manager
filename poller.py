"""DDNS poller: detect public IP changes, update tracked Cloudflare records,
notify via Discord webhook and email.

Cloudflare is optional: with no API token/domain/tracked records configured the
service runs in notification-only mode — IP changes still trigger Discord and
email alerts, they just don't update any DNS records.

Runs as a daemon thread. Sleeps on wake_event.wait(timeout=interval) so the
web GUI can wake it instantly ("Check Now", settings save) — this is what
makes config changes take effect without a service restart. A separate
stop_event signals shutdown.
"""

import ipaddress
import logging
import smtplib
import threading
import time
from email.message import EmailMessage

import requests

import cloudflare_client as cf
import config_store
import ip_history
import summary
import zones

log = logging.getLogger(__name__)

# Signals the poller to run a cycle immediately (Check Now / settings save).
wake_event = threading.Event()
# Signals the poller to exit.
stop_event = threading.Event()

IPV4_SOURCES = ["https://api.ipify.org", "https://ipv4.icanhazip.com"]
IPV6_SOURCES = ["https://api6.ipify.org", "https://ipv6.icanhazip.com"]

DISCORD_MESSAGE_LIMIT = 2000

# Set when something other than the public IP changed (startup, settings,
# tracked records): the next cycle compares every tracked record.
_needs_reconcile = True

# Domains whose last check failed. The fast path can't know what state their
# records were left in, so each cycle checks them again — and only them: one
# broken domain never causes the healthy ones to be re-checked or re-announced.
_retry_zone_ids = set()


def request_reconcile():
    """Ask the poller for a full reconcile on its next cycle, then wake it.

    Used by the web GUI whenever the tracked-record set or Cloudflare
    settings change, and by "Check now" — the public IP usually hasn't
    changed at those moments, so a plain wake would skip the records."""
    global _needs_reconcile
    _needs_reconcile = True
    wake_event.set()


def _fetch_ip(sources, family_check):
    """Try each source in order; return a validated IP string or None."""
    for url in sources:
        try:
            resp = requests.get(url, timeout=(5, 10))
            resp.raise_for_status()
            candidate = resp.text.strip()
            addr = ipaddress.ip_address(candidate)
            if family_check(addr):
                return str(addr)
            log.warning("%s returned wrong address family: %s", url, candidate)
        except (requests.RequestException, ValueError) as exc:
            log.debug("IP lookup via %s failed: %s", url, exc)
    return None


def get_public_ips():
    """Return (ipv4, ipv6); either may be None. Values are validated with
    ipaddress so a captive portal's HTML can never end up in a DNS record."""
    ipv4 = _fetch_ip(IPV4_SOURCES, lambda a: a.version == 4)
    ipv6 = _fetch_ip(IPV6_SOURCES, lambda a: a.version == 6)
    return ipv4, ipv6


def send_discord_notification(webhook_url, message, ping_user_ids=None):
    if ping_user_ids:
        mentions = " ".join(f"<@{uid}>" for uid in ping_user_ids)
        message = f"{mentions}\n{message}"
    if len(message) > DISCORD_MESSAGE_LIMIT:
        message = message[: DISCORD_MESSAGE_LIMIT - 25] + "\n… (message truncated)"
    resp = requests.post(webhook_url, json={"content": message}, timeout=(5, 10))
    resp.raise_for_status()


def send_email_notification(smtp_cfg, subject, body):
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = smtp_cfg["from_addr"]
    msg["To"] = ", ".join(smtp_cfg["to_addrs"])
    msg.set_content(body)

    host, port = smtp_cfg["host"], int(smtp_cfg["port"])
    security = smtp_cfg.get("security", "starttls")
    if security == "ssl":
        server = smtplib.SMTP_SSL(host, port, timeout=10)
    else:
        server = smtplib.SMTP(host, port, timeout=10)
    try:
        if security == "starttls":
            server.starttls()
        if smtp_cfg.get("username"):
            server.login(smtp_cfg["username"], smtp_cfg["password"])
        server.send_message(msg)
    finally:
        server.quit()


def build_notification_message(old_ipv4, new_ipv4, old_ipv6, new_ipv6, results):
    """One shared summary for both channels so they never disagree.

    An empty results list means notify-only mode (no Cloudflare records
    tracked) — the message then carries just the IP change itself. Without an
    IP change, records were only caught up with the current address (just
    tracked, or their domain is reachable again)."""
    changed = (new_ipv4 and old_ipv4 != new_ipv4) or \
              (new_ipv6 and old_ipv6 != new_ipv6)
    lines = ["**Public IP address change detected**" if changed or not results
             else "**DNS records updated to the current IP address**"]
    if new_ipv4 and old_ipv4 != new_ipv4:
        lines.append(f"IPv4: {old_ipv4 or 'unknown'} → {new_ipv4}")
    if new_ipv6 and old_ipv6 != new_ipv6:
        lines.append(f"IPv6: {old_ipv6 or 'unknown'} → {new_ipv6}")
    if not results:
        lines.append("")
        lines.append("No DNS records are set up for automatic updates "
                     "(notification-only mode).")
        return "\n".join(lines)
    lines.append("")
    ok = [r for r in results if r["ok"]]
    failed = [r for r in results if not r["ok"]]
    lines.append(f"DNS updates: {len(ok)} succeeded, {len(failed)} failed")
    for r in results:
        mark = "✅" if r["ok"] else "❌"
        detail = "" if r["ok"] else f" — {r['message']}"
        lines.append(f"{mark} {r['type']} {r['name']} → {r['ip']}{detail}")
    return "\n".join(lines)


def _redact_webhooks(text, webhooks):
    """Strip webhook URLs (their path is a secret token) from error text."""
    for url in webhooks:
        text = text.replace(url, "<discord webhook>")
        # requests often embeds just the path portion (e.g. "url: /api/webhooks/…")
        path = url.split("discord.com", 1)[-1].split("discordapp.com", 1)[-1]
        if path.startswith("/") and len(path) > len("/api/webhooks/"):
            text = text.replace(path, "/api/webhooks/<redacted>")
    return text


def _channels_for(config, key):
    """Per-channel enable flags for one notification type, as
    {"discord": bool, "email": bool}. Tolerates the pre-migration single
    boolean shape in case config.json was hand-edited."""
    value = config.get(key, True)
    if isinstance(value, dict):
        return {"discord": bool(value.get("discord", True)),
                "email": bool(value.get("email", True))}
    return {"discord": bool(value), "email": bool(value)}


def _union_channels(*channel_dicts):
    """OR together per-channel flag dicts (None entries are skipped) — used
    when one combined message covers several notification types."""
    union = {"discord": False, "email": False}
    for channels in channel_dicts:
        if channels:
            union = {c: union[c] or channels.get(c, False) for c in union}
    return union


def _notify(config, message, subject="DDNS: public IP change detected",
            channels=None):
    """Send to every Discord webhook and all email recipients independently;
    return per-channel status. One channel failing never blocks the other.

    channels ({"discord": bool, "email": bool}, default both) lets each
    notification type silence a channel. A silenced or unconfigured channel
    is left out of the returned status, so the dashboard keeps showing the
    result of the last channel actually attempted."""
    if channels is None:
        channels = {"discord": True, "email": True}
    status = {}
    plain = message.replace("**", "")

    webhooks = config.get("discord_webhook_urls") or []
    if webhooks and channels.get("discord"):
        sent = 0
        last_error = None
        webhook_urls = [w["url"] for w in webhooks]
        for w in webhooks:
            try:
                send_discord_notification(w["url"], message, w.get("ping_user_ids"))
                sent += 1
            except requests.RequestException as exc:
                # requests error text includes the webhook URL, whose path IS
                # the secret token — redact before logging or displaying.
                last_error = _redact_webhooks(str(exc), webhook_urls)
                log.error("Discord notification failed: %s", last_error)
        if sent == len(webhooks):
            status["discord"] = "sent" if sent == 1 else f"sent to {sent} webhooks"
        else:
            status["discord"] = f"failed ({sent}/{len(webhooks)} sent): {last_error}"

    smtp_cfg = config.get("smtp", {})
    to_addrs = smtp_cfg.get("to_addrs") or []
    if smtp_cfg.get("host") and to_addrs and channels.get("email"):
        try:
            send_email_notification(smtp_cfg, subject, plain)
            status["email"] = "sent" if len(to_addrs) == 1 \
                else f"sent to {len(to_addrs)} recipients"
        except (smtplib.SMTPException, OSError) as exc:
            log.error("Email notification failed: %s", exc)
            status["email"] = f"failed: {exc}"

    return status


IP_LOOKUP = "ip_lookup"
_ZONE_ALERT_PREFIX = "cloudflare:"


def _zone_alert(zone):
    """Every domain has its own alert, so a domain that has been failing for
    days can't mask a new problem with another one."""
    return _ZONE_ALERT_PREFIX + zone["id"]


def _describe_alert(config, kind):
    if kind == IP_LOOKUP:
        return "public IP lookup"
    zone = zones.find(config, kind[len(_ZONE_ALERT_PREFIX):])
    return f"Cloudflare API access for {zones.label(zone)}"


def _raise_alerts(config, problems):
    """Raise service-problem alerts ({kind: message}). Notifies only on the
    transition from healthy to failing, so a persistent outage alerts once,
    not every cycle. Whatever starts failing in the same cycle shares one
    notification: an expired token takes down all of its domains at once."""
    active = config_store.get_state().get("alerts", {})
    new = [kind for kind in problems if not active.get(kind)]
    config_store.update_state({"alerts": problems})
    channels = _channels_for(config, "notify_on_errors")
    if not new or not any(channels.values()):
        return
    for kind in new:
        log.warning("Service problem (%s): %s", kind, problems[kind])
    if len(new) == 1:
        problem = (f"{_describe_alert(config, new[0])} is failing.\n"
                   f"{problems[new[0]]}")
    else:
        problem = "\n".join(["several things are failing:"] + [
            f"• {_describe_alert(config, k)}: {problems[k]}" for k in new])
    notify_status = _notify(
        config,
        f"⚠️ **DDNS service problem** — {problem}\n"
        f"The service keeps retrying every cycle; you'll get a recovery "
        f"notice when it clears.",
        subject="DDNS: service problem detected",
        channels=channels,
    )
    config_store.update_state({"notify": notify_status})


def _clear_alerts(config, kinds):
    """Clear alerts; notify on the transition back to healthy."""
    active = config_store.get_state().get("alerts", {})
    recovered = [kind for kind in kinds if active.get(kind)]
    if not recovered:
        return
    config_store.update_state({"alerts": {kind: None for kind in recovered}})
    channels = _channels_for(config, "notify_on_errors")
    if not any(channels.values()):
        return
    log.info("Service problem resolved (%s)", ", ".join(recovered))
    if len(recovered) == 1:
        news = f"{_describe_alert(config, recovered[0])} is working again."
    else:
        news = "\n".join(["working again:"] + [
            f"• {_describe_alert(config, k)}" for k in recovered])
    notify_status = _notify(
        config, f"✅ **DDNS service recovered** — {news}",
        subject="DDNS: service recovered",
        channels=channels,
    )
    config_store.update_state({"notify": notify_status})


def _report_zones(config, tracking, checked, failures):
    """Bring the per-domain alerts and the dashboard's Cloudflare banner in
    line with this cycle. failures maps zone ID -> CloudflareError and covers
    every failing domain, since those are checked each cycle."""
    # Domains that were removed, or have nothing tracked any more, just stop
    # being a problem — that's not a recovery worth announcing.
    known = {_zone_alert(z) for z in tracking}
    stale = [kind for kind, message in config_store.get_state()["alerts"].items()
             if message and kind.startswith(_ZONE_ALERT_PREFIX)
             and kind not in known]
    config_store.update_state({
        "alerts": {kind: None for kind in stale},
        "cloudflare_auth_ok": not any(e.is_auth_error for e in failures.values()),
        "cloudflare_error": "; ".join(
            f"{zones.label(z)}: {failures[z['id']].message}"
            for z in tracking if z["id"] in failures) or None,
    })
    _clear_alerts(config, [_zone_alert(z) for z in checked
                           if z["id"] not in failures])
    _raise_alerts(config, {_zone_alert(z): failures[z["id"]].message
                           for z in checked if z["id"] in failures})


def _update_records(config, zone, records, ipv4, ipv6, results):
    """PATCH each of a domain's records to the current IP. Appends per-record
    results and updates per-record state as it goes; an auth error is raised,
    since the domain's remaining records would only hit it too."""
    token = zones.token_for(config, zone)
    now = time.time()

    for record in records:
        target_ip = ipv4 if record["type"] == "A" else ipv6
        rid, name, rtype = record["id"], record["name"], record["type"]
        if not target_ip:
            results.append({"id": rid, "name": name, "type": rtype, "ip": "n/a",
                            "ok": False,
                            "message": f"no public IPv{4 if rtype == 'A' else 6} address detected"})
            continue
        try:
            cf.patch_dns_record_content(token, zone["id"], rid, target_ip)
            results.append({"id": rid, "name": name, "type": rtype,
                            "ip": target_ip, "ok": True, "message": "updated"})
            config_store.update_state({"records": {rid: {
                "name": name, "type": rtype, "status": "ok",
                "message": f"updated to {target_ip}", "ts": now}}})
        except cf.CloudflareError as exc:
            log.error("Failed to update %s %s: %s", rtype, name, exc.message)
            results.append({"id": rid, "name": name, "type": rtype,
                            "ip": target_ip, "ok": False, "message": exc.message})
            config_store.update_state({"records": {rid: {
                "name": name, "type": rtype, "status": "error",
                "message": exc.message, "ts": now}}})
            if exc.is_auth_error:
                raise


def _check_zone(config, zone, ipv4, ipv6):
    """Compare one domain's tracked records with the current IP and update
    the ones that differ. Returns (results, error): the per-record results,
    and the CloudflareError that stopped the check, if any."""
    results = []
    try:
        records = cf.list_dns_records(zones.token_for(config, zone), zone["id"])
        zones.ensure_name(config, zone, records)
        tracked = [r for r in records if r["id"] in zone["tracked_record_ids"]
                   and r["type"] in ("A", "AAAA")]
        # Only touch records whose content actually differs.
        outdated = [r for r in tracked
                    if r.get("content") != (ipv4 if r["type"] == "A" else ipv6)]
        _note_current(r for r in tracked if r not in outdated)
        _update_records(config, zone, outdated, ipv4, ipv6, results)
    except cf.CloudflareError as exc:
        log.error("Cloudflare check failed for %s: %s",
                  zones.label(zone), exc.message)
        return results, exc
    return results, None


def _note_current(records):
    """Put records that needed no update on the dashboard too, unless what it
    says about them already holds."""
    listed = config_store.get_state().get("records", {})
    now = time.time()
    for r in records:
        if listed.get(r["id"], {}).get("message") not in (
                "already up to date", f"updated to {r['content']}"):
            config_store.update_state({"records": {r["id"]: {
                "name": r["name"], "type": r["type"], "status": "ok",
                "message": "already up to date", "ts": now}}})


def run_check_cycle(force_reconcile=False):
    """One full check/update/notify cycle. Never raises."""
    global _needs_reconcile, _retry_zone_ids
    # Taken before the config is read: a request that comes in while this
    # cycle runs stays pending for the next one.
    reconcile = force_reconcile or _needs_reconcile
    _needs_reconcile = False
    config = config_store.get_config()
    state = config_store.get_state()
    now = time.time()

    ipv4, ipv6 = get_public_ips()
    if not ipv4 and not ipv6:
        _needs_reconcile = _needs_reconcile or reconcile
        config_store.update_state({"last_check_ts": now})
        _raise_alerts(config, {
            IP_LOOKUP: "Could not determine the public IP address from any "
                       "lookup service — the internet connection may be down."})
        return
    _clear_alerts(config, [IP_LOOKUP])
    ip_history.record_check(ipv4, ipv6, now)

    old_ipv4, old_ipv6 = state.get("last_ipv4"), state.get("last_ipv6")
    ip_changed = (ipv4 and ipv4 != old_ipv4) or (ipv6 and ipv6 != old_ipv6)
    tracking = zones.tracking(config)
    to_check = tracking if ip_changed or reconcile else \
        [z for z in tracking if z["id"] in _retry_zone_ids]

    if not ip_changed and not reconcile and not to_check:
        config_store.update_state({
            "last_check_ts": now, "last_ipv4": ipv4 or old_ipv4,
            "last_ipv6": ipv6 or old_ipv6,
        })
        return

    if not tracking:
        # Notify-only mode: no Cloudflare records to update, but IP changes
        # are still announced. A first-ever sighting (no stored previous IP)
        # sets the baseline silently rather than alerting "unknown → X".
        v4_changed = bool(old_ipv4 and ipv4 and ipv4 != old_ipv4)
        v6_changed = bool(old_ipv6 and ipv6 and ipv6 != old_ipv6)
        changed = v4_changed or v6_changed
        updates = {"last_check_ts": now, "last_ipv4": ipv4 or old_ipv4,
                   "last_ipv6": ipv6 or old_ipv6}
        if changed:
            updates["last_change_ts"] = now
        config_store.update_state(updates)
        _retry_zone_ids = set()
        _report_zones(config, [], [], {})
        # Stays pending on purpose: if Cloudflare gets configured later, the
        # next cycle then reconciles records right away instead of waiting
        # for the next IP change.
        _needs_reconcile = True
        if changed:
            log.info("IP change detected (v4: %s → %s, v6: %s → %s); "
                     "no Cloudflare records tracked — notifying only",
                     old_ipv4, ipv4, old_ipv6, ipv6)
            channels = _union_channels(
                _channels_for(config, "notify_ipv4_changes") if v4_changed else None,
                _channels_for(config, "notify_ipv6_changes") if v6_changed else None)
            if any(channels.values()):
                message = build_notification_message(
                    old_ipv4, ipv4, old_ipv6, ipv6, [])
                config_store.update_state(
                    {"notify": _notify(config, message, channels=channels)})
        return

    results, failures = [], {}
    for zone in to_check:
        zone_results, error = _check_zone(config, zone, ipv4, ipv6)
        results += zone_results
        if error:
            failures[zone["id"]] = error
    _retry_zone_ids = set(failures)
    _report_zones(config, tracking, to_check, failures)

    if not results:
        updates = {"last_check_ts": now}
        # With Cloudflare out of reach for every domain, keep the old IP as
        # the baseline: the change is announced once it can be acted on.
        if len(failures) < len(to_check):
            updates.update(last_ipv4=ipv4, last_ipv6=ipv6)
        config_store.update_state(updates)
        return

    log.info("IP v4: %s → %s, v6: %s → %s; updated %d of %d record(s)",
             old_ipv4, ipv4, old_ipv6, ipv6,
             sum(r["ok"] for r in results), len(results))
    updates = {"last_check_ts": now, "last_ipv4": ipv4, "last_ipv6": ipv6}
    if ip_changed:
        updates["last_change_ts"] = now
    config_store.update_state(updates)

    # Per-family notification gate: an update touching only A records is an
    # IPv4 event, only AAAA an IPv6 event. If both families are involved, one
    # combined message goes to the union of their enabled channels.
    family_channels = {"A": _channels_for(config, "notify_ipv4_changes"),
                       "AAAA": _channels_for(config, "notify_ipv6_changes")}
    channels = _union_channels(*(family_channels[r["type"]] for r in results))
    if any(channels.values()):
        # Domains that couldn't be (fully) updated have an alert of their own;
        # name them here too, so "3 succeeded" can't read as "all done".
        results += [{"id": "-", "name": zones.label(z), "type": "Domain",
                     "ip": "not updated", "ok": False,
                     "message": failures[z["id"]].message}
                    for z in to_check if z["id"] in failures]
        message = build_notification_message(old_ipv4, ipv4, old_ipv6, ipv6, results)
        notify_status = _notify(
            config, message, channels=channels,
            subject="DDNS: public IP change detected" if ip_changed
            else "DDNS: DNS records updated")
        config_store.update_state({"notify": notify_status})


def check_summary_due(config):
    """Send the scheduled summary notification when it is due, and keep the
    next-run time in state up to date (recomputed whenever the schedule
    settings change — the settings save wakes the poller, so a new schedule
    takes effect immediately).

    next_summary_ts persists in state.json, so a summary that came due while
    the service was down fires on the first cycle after startup — unless the
    user turned catch-up off, in which case it's skipped and the next
    scheduled summary covers the gap."""
    scfg = config.get("summary") or {}
    state = config_store.get_state()
    if not scfg.get("enabled"):
        if state.get("next_summary_ts"):
            config_store.update_state({"next_summary_ts": None,
                                       "summary_schedule": None})
        return

    now = time.time()
    fingerprint = summary.schedule_fingerprint(scfg)
    next_ts = state.get("next_summary_ts")
    # Wall-clock validation only applies to future slots: a summary that
    # already came due while the service was down must keep flowing into the
    # catch-up logic below, even if the timezone changed in the meantime.
    if not next_ts or state.get("summary_schedule") != fingerprint \
            or (next_ts > now and not summary.matches_schedule(scfg, next_ts)):
        next_ts = summary.next_run_ts(scfg, now)
        config_store.update_state({"next_summary_ts": next_ts,
                                   "summary_schedule": fingerprint})
        log.info("Summary notification scheduled (%s); next at %s",
                 summary.describe_schedule(scfg),
                 time.strftime("%Y-%m-%d %H:%M", time.localtime(next_ts)))
        return
    if now < next_ts:
        return

    if not scfg.get("catch_up", True) and next_ts < summary.SERVICE_STARTED_TS:
        # The summary came due while the service was off and catch-up is
        # disabled: skip it rather than sending late. Advancing slot by slot
        # from the missed occurrence keeps the original cadence (matters for
        # bi-weekly); last_summary_ts stays put so the next summary still
        # covers the skipped period.
        new_next = next_ts
        while new_next <= now:
            new_next = summary.next_run_ts(scfg, new_next, just_sent=True)
        log.info("Summary was due at %s while the service was down — skipped "
                 "(catch-up is off); next at %s",
                 time.strftime("%Y-%m-%d %H:%M", time.localtime(next_ts)),
                 time.strftime("%Y-%m-%d %H:%M", time.localtime(new_next)))
        config_store.update_state({"next_summary_ts": new_next,
                                   "summary_schedule": fingerprint})
        return

    # Cover everything since the last summary; the very first one covers one
    # full period back.
    since = state.get("last_summary_ts") or (now - summary.period_seconds(scfg))
    new_next = summary.next_run_ts(scfg, now, just_sent=True)
    channels = {"discord": bool(scfg.get("discord", True)),
                "email": bool(scfg.get("email", True))}
    log.info("Sending %s summary (covering since %s)",
             summary.frequency_label(scfg),
             time.strftime("%Y-%m-%d %H:%M", time.localtime(since)))
    if any(channels.values()):
        message = summary.build_message(config, state, since, now,
                                        next_ts=new_next)
        notify_status = _notify(
            config, message,
            subject=f"DDNS: {summary.frequency_label(scfg)} summary",
            channels=channels)
        config_store.update_state({"notify": notify_status})
    config_store.update_state({"last_summary_ts": now,
                               "next_summary_ts": new_next,
                               "summary_schedule": fingerprint})


def poller_loop():
    """Main loop for the poller thread. First cycle is always a full
    reconcile against Cloudflare (the IP may have changed while the service
    was down)."""
    global _needs_reconcile
    log.info("Poller started")
    first = True
    while not stop_event.is_set():
        try:
            run_check_cycle(force_reconcile=first)
        except Exception:
            log.exception("Unexpected error in poll cycle")
            _needs_reconcile = True
        first = False

        config = config_store.get_config()
        try:
            check_summary_due(config)
        except Exception:
            log.exception("Unexpected error in summary check")

        timeout = max(15, int(config.get("poll_interval_seconds", 300)))
        if (config.get("summary") or {}).get("enabled"):
            next_ts = config_store.get_state().get("next_summary_ts")
            if next_ts:
                # Cap the sleep so the summary goes out at its scheduled
                # time, not up to a poll interval late.
                timeout = min(timeout, max(5, next_ts - time.time() + 1))
        wake_event.wait(timeout=timeout)
        wake_event.clear()
    log.info("Poller stopped")
