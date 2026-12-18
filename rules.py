"""Risk rules. Each returns points and a reason; tune the numbers here."""
from datetime import timedelta

WINDOW = timedelta(minutes=10)
ALERT_AT, VERIFY_AT = 30, 60


def assess(db, user_id, username, ip, device, country, success, now):
    since = (now - WINDOW).isoformat()
    hits = []

    fails = db.execute(
        "SELECT COUNT(*) FROM events WHERE username=? AND success=0 AND ts>=?",
        (username, since)).fetchone()[0]
    if not success:
        fails += 1
    if fails >= 5:
        hits.append((40, f"{fails} failed attempts in 10 minutes"))
        if success:
            hits.append((30, "Correct password after repeated failures"))

    targets = {r[0] for r in db.execute(
        "SELECT DISTINCT username FROM events WHERE ip=? AND success=0 AND ts>=?",
        (ip, since))}
    if not success:
        targets.add(username)
    if len(targets) >= 4:
        hits.append((40, f"One IP failed on {len(targets)} accounts"))

    # History-based rules only apply once a password was right and history exists.
    if success and user_id:
        past = db.execute(
            "SELECT ts, device, country FROM events WHERE user_id=? AND success=1 "
            "AND status='allowed' ORDER BY ts DESC LIMIT 50", (user_id,)).fetchall()
        if past:
            if device not in {p["device"] for p in past}:
                hits.append((20, "New device or browser"))
            known = {p["country"] for p in past if p["country"]}
            if country and known and country not in known:
                hits.append((25, f"New country: {country}"))
            # Simplified impossible travel: country changed within one hour.
            last = past[0]
            if (country and last["country"] and country != last["country"]
                    and last["ts"] >= (now - timedelta(hours=1)).isoformat()):
                hits.append((40, "Impossible travel"))
            hours = [int(p["ts"][11:13]) for p in past]
            if len(hours) >= 10 and all(
                    min(abs(now.hour - h), 24 - abs(now.hour - h)) > 4 for h in hours):
                hits.append((10, "Unusual time of day"))

    return sum(p for p, _ in hits), ", ".join(r for _, r in hits)
