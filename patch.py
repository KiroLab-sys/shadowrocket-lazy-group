#!/usr/bin/env python3
"""Daily patch for Shadowrocket lazy_group.conf.

Fetch upstream johnshall/Shadowrocket-ADBlock-Rules-Forever lazy_group.conf
(daily rebuild ~08:00 Beijing; rule source was blackmatrix7/ios_rule_script
until 2026-12-01, switched to SynlenceLab/SynlenceRule on 2026-12-02 —
ke agreed 2026-12-02 to update the Facebook rule URL to the new source),
apply ke's confirmed customisations, write lazy-copy.conf.

Confirmed customisations (ke, 2026-11-30):
  Screenshot 5 (verified line-for-line against lazy-copy.conf):
    dns-server, fallback-dns-server, hijack-dns, proxy-dns-server,
    *.apple.com / *.icloud.com in [Host]
  Plus proxy groups (ke tapped "截图5处 + 分组那些也保留"):
    AI -> url-test ISP-ISP, YouTube -> url-test OVO 新加坡,
    TikTok / Telegram / PayPal -> VOLINK XHTTP,
    Facebook -> Facebook，wp VOLINK XHTTP,
    Facebook RULE-SET policy FACEBOOK -> FACEBOOK，WP
  ipv6: upstream true -> false (ke's file originally had "fales", a typo
    for false; ke fixed it locally to false on 2026-11-30, and the
    script enforces false)
  MITM: upstream has NO ca-passphrase / ca-p12 / enable. ke's own
    Shadowrocket MITM certificate lives in his lazy-copy.conf.
    2026-11-30 13:21 ke agreed to make the repo PUBLIC so his phone
    can pull it with no token. A public repo MUST NOT contain the
    certificate: the script therefore writes only "enable = true"
    (ke's custom setting, so the phone uses the CA already installed
    on it) and NEVER writes ca-passphrase / ca-p12 into the public
    file. The full cert backup stays only in
    ~/workspace/user/files/lazy-copy.conf (ke's original) — never
    push that file, and never let the public repo's git history
    contain it: the repo was recreated clean on 2026-11-30 for this.
    If upstream ever gains a ca-p12 line, the script flags it and
    exits non-zero instead of shipping it.
  Standing rule (ke, 2026-11-30): ke's customised version is the
    standard; everything else follows the author's upstream. ke's
    custom changes must always be retained, never overwritten by
    upstream. If upstream makes a big change (a proxy group / rule
    set added or removed, a section renamed, a customised line's
    structure changed so the patch no longer matches, or a large
    diff vs the previous day), tell ke about it prominently in the
    daily delivery instead of shipping it silently. The script exits
    non-zero and sends nothing if any custom replacement no longer
    matches upstream.
  update-url: left as upstream has it (upstream file has none; the
    update-url in ke's local files was added by Shadowrocket on export).
    If a personal repo is created later, set --update-url to its raw URL.
"""
import argparse
import datetime
import re
import shutil
import sys
import urllib.request
from pathlib import Path

UPSTREAM_URLS = [
    "https://raw.githubusercontent.com/johnshall/Shadowrocket-ADBlock-Rules-Forever/release/lazy_group.conf",
    "https://johnshall.github.io/Shadowrocket-ADBlock-Rules-Forever/lazy_group.conf",
]
WORKDIR = Path(__file__).resolve().parent
USER_COPY = Path.home() / "workspace/user/files/lazy-copy.conf"

# (pattern, replacement, label) - applied in order, exactly one match each
REPLACEMENTS = [
    (r"^dns-server = .*$",
     "dns-server = https://1.1.1.1/dns-query#proxy", "dns-server"),
    (r"^fallback-dns-server = .*$",
     "fallback-dns-server = https://1.0.0.1/dns-query#proxy", "fallback-dns-server"),
    (r"^ipv6 = .*$",
     "ipv6 = false", "ipv6 (fales typo corrected to false)"),
    (r"^hijack-dns = .*$",
     "hijack-dns = :53", "hijack-dns"),
    (r"^#? ?proxy-dns-server =.*$",
     "proxy-dns-server = https://223.5.5.5/dns-query", "proxy-dns-server"),
    (r"^\*\.apple\.com = .*$",
     "*.apple.com = server:https://223.5.5.5/dns-query", "*.apple.com"),
    (r"^\*\.icloud\.com = .*$",
     "*.icloud.com = server:https://223.5.5.5/dns-query", "*.icloud.com"),
    (r"^AI = .*$",
     "AI = url-test,ISP-ISP,policy-select-name=ISP-ISP,interval=600,tolerance=100,timeout=5,url=http://www.gstatic.com/generate_204", "Proxy Group AI"),
    (r"^YouTube = .*$",
     "YouTube = url-test,OVO,use=true,interval=600,tolerance=100,timeout=5,url=http://www.gstatic.com/generate_204,policy-regex-filter=新加坡", "Proxy Group YouTube"),
    (r"^TikTok = .*$",
     "TikTok = select,VOLINK,use=true,policy-select-name=XHTTP", "Proxy Group TikTok"),
    (r"^Telegram = .*$",
     "Telegram = select,VOLINK,use=true,policy-select-name=XHTTP", "Proxy Group Telegram"),
    (r"^Facebook = .*$",
     "Facebook，wp = select,VOLINK,use=true,policy-select-name=XHTTP", "Proxy Group Facebook"),
    (r"^PayPal = .*$",
     "PayPal = select,VOLINK,use=true,policy-select-name=XHTTP", "Proxy Group PayPal"),
    (r"^RULE-SET,https://raw\.githubusercontent\.com/SynlenceLab/SynlenceRule/main/Rules/Shadowrocket/Facebook/Facebook\.list,FACEBOOK$",
     "RULE-SET,https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/Shadowrocket/Facebook/Facebook.list,FACEBOOK，WP", "Rule Facebook"),
]


def fetch_upstream():
    last_err = None
    for url in UPSTREAM_URLS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=30) as r:
                data = r.read().decode("utf-8")
            if "[General]" in data and "[Proxy Group]" in data and "[Rule]" in data:
                return url, data
            last_err = f"{url}: missing expected sections"
        except Exception as e:  # noqa: BLE001
            last_err = f"{url}: {e}"
    raise RuntimeError(f"upstream fetch failed: {last_err}")


def get_mitm_from_user_copy():
    text = USER_COPY.read_text(encoding="utf-8")
    m = re.search(r"\[MITM\](.*?)(?=\n\[|\Z)", text, re.S)
    if not m:
        raise RuntimeError("no [MITM] section in user's lazy-copy.conf")
    block = m.group(1)
    out = {}
    for key in ("ca-passphrase", "ca-p12", "enable"):
        mm = re.search(rf"^{key} = (.*)$", block, re.M)
        if not mm:
            raise RuntimeError(f"MITM {key} missing in user's lazy-copy.conf")
        out[key] = mm.group(1).strip()
    return out


def apply_patch(text, mitm=None):
    applied = []
    missing = []
    for pattern, replacement, label in REPLACEMENTS:
        new_text, n = re.subn(pattern, replacement, text, count=1, flags=re.M)
        if n == 1:
            text = new_text
            applied.append(label)
        else:
            missing.append(label)
    # MITM: public repo — never write the certificate. Keep only
    # "enable = true" so the phone uses the CA already installed on it.
    if "ca-p12 = " in text:
        # upstream unexpectedly has a cert - do not ship it, flag it
        missing.append("MITM (upstream already has ca-p12, left untouched)")
    else:
        text, n = re.subn(r"^(\[MITM\]\n)", r"\1enable = true\n", text, count=1, flags=re.M)
        if n == 1:
            applied.append("MITM enable=true (cert NOT published)")
        else:
            missing.append("MITM section not found")
    return text, applied, missing


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(WORKDIR / "lazy-copy.conf"))
    ap.add_argument("--upstream-out", default=str(WORKDIR / "upstream-lazy_group.conf"))
    args = ap.parse_args()

    url, upstream = fetch_upstream()
    # Archive yesterday's files first, so a big upstream change can be diffed
    archive = WORKDIR / "archive"
    archive.mkdir(exist_ok=True)
    today = datetime.date.today().isoformat()
    for p, prefix in ((args.upstream_out, "upstream"), (args.out, "lazy-copy")):
        old = Path(p)
        if old.exists():
            stamp = datetime.date.fromtimestamp(old.stat().st_mtime).isoformat()
            shutil.copy(old, archive / f"{prefix}-{stamp}.conf")
    Path(args.upstream_out).write_text(upstream, encoding="utf-8")
    patched, applied, missing = apply_patch(upstream)
    Path(args.out).write_text(patched, encoding="utf-8")

    print(f"upstream: {url} ({len(upstream.splitlines())} lines)")
    print(f"patched: {args.out} ({len(patched.splitlines())} lines)")
    print(f"applied ({len(applied)}): {', '.join(applied)}")
    if missing:
        print(f"MISSING ({len(missing)}): {', '.join(missing)}", file=sys.stderr)
        sys.exit(2)
    print("OK: all replacements applied")


if __name__ == "__main__":
    main()
