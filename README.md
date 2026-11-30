# shadowrocket-lazy-group

Shadowrocket lazy_group.conf, patched daily from johnshall upstream with my custom settings.

- Upstream: https://github.com/johnshall/Shadowrocket-ADBlock-Rules-Forever (lazy_group.conf, rebuilt daily ~08:00 Beijing, rules based on blackmatrix7/ios_rule_script)
- Customised version is the standard; everything else follows upstream.
- `lazy-copy.conf` is the patched file to use in Shadowrocket.
- `patch.py` applies the customisations (DNS, proxy groups, Facebook rule, ipv6=false, MITM cert preserved).
- Updated automatically every day at 08:30 Asia/Singapore.
