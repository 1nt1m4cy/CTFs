# NestCon 2026 — Ulfr Labs

Boot2root machines and challenges from NestCon 2026, played on the Ulfr Labs platform. Each writeup walks the full chain from first scan to both flags. Flags shown are per instance, so the strings in these notes come from my spawns and will not match another player's instance.

## Boot2Root — Linux

- [Broodmother](./broodmother.md) — medium. Plugin install, ERB injection, tar wildcard cron.
- [ASHENROOT](./ashenroot.md) — medium. LaTeX file read, D-Bus command injection, pyc hijack.
- [NimbusWorks](./nimbusworks.md) — hard. Race condition on a bonus claim, PHP deserialization, needrestart.
- [Crossfire](./crossfire.md) — hard. Ticket bot XSS, pickle deserialization, SUID format string.
- [REDBACK](./redback.md) — hard. SSRF into a blind gopher Redis channel, env poisoning, cap_setuid root.
- [Mnemosyne](./mnemosyne.md) — hard. Leaked signing key, HMAC signed RCE, SUID binary abuse.
- [Phantom](./phantom.md) — medium. Mail server box: whois hint, mailbox creds, cron mail processor eval.
- [Corvantis](./corvantis.md) — hard. CVE-2026-60004 in Gitea, hidden Jupyter, systemd drop-in.

## Boot2Root — Windows

- [Gravemoor](./gravemoor.md) — medium. AS-REP roast, Helpdesk shadow creds, user flag (root unsolved).
- [REGALIA](./regalia.md) — medium. SQLi in a PHP portal, AS-REP roast, service hijack.

## Challenges

- [Ntikuma Codes](./ntikuma.md) — web. Upload traversal into the template dir, Jinja SSTI.
- [MongoLogin](./mongologin.md) — web. MongoDB NoSQLi auth bypass.

## Later boxes

- [OperX](./operx.md) — NetWatch DoH + OperX C2 teamserver: alias traversal, WireGuard pivot, plugin cron root.
- [UlfrNotes](./ulfrnotes.md) — XXE, gecos credential leak, restricted shell newline bypass, sudo vim.
- [Akora](./akora.md) — memcached pickle deserialization, sudo python wildcard.

- [Cloudy](./cloudy.md) — web. Download-and-run endpoint plus open redirect.
