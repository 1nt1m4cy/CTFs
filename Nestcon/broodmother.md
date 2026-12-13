## The box

Broodmother is a medium Linux machine running a Camaleon CMS site with a staff search panel on a second vhost. The whole chain lives in one endpoint: the panel renders search terms through an ERB template without sanitizing them, and the root path is a tar wildcard trap in a root cron job. No interactive shell needed at any point.

## Recon

The box exposes the CMS on port 80 behind nginx. Two vhosts answer: the main site and `panel.broodmother.ulfr`, a records lookup panel for staff. Directory hunting on the panel found the interesting endpoint quickly, an `/ajax` route that takes a search string `s` and echoes it back inside a "no results" message.

![nmap scan and the panel ajax endpoint](images/broodmother/t1_recon.png)

## The arithmetic test

Because the search term lands in an ERB template and the no results branch renders it unescaped, the classic probe settles it. `<%= 7*7 %>` comes back as 49.

![the panel evaluating 7 times 7 as 49 in a real browser](images/broodmother/ssti_49_browser.png)

That confirms Ruby ERB execution. The `<%= %>` form HTML escapes its output, but backticks inside the expression still run commands, and the result comes back through the same reflection. A small wrapper turns that into a one line RCE:

```bash
curl -g "http://panel.broodmother.ulfr/ajax?s=%3C%25%3D%60id%60%25%3E"
No results found for uid=1000(camaleon) gid=1000(camaleon)
```

![command execution reflected in the browser](images/broodmother/rce_id_browser.png)

## User flag

One detail worth calling out: the endpoint is unauthenticated. The panel plugin that provides it can be installed through the CMS admin interface, which is the intended way this attack surface appears. Either way, once `/ajax` exists it is open to anyone.

![reading the user flag through the ERB reflection](images/broodmother/t2_user.png)

## Root, tar wildcards in a root cron

As camaleon, the first thing that stands out in `/etc/crontab` is a backup job:

```bash
*/2 * * * * root /opt/backups/site_backup.sh
```

The script tars the CMS media directory every two minutes with a bare asterisk:

```bash
#!/bin/bash
cd /opt/broodmother/cms/public/media
tar czf /opt/backups/media_backup.tar.gz *
```

That media directory is the CMS upload folder, and camaleon can write to it. A bare wildcard in tar is a classic trap because tar parses certain filenames as options. I planted two files: one named `--checkpoint=1` and one named `--checkpoint-action=exec=sh x.sh`, with `x.sh` copying the root flag somewhere readable. When the cron fires, tar hits the checkpoint filename, starts printing checkpoints, and at checkpoint one executes the action from the second filename, running my script as root.

![planting the wildcard filenames and reading the root flag two minutes later](images/broodmother/t3_root.png)

## Flags

```bash
user  nestcon{broodmother_user_72c56380322b}
root  nestcon{broodmother_root_1342b8d94eba}
```

The whole chain works through the ERB reflection. No shells, no files uploaded by hand, just template evaluation and a cron job that trusts a wildcard.
