import os, pty, subprocess, time, select, fcntl, termios, struct
master, slave = pty.openpty()
fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 100, 0, 0))
env = dict(os.environ, PATH="/tmp/evil:" + os.environ.get("PATH", ""))
p = subprocess.Popen(["/usr/local/bin/ig", "--custom-command", "/tmp/evil/x {file_name} {line_number}", "nestcon", "/root"],
                     stdin=slave, stdout=slave, stderr=slave, env=env, close_fds=True)
os.close(slave)
out = b""
def pump(t):
    global out
    r, _, _ = select.select([master], [], [], t)
    if r:
        try: out += os.read(master, 65536)
        except OSError: pass
time.sleep(2)
pump(0.3)
os.write(master, b"\r")
time.sleep(2)
pump(0.5)
open("/tmp/ig_out4.txt", "wb").write(out)
open("/tmp/done4.txt", "w").write(str(p.poll()))
