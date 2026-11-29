import sys
sys.path.insert(0, "/home/sup3rshy")
import mklib

acts = []
t = 0.6
t = mklib.line(acts, t, "clear", cps=20)
t = mklib.line(acts, t, "echo '===== SCENARIO 6 : HONEYPOT (OpenCanary) ====='", cps=16)
t = mklib.line(acts, t, "echo '[1] OpenCanary on kali : fake SSH 2222 + fake HTTP 8081'", cps=16)
t += 0.8
t = mklib.line(acts, t, "echo '[2] Any connection to these ports is suspicious by design'", cps=16)
t = mklib.line(acts, t, "python3 ~/rmsf.py \"nc -v -z -w2 192.168.100.50 2222; wget -q -O - http://192.168.100.50:8081/admin.php >/dev/null; echo probe-done\"", cps=14)
t += 5.0
t = mklib.line(acts, t, "echo '[3] Canary log on the honeypot host'", cps=16)
t = mklib.line(acts, t, "echo kali | sudo -S -p '' tail -1 /var/log/opencanary.log", cps=14)
t += 4.0
t = mklib.line(acts, t, "echo '[4] Analyst view: sensor sees the probe'", cps=16)
t = mklib.line(acts, t, "ssh sup3rshy@192.168.182.10", cps=14)
t += 3.5
t = mklib.line(acts, t, "SecOnion2026", cps=25)
t += 4.0
t = mklib.line(acts, t, "bash ~/demo/s6.sh", cps=14)
t += 7.0
t = mklib.line(acts, t, "exit", cps=20)
t += 2.0
mklib.run(5903, acts, "scenario6_honeypot", fps=6.0, tail=2.5)
