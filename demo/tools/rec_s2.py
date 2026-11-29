import sys
sys.path.insert(0, "/home/sup3rshy")
import mklib

acts = []
t = 0.6
t = mklib.line(acts, t, "clear", cps=20)
t = mklib.line(acts, t, "echo '===== SCENARIO 2 : SSH BRUTE FORCE (T1110.001) ====='", cps=14)
t = mklib.line(acts, t, "echo '[1] Attacker: kali 192.168.100.50   Target: metasploitable 192.168.100.188'", cps=14)
t = mklib.line(acts, t, "ip -br a | grep 100.50", cps=14)
t += 1.0
t = mklib.line(acts, t, "echo '[2] Password guessing: 6 attempts, 1 second apart'", cps=14)
t = mklib.line(acts, t, "./auth_attack_simulation.sh 192.168.100.188 labuser", cps=12)
t += 26.0   # script runs ~14s, leave margin
t = mklib.line(acts, t, "echo '[3] Host evidence: failed logins on the target'", cps=14)
t = mklib.line(acts, t, "python3 rmsf.py \"grep 'Failed password' /var/log/auth.log | tail -3\"", cps=14)
t += 4.0
t = mklib.line(acts, t, "echo '[4] Network evidence: query the sensor (Zeek)'", cps=14)
t = mklib.line(acts, t, "ssh sup3rshy@192.168.182.10", cps=14)
t += 3.5
t = mklib.line(acts, t, "SecOnion2026", cps=25)
t += 4.0
t = mklib.line(acts, t, "bash ~/demo/s2.sh", cps=14)
t += 6.0
t = mklib.line(acts, t, "exit", cps=20)
t += 2.0
mklib.run(5903, acts, "scenario2_ssh_bruteforce", fps=6.0, tail=2.5)
