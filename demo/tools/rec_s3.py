import sys
sys.path.insert(0, "/home/sup3rshy")
import mklib

acts = []
t = 0.6
t = mklib.line(acts, t, "clear", cps=20)
t = mklib.line(acts, t, "echo '===== SCENARIO 3 : SUSPICIOUS WEB ACTIVITY (T1046 / web recon) ====='", cps=16)
t = mklib.line(acts, t, "echo '[1] Attacker 192.168.100.50 -> Apache on metasploitable 192.168.100.188'", cps=16)
t += 0.8
t = mklib.line(acts, t, "echo '[2] Request 1: 404 with lab marker in the URI'", cps=16)
t = mklib.line(acts, t, "curl -i 'http://192.168.100.188/does-not-exist?lab=SO-SCENARIO3' | head -5", cps=14)
t += 4.0
t = mklib.line(acts, t, "echo '[3] Request 2: custom User-Agent marker'", cps=16)
t = mklib.line(acts, t, "curl -i -A 'SO-LAB-TEST' http://192.168.100.188/ | head -8", cps=14)
t += 5.0
t = mklib.line(acts, t, "echo '[4] Analyst view: Zeek HTTP metadata on the sensor'", cps=16)
t = mklib.line(acts, t, "ssh sup3rshy@192.168.182.10", cps=14)
t += 3.5
t = mklib.line(acts, t, "SecOnion2026", cps=25)
t += 4.0
t = mklib.line(acts, t, "bash ~/demo/s3.sh", cps=14)
t += 7.0
t = mklib.line(acts, t, "exit", cps=20)
t += 2.0
mklib.run(5903, acts, "scenario3_suspicious_web", fps=6.0, tail=2.5)
