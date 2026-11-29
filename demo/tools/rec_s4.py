import sys
sys.path.insert(0, "/home/sup3rshy")
import mklib

acts = []
t = 0.6
t = mklib.line(acts, t, "clear", cps=20)
t = mklib.line(acts, t, "echo '===== SCENARIO 4 : ENDPOINT DETECTION (Elastic Agent + process telemetry) ====='", cps=16)
t = mklib.line(acts, t, "echo '[1] Elastic Agent on kali -> Fleet 192.168.182.10:8220 (policy endpoints-initial)'", cps=16)
t += 0.8
t = mklib.line(acts, t, "echo '[2] Suspicious behaviour: marker command + base64-encoded payload'", cps=16)
t = mklib.line(acts, t, "echo SO-LAB-POWERSHELL-MARKER-2026", cps=14)
t += 1.5
t = mklib.line(acts, t, "bash -c 'echo ZWNobyBTTy1MQUItQkFTRTY0LURFQ09ERUQ= | base64 -d | bash'", cps=14)
t += 1.5
t = mklib.line(acts, t, "uname -a", cps=14)
t += 3.0
t = mklib.line(acts, t, "echo '[3] Analyst view: process events in the SOC (no network sensor can see this)'", cps=16)
t = mklib.line(acts, t, "ssh sup3rshy@192.168.182.10", cps=14)
t += 3.5
t = mklib.line(acts, t, "SecOnion2026", cps=25)
t += 4.0
t = mklib.line(acts, t, "bash ~/demo/s4.sh", cps=14)
t += 8.0
t = mklib.line(acts, t, "exit", cps=20)
t += 2.0
mklib.run(5903, acts, "scenario4_endpoint_detection", fps=6.0, tail=2.5)
