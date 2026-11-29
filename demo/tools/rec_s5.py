import sys
sys.path.insert(0, "/home/sup3rshy")
import mklib

acts = []
t = 0.6
t = mklib.line(acts, t, "clear", cps=20)
t = mklib.line(acts, t, "echo '===== SCENARIO 5 : FILE TRANSFER + HASH EVIDENCE ====='", cps=16)
t = mklib.line(acts, t, "echo '[1] Host A = kali 192.168.100.50   Host B = metasploitable 192.168.100.188'", cps=16)
t += 0.8
t = mklib.line(acts, t, "mkdir -p ~/demo5 && cd ~/demo5", cps=14)
t = mklib.line(acts, t, "printf 'SO-LAB-FILE-TRANSFER\n' > lab-test.txt; sha256sum lab-test.txt", cps=14)
t += 2.0
t = mklib.line(acts, t, "echo '[2] Host A serves the file over HTTP on port 8000'", cps=16)
t = mklib.line(acts, t, "nohup python3 -m http.server 8000 >/dev/null 2>&1 &", cps=14)
t += 2.0
t = mklib.line(acts, t, "echo '[3] Host B downloads it and hashes again'", cps=16)
t = mklib.line(acts, t, "python3 ~/rmsf.py \"cd /tmp; wget -q http://192.168.100.50:8000/lab-test.txt; sha256sum lab-test.txt\"", cps=14)
t += 5.0
t = mklib.line(acts, t, "echo '[4] Analyst view: Zeek http + file hash'", cps=16)
t = mklib.line(acts, t, "ssh sup3rshy@192.168.182.10", cps=14)
t += 3.5
t = mklib.line(acts, t, "SecOnion2026", cps=25)
t += 4.0
t = mklib.line(acts, t, "bash ~/demo/s5.sh", cps=14)
t += 7.0
t = mklib.line(acts, t, "exit", cps=20)
t += 2.0
mklib.run(5903, acts, "scenario5_file_transfer", fps=6.0, tail=2.5)
