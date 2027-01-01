#!/usr/bin/env bash
# Generates malicious-looking traffic against the LOCAL lab only.
# Target is hard-coded to localhost. Never point this at a host you do not own.
set -u
TARGET="http://localhost:8080"

echo "[*] 1/4 Directory and file scanning (404s)..."
for p in admin.php backup.zip .git/config wp-login.php phpmyadmin \
         config.bak .env server-status old/ test/ db.sql; do
  curl -s -o /dev/null "$TARGET/$p"
done
for i in $(seq 1 30); do curl -s -o /dev/null "$TARGET/missing_$i"; done

echo "[*] 2/4 SQL injection attempts..."
for inj in "1' OR '1'='1" \
           "1 UNION SELECT username,password FROM Users" \
           "'; DROP TABLE Users;--" \
           "admin' OR 1=1--"; do
  curl -s -o /dev/null -G "$TARGET/rest/products/search" --data-urlencode "q=$inj"
done

echo "[*] 3/4 Login brute force..."
for i in $(seq 1 15); do
  curl -s -o /dev/null -X POST "$TARGET/rest/user/login" \
    -H "Content-Type: application/json" \
    -d "{\"email\":\"admin@juice-sh.op\",\"password\":\"wrong$i\"}"
done

echo "[*] 4/4 Scanner user-agent..."
curl -s -o /dev/null -A "Nikto/2.5.0" "$TARGET/"
curl -s -o /dev/null -A "sqlmap/1.8" "$TARGET/rest/products/search?q=test"

echo "[*] Done. Give Filebeat ~30s, then open Kibana or run:"
echo "    python3 detections/alert_summary.py"
