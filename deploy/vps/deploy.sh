#!/bin/sh
# Cập nhật + build lại COWORK staging trên VPS. Chạy tại /srv/vip-staging/cowork.
set -eu
cd "$(dirname "$0")/../.."
echo "[1/4] git pull"
git pull --ff-only
echo "[2/4] build + up"
docker network inspect vipcrm6-prod_edge >/dev/null 2>&1 || { echo "Dừng: chưa có mạng vipcrm6-prod_edge (CRM production chưa chạy)"; exit 3; }
docker compose -f deploy/vps/docker-compose.yml up -d --build
echo "[3/4] chờ health"
i=0
while [ $i -lt 40 ]; do
  if curl -fsS -m 2 http://127.0.0.1:8899/api/health >/dev/null 2>&1; then break; fi
  sleep 0.5; i=$((i+1))
done
curl -fsS -m 3 http://127.0.0.1:8899/api/health
echo
# Đăng ký khách phải gửi được sang CRM (sự cố 11–12/12/2026: mất mạng → đăng ký kẹt, không hiện Chờ duyệt)
docker exec cowork-staging python -c "import urllib.request; urllib.request.urlopen('http://vipcrm6-prod-app-1:5175/api/health', timeout=5)" \
  && echo "VIP ID -> CRM: OK" || { echo "LỖI: VIP ID không gọi được CRM (vipcrm6-prod-app-1:5175)"; exit 4; }
echo "[4/4] trạng thái"
docker compose -f deploy/vps/docker-compose.yml ps
