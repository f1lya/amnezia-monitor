#!/bin/bash

set -e

echo "======================================="
echo "Amnezia Monitor Deploy"
echo "======================================="

cd /opt/amnezia-monitor

echo ""
echo "[1/8] Pulling latest changes..."
git pull

echo ""
echo "[2/8] Ensuring env config exists..."
if [ ! -f .env ]; then
    cp .env.example .env
    chmod 600 .env
    echo "Created .env from .env.example"
fi

set -a
source .env
set +a

: "${AMNEZIA_MONITOR_USER:?AMNEZIA_MONITOR_USER is required in .env}"

echo ""
echo "[3/8] Activating virtualenv..."
source venv/bin/activate

echo ""
echo "[4/8] Installing dependencies..."
pip install -r requirements.txt

echo ""
echo "[5/8] Installing systemd units..."
sed "s|__AMNEZIA_MONITOR_USER__|${AMNEZIA_MONITOR_USER}|g" systemd/amnezia-monitor.service > /tmp/amnezia-monitor.service
sudo install -m 644 /tmp/amnezia-monitor.service /etc/systemd/system/amnezia-monitor.service
sudo install -m 644 systemd/amnezia-monitor.timer /etc/systemd/system/amnezia-monitor.timer

echo ""
echo "[6/8] Reloading systemd..."
sudo systemctl daemon-reload

echo ""
echo "[7/8] Restarting timer..."
sudo systemctl restart amnezia-monitor.timer

echo ""
echo "[8/8] Checking status..."
systemctl status amnezia-monitor.timer --no-pager

echo ""
echo "======================================="
echo "Deploy completed successfully"
echo "======================================="
