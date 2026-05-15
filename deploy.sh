#!/bin/bash

set -e

echo "======================================="
echo "Amnezia Monitor Deploy"
echo "======================================="

cd /opt/amnezia-monitor

echo ""
echo "[1/6] Pulling latest changes..."
git pull

echo ""
echo "[2/6] Activating virtualenv..."
source venv/bin/activate

echo ""
echo "[3/6] Installing dependencies..."
pip install -r requirements.txt

echo ""
echo "[4/6] Reloading systemd..."
sudo systemctl daemon-reload

echo ""
echo "[5/6] Restarting timer..."
sudo systemctl restart amnezia-monitor.timer

echo ""
echo "[6/6] Checking status..."
systemctl status amnezia-monitor.timer --no-pager

echo ""
echo "======================================="
echo "Deploy completed successfully"
echo "======================================="
