#!/usr/bin/env bash
set -e
APP_DIR=/opt/smart-security-patrol
sudo mkdir -p "$APP_DIR"
sudo cp -r . "$APP_DIR/"
cd "$APP_DIR"
if ! command -v node >/dev/null 2>&1; then
  curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
  sudo apt-get install -y nodejs
fi
sudo tee /etc/systemd/system/smart-security-patrol.service >/dev/null <<EOF
[Unit]
Description=SMART SECURITY PATROL
After=network.target

[Service]
WorkingDirectory=$APP_DIR
Environment=HOST=0.0.0.0
Environment=PORT=8787
ExecStart=/usr/bin/node server.js
Restart=always
User=root

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable smart-security-patrol
sudo systemctl restart smart-security-patrol
echo "SMART SECURITY PATROL run wenawa. Browser eke open karanna: http://VM-EXTERNAL-IP:8787"
echo "Data backup: $APP_DIR/data/db.json"
