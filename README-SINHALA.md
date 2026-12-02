# SMART SECURITY PATROL MANAGEMENT SYSTEM

Meka publish karanna hadapu standalone Node.js app ekak.

## Computer eke run karanna

Node.js 18 ho ita aluth version ekak ona.

Windows:
1. Zip eka extract karanna.
2. `start-windows.bat` double-click karanna.
3. Browser eke `http://localhost:8787` open karanna.

Linux/macOS:
```bash
./start-linux.sh
```
Ita passe `http://localhost:8787` open karanna.

Same network eke anith phone/computer walin `http://COMPUTER-IP:8787` open karanna puluwan, computer eka on eke thiyenawanam.

## Palaweni setup eka

Palaweniyata open karaddi Super Admin setup eka enawa. Owner name/email/phone fill wela thiyenawa, edit karanna puluwan. Oyage username ekai password ekai oyama danna. Default password ekak na. Password confirm field ekakuth na. Passe username/password mathaka nathnam sign-in screen eke **Forgot your username or password?** option eken saved owner email ekai phone ekai dala aluth username ekai password ekai hadaganna puluwan.

## Features

- Super Admin, Supervisor, Security Officer roles.
- Dashboard statistics real data walin.
- Security Sites GPS coordinates saha Google Maps links ekka.
- Map link eka paste karama latitude/longitude auto fill wenawa. Link eka witharak dila update karanna puluwan.
- QR Checkpoints CP-#### codes ekka. Code card print/download karanna puluwan.
- Patrol Routes checkpoints order ekka.
- Officer Panel: Start Duty, End Duty, Start Patrol, QR Scan, Incident Report, SOS.
- GPS Verify wada karanne checkpoint eken 5 m athulatha witharai. Manual Submit Arrival wenama record wenawa.
- Attendance server time walin record wenawa.
- Offline scans phone eke queue wela internet awama sync wenawa.
- Reports CSV export saha print/PDF karanna puluwan.
- English/Sinhala language switch ekak thiyenawa.

## Data backup

Data thiyenne `data/db.json` file eke. E file eka regular backup karanna. Zip eka fresh empty database ekakin start wenawa.

## VPS ekaka publish karanna

1. Zip eka server ekata upload karala extract karanna.
2. `./deploy-vps.sh` run karanna.
3. Firewall eke port `8787` open karanna.
4. `http://SERVER-IP:8787` open karanna.

## Google Cloud publish karanna

1. Ubuntu VM ekak hadanna.
2. Firewall TCP `8787` allow karanna.
3. Zip eka upload karala extract karanna.
4. `./deploy-gcp.sh` run karanna.
5. `http://VM-EXTERNAL-IP:8787` open karanna.

## Cloudflare Tunnel

1. App eka local run karala `http://localhost:8787` wada kiyala balanna.
2. Cloudflare Tunnel ekak hadanna.
3. Published application route ekak danna, example `patrol.yourdomain.com`, service URL eka `http://localhost:8787`.
4. Computer/server eka on eke thiyena welawata witharai public link eka wada karanne.

## Notes

- Camera QR scan eka browser support eka matha depend wenawa. Manual code entry eka hamawelawema wada.
- GPS wada karanna phone permission ona. Background GPS browser eken hamawelawema reliable na.
