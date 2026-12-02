# SMART SECURITY PATROL MANAGEMENT SYSTEM

Standalone publishable Node.js app.

## Run locally

Requirements: Node.js 18 or newer.

Windows:
1. Extract the zip.
2. Double-click `start-windows.bat`.
3. Open `http://localhost:8787`.

Linux/macOS:
```bash
./start-linux.sh
```
Open `http://localhost:8787`.

On the same network, other devices can open `http://COMPUTER-IP:8787` while the computer is on.

## First setup

The first open shows Super Admin setup. Owner name/email/phone are prefilled and editable. Choose your own username and password. There is no default password and no password-confirm field. If the Super Admin username/password is forgotten later, use **Forgot your username or password?** on the sign-in screen, enter the saved owner email and phone, then set a new username and password.

## Main features

- Roles: Super Admin, Supervisor, Security Officer, with password sign-in and server-side role checks.
- Dashboard statistics and charts from real records.
- Security sites with GPS coordinates and Google Maps links.
- Map-link auto-fill: paste a Google Maps link in Site or QR Checkpoint forms; latitude/longitude auto-fill. Link-only update works: paste a new link and save.
- QR checkpoints with CP-#### codes, printable/downloadable code cards, move-between-sites confirmation.
- Patrol routes with ordered checkpoints and day/night schedules.
- Officer Panel: Start/End Duty, Start/End Patrol, QR scan by camera when supported plus manual code entry, incident report with photo, SOS.
- Checkpoint scans are server-validated. GPS Verify works only within 5 m. Manual Submit Arrival is recorded as manual.
- Attendance uses server timestamps. GPS logs are accepted only during authorized duty.
- Incidents: Pending, Under Review, Resolved, Closed. SOS acknowledge/resolve history.
- Offline scans queue in the browser and sync later without duplicates.
- Reports: daily/weekly/monthly, CSV export, print/PDF view.
- English/Sinhala switch and audit log.

## Data and backup

Data is stored in `data/db.json`. Back up that file regularly. The published zip starts with an empty database.

## Publish on a VPS

1. Upload and extract the zip on the server.
2. Run `./deploy-vps.sh`.
3. Open firewall port `8787`.
4. Open `http://SERVER-IP:8787`.

## Publish on Google Cloud

1. Create an Ubuntu VM.
2. Allow firewall TCP port `8787`.
3. Upload and extract the zip.
4. Run `./deploy-gcp.sh`.
5. Open `http://VM-EXTERNAL-IP:8787`.

## Publish with Cloudflare Tunnel

1. Run the app locally and confirm `http://localhost:8787` works.
2. Create a Cloudflare Tunnel in your Cloudflare account.
3. Add a Published application route, for example `patrol.yourdomain.com`, pointing to `http://localhost:8787`.
4. The public link works only while the computer/server stays on.

## Notes

- Camera QR decoding depends on browser support; manual code entry always works.
- Real GPS depends on the officer phone/browser permission and HTTPS or localhost rules.
- Browser background GPS tracking is limited when the phone locks or the browser closes. A native mobile app is the reliable future option for continuous background tracking.
