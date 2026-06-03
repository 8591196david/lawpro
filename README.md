# LawPro - Hebrew Law-Office Management System

A self-hosted, single-tenant CRM + case-management + remote-signing platform for Israeli law firms. Full RTL Hebrew interface.

## Features

- **Cases management** - Traffic accidents, work accidents, liability, NII, property, litigation
- **Leads pipeline** - From first contact to becoming a client
- **Tasks** - With reminders, assignments, priority levels
- **Hearings calendar** - Hebrew calendar with court recess + Gematria dates
- **Document generator** - Auto-fills fee agreements, POA, waivers
- **Remote signing** - Send signature requests via WhatsApp/email, embed signatures into PDF
- **Time tracking** - Punch clock + billable hours per case
- **Office expenses** - Track money owed by clients with reminders
- **Invoicing** - Per-case invoice creation, paid/unpaid tracking
- **Audit log** - Admin-only view of all team actions
- **Real-time sync** - SSE pushes updates to all connected clients instantly
- **Daily email summary** - Automated 18:00 cron with today's activity
- **Backups** - Daily automatic + manual on-demand

## Tech Stack

| Layer | Tech |
|---|---|
| Backend | Node.js + Express (single `server/index.js`) |
| Frontend | Vanilla HTML + JS + CSS (single `client/public/index.html`) |
| Database | JSON file (`lawpro_data.json`) |
| Auth | bcryptjs + JWT |
| Real-time | Server-Sent Events |
| PDF | `pdf-lib` + `@pdf-lib/fontkit` + Noto Sans Hebrew |
| Email | `nodemailer` + `node-cron` |

No React, no TypeScript, no bundler, no SQL database. Built for simplicity.

## Quick Start

```bash
git clone https://github.com/YOUR_USERNAME/lawpro.git
cd lawpro/server
npm install
node index.js
```

Open `http://localhost:3000` in your browser.

**Default admin login:** `admin` / `admin123` — change immediately after first login.

## First-Time Setup

1. The system creates `lawpro_data.json` on first run if not present (uses `lawpro_data.SAMPLE.json` as template).
2. Log in with `admin` / `admin123` and change the password.
3. Create users for your team in Settings.
4. Start adding cases / leads.

## Project Structure

```
lawpro/
├── client/
│   └── public/
│       ├── index.html        # Entire SPA
│       ├── sign.html         # Public signing page
│       ├── manifest.webmanifest
│       ├── sw.js             # Service Worker
│       └── lib/              # pdf.js (local)
└── server/
    ├── index.js              # Entire backend
    ├── package.json
    ├── fonts/
    │   └── NotoSansHebrew-Regular.ttf
    ├── templates/
    │   └── bl_hagbala.pdf
    └── lawpro_data.SAMPLE.json
```

## Deployment Scripts (Windows)

The repo includes helper scripts for Windows deployment:

- `service-install.ps1` - Install as a Windows Service via NSSM (auto-start, crash recovery)
- `service-control.ps1` - Manage the service (start/stop/restart/logs/backup)
- `הפעל.bat` / `הפעל-שקט.vbs` - Manual run (foreground / background)

## Configuration

Create `server/.env` (not in repo, see `.gitignore`):

```env
PORT=3000
JWT_SECRET=your-long-random-secret
PUBLIC_BASE_URL=https://your-domain.com

# Optional - daily email summary
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=your-email@gmail.com
SMTP_PASS=your-app-password
```

## Security Notes

- Always change the default admin password
- Run behind HTTPS in production (reverse proxy: nginx + Let's Encrypt)
- JWT token stored in browser `sessionStorage` (cleared on tab close)
- Brute-force protection: 5-fail / 30-min lockout per IP+username
- Audit log retains 90 days of all write operations
- Password hashes use bcrypt (12 rounds)

## License

Private use only. All rights reserved.
