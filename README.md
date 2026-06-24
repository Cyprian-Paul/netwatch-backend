# NetWatch Pro — Deployment Guide

## Project Structure

netwatch-backend/   → Flask API (deploy to Render)
netwatch-frontend/  → React app (deploy to Vercel)

---

## Step 1: Deploy Backend to Render

1. Create a GitHub repo called `netwatch-backend`
2. Push the `netwatch-backend/` folder contents to it
3. Go to https://render.com → New → Web Service
4. Connect your GitHub repo
5. Set these values:
   - Build Command: `pip install -r requirements.txt && python -c "from app import init_db; init_db()"`
   - Start Command: `gunicorn app:app --bind 0.0.0.0:$PORT`
   - Environment: Python 3
6. Add Environment Variable:
   - Key: `JWT_SECRET`
   - Value: any long random string (e.g. `netwatch-super-secret-2026-xyz`)
7. Click Deploy
8. Copy your backend URL (e.g. `https://netwatch-backend.onrender.com`)

Default admin login: `admin` / `admin123`
Change this immediately after first login by creating a new admin user and deleting the default.

---

## Step 2: Deploy Frontend to Vercel

1. Create a GitHub repo called `netwatch-frontend`
2. Push the `netwatch-frontend/` folder contents to it
3. Go to https://vercel.com → New Project → Import repo
4. Add Environment Variable:
   - Key: `REACT_APP_API_URL`
   - Value: your Render backend URL (no trailing slash)
5. Click Deploy
6. Your app is live at the Vercel URL

---

## Features

- Login with JWT auth
- Add devices and ping them (real ICMP via Flask subprocess)
- TCP port scan any IP you own (up to 2000 ports per scan)
- Event log — every ping and scan is recorded
- Admin: manage users (create, delete, assign roles)
- Admin: full audit trail of all actions

---

## Local Development

Backend:
```
cd netwatch-backend
pip install -r requirements.txt
python app.py
```

Frontend:
```
cd netwatch-frontend
npm install
REACT_APP_API_URL=http://localhost:5000 npm start
```
