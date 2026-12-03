import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import dotenv from 'dotenv';
import express from 'express';
import type { NextFunction, Request, Response } from 'express';
import { PATIENT_GENDERS, SERVICE_NAMES } from './src/data/clinicData.ts';

dotenv.config();

const PORT = Number(process.env.PORT || 3000);
const IS_PROD = process.env.NODE_ENV === 'production';

const DATA_DIR = path.resolve(process.cwd(), 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });
const DB_PATH = path.join(DATA_DIR, 'clinic.db');

const db = new DatabaseSync(DB_PATH);
db.exec(`
  PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS appointments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    reference_code TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL,
    gender TEXT NOT NULL DEFAULT '',
    phone TEXT NOT NULL,
    email TEXT NOT NULL DEFAULT '',
    service TEXT NOT NULL,
    appointment_date TEXT NOT NULL,
    appointment_time TEXT NOT NULL,
    message TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    staff_notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS clinic_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );
`);

const existingColumns = db
  .prepare('PRAGMA table_info(appointments)')
  .all() as Array<{ name?: string }>;
if (!existingColumns.some((col) => col.name === 'gender')) {
  db.exec("ALTER TABLE appointments ADD COLUMN gender TEXT NOT NULL DEFAULT ''");
}

// Ephemeral in-memory fallback signing key when SESSION_SECRET is not provided in env
const TOKEN_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const TOKEN_TTL_MS = 1000 * 60 * 60 * 24;

const ALLOWED_STATUSES = new Set(['pending', 'confirmed', 'completed', 'cancelled']);
const ALLOWED_SERVICES = new Set<string>(SERVICE_NAMES);
const ALLOWED_GENDERS = new Set<string>(PATIENT_GENDERS);

function hashWithSalt(passcode: string, saltHex: string): Buffer {
  return crypto.scryptSync(passcode, Buffer.from(saltHex, 'hex'), 64);
}

function getStoredPasscodeHash(): string | null {
  const stmt = db.prepare('SELECT value FROM clinic_settings WHERE key = ?');
  const row = stmt.get('admin_passcode_hash') as { value?: string } | undefined;
  return row?.value ?? null;
}

function getAuthConfigStatus(): { configured: boolean; source: 'env' | 'claimed' | 'unconfigured' } {
  const envPass = process.env.CLINIC_ADMIN_PASSCODE?.trim();
  if (envPass) {
    return { configured: true, source: 'env' };
  }
  const stored = getStoredPasscodeHash();
  if (stored) {
    return { configured: true, source: 'claimed' };
  }
  return { configured: false, source: 'unconfigured' };
}

function verifyPasscode(submitted: string): boolean {
  const envPass = process.env.CLINIC_ADMIN_PASSCODE?.trim();
  if (envPass) {
    const a = crypto.createHash('sha256').update(submitted).digest();
    const b = crypto.createHash('sha256').update(envPass).digest();
    return crypto.timingSafeEqual(a, b);
  }
  const stored = getStoredPasscodeHash();
  if (!stored || !stored.includes(':')) {
    return false;
  }
  const [saltHex, expectedHex] = stored.split(':');
  if (!saltHex || !expectedHex) {
    return false;
  }
  const derived = hashWithSalt(submitted, saltHex);
  const expected = Buffer.from(expectedHex, 'hex');
  if (derived.length !== expected.length) {
    return false;
  }
  return crypto.timingSafeEqual(derived, expected);
}

function createSignedToken(): string {
  const payload = Buffer.from(
    JSON.stringify({
      role: 'clinic_admin',
      exp: Date.now() + TOKEN_TTL_MS,
      nonce: crypto.randomBytes(8).toString('hex'),
    })
  ).toString('base64url');
  const sig = crypto.createHmac('sha256', TOKEN_SECRET).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifySignedToken(token: string): boolean {
  const parts = token.split('.');
  if (parts.length !== 2) return false;
  const [payload, sig] = parts;
  if (!payload || !sig) return false;

  const expectedSig = crypto.createHmac('sha256', TOKEN_SECRET).update(payload).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expectedBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expectedBuf.length) return false;
  if (!crypto.timingSafeEqual(sigBuf, expectedBuf)) return false;

  try {
    const decoded = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as {
      role?: string;
      exp?: number;
    };
    return decoded.role === 'clinic_admin' && typeof decoded.exp === 'number' && decoded.exp > Date.now();
  } catch {
    return false;
  }
}

function requireAdmin(req: Request, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required for clinic appointment management.' });
    return;
  }
  const token = authHeader.slice('Bearer '.length).trim();
  if (!verifySignedToken(token)) {
    res.status(401).json({ error: 'Your clinic session has expired. Please sign in again.' });
    return;
  }
  next();
}

interface DbAppointmentRow {
  id: number;
  reference_code: string;
  full_name: string;
  gender: string;
  phone: string;
  email: string;
  service: string;
  appointment_date: string;
  appointment_time: string;
  message: string;
  status: string;
  staff_notes: string;
  created_at: string;
  updated_at: string;
}

function mapAppointmentRow(row: DbAppointmentRow) {
  return {
    id: row.id,
    referenceCode: row.reference_code,
    fullName: row.full_name,
    gender: row.gender || '',
    phone: row.phone,
    email: row.email,
    service: row.service,
    appointmentDate: row.appointment_date,
    appointmentTime: row.appointment_time,
    message: row.message,
    status: row.status,
    staffNotes: row.staff_notes,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function generateReferenceCode(): string {
  const year = new Date().getFullYear();
  const suffix = crypto.randomBytes(2).toString('hex').toUpperCase();
  return `SDC-${year}-${suffix}`;
}

const app = express();
app.use(express.json({ limit: '64kb' }));

app.get('/api/health', (_req, res) => {
  res.json({ ok: true });
});

app.get('/api/admin/status', (_req, res) => {
  res.json(getAuthConfigStatus());
});

app.post('/api/admin/bootstrap', (req, res) => {
  const status = getAuthConfigStatus();
  if (status.configured) {
    res.status(409).json({ error: 'Clinic passcode is already configured. Please sign in instead.' });
    return;
  }

  const passcode = typeof req.body?.passcode === 'string' ? req.body.passcode.trim() : '';
  if (passcode.length < 6 || passcode.length > 72) {
    res.status(400).json({ error: 'Please choose a clinic passcode between 6 and 72 characters.' });
    return;
  }

  const saltHex = crypto.randomBytes(16).toString('hex');
  const hashHex = hashWithSalt(passcode, saltHex).toString('hex');
  const now = new Date().toISOString();

  const insertStmt = db.prepare(
    'INSERT OR IGNORE INTO clinic_settings (key, value, updated_at) VALUES (?, ?, ?)'
  );
  const result = insertStmt.run('admin_passcode_hash', `${saltHex}:${hashHex}`, now);

  if (Number(result.changes) === 0) {
    res.status(409).json({ error: 'Clinic passcode was already claimed. Please sign in.' });
    return;
  }

  res.status(201).json({ token: createSignedToken() });
});

app.post('/api/admin/login', (req, res) => {
  const status = getAuthConfigStatus();
  if (!status.configured) {
    res.status(400).json({ error: 'Clinic passcode has not been set up yet.' });
    return;
  }

  const passcode = typeof req.body?.passcode === 'string' ? req.body.passcode.trim() : '';
  if (!passcode || !verifyPasscode(passcode)) {
    res.status(401).json({ error: 'Incorrect clinic passcode. Please try again.' });
    return;
  }

  res.json({ token: createSignedToken() });
});

app.post('/api/appointments', (req, res) => {
  const raw = req.body ?? {};
  const fullName = typeof raw.fullName === 'string' ? raw.fullName.trim() : '';
  const gender = typeof raw.gender === 'string' ? raw.gender.trim() : '';
  const phone = typeof raw.phone === 'string' ? raw.phone.trim() : '';
  const email = typeof raw.email === 'string' ? raw.email.trim() : '';
  const service = typeof raw.service === 'string' ? raw.service.trim() : '';
  const appointmentDate = typeof raw.appointmentDate === 'string' ? raw.appointmentDate.trim() : '';
  const appointmentTime = typeof raw.appointmentTime === 'string' ? raw.appointmentTime.trim() : '';
  const message = typeof raw.message === 'string' ? raw.message.trim() : '';

  if (fullName.length < 2 || fullName.length > 100) {
    res.status(400).json({ error: 'Please enter the patient full name (2–100 characters).' });
    return;
  }

  if (!ALLOWED_GENDERS.has(gender)) {
    res.status(400).json({ error: 'Please select patient gender (Male or Female).' });
    return;
  }

  if (!/^[+\d\s\-()]{7,25}$/.test(phone)) {
    res.status(400).json({ error: 'Please enter a valid mobile number (for example +92 301 3792052).' });
    return;
  }

  if (email.length > 0 && (email.length > 120 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))) {
    res.status(400).json({ error: 'Please enter a valid email address or leave it blank.' });
    return;
  }

  if (!ALLOWED_SERVICES.has(service)) {
    res.status(400).json({ error: 'Please select a valid dental service.' });
    return;
  }

  if (!/^\d{4}-\d{2}-\d{2}$/.test(appointmentDate)) {
    res.status(400).json({ error: 'Please choose a valid appointment date.' });
    return;
  }

  // Allow today in Pakistan Standard Time (UTC+5) or any future date
  const pktNow = new Date(Date.now() + 5 * 60 * 60 * 1000);
  const pktTodayStr = pktNow.toISOString().slice(0, 10);
  if (appointmentDate < pktTodayStr) {
    res.status(400).json({ error: 'Appointment date cannot be in the past.' });
    return;
  }

  if (appointmentTime.length < 3 || appointmentTime.length > 30) {
    res.status(400).json({ error: 'Please select a preferred appointment time.' });
    return;
  }

  if (message.length > 500) {
    res.status(400).json({ error: 'Additional message must be 500 characters or fewer.' });
    return;
  }

  const now = new Date().toISOString();
  const referenceCode = generateReferenceCode();

  try {
    const insertStmt = db.prepare(`
      INSERT INTO appointments (
        reference_code, full_name, gender, phone, email, service,
        appointment_date, appointment_time, message, status, staff_notes,
        created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', '', ?, ?)
    `);

    const info = insertStmt.run(
      referenceCode,
      fullName,
      gender,
      phone,
      email,
      service,
      appointmentDate,
      appointmentTime,
      message,
      now,
      now
    );

    const selectStmt = db.prepare('SELECT * FROM appointments WHERE id = ?');
    const created = selectStmt.get(Number(info.lastInsertRowid)) as DbAppointmentRow | undefined;

    if (!created) {
      res.status(500).json({ error: 'Could not retrieve saved appointment.' });
      return;
    }

    res.status(201).json({ appointment: mapAppointmentRow(created) });
  } catch (err) {
    console.error('Error saving appointment:', err);
    res.status(500).json({ error: 'Unable to save your appointment right now. Please try again.' });
  }
});

app.get('/api/appointments', requireAdmin, (_req, res) => {
  try {
    const stmt = db.prepare(
      'SELECT * FROM appointments ORDER BY appointment_date ASC, created_at DESC LIMIT 250'
    );
    const rows = stmt.all() as unknown as DbAppointmentRow[];
    res.json({ appointments: rows.map(mapAppointmentRow) });
  } catch (err) {
    console.error('Error reading appointments:', err);
    res.status(500).json({ error: 'Unable to load clinic appointments.' });
  }
});

app.patch('/api/appointments/:id', requireAdmin, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    res.status(400).json({ error: 'Invalid appointment ID.' });
    return;
  }

  const status = typeof req.body?.status === 'string' ? req.body.status.trim() : undefined;
  const staffNotes =
    typeof req.body?.staffNotes === 'string' ? req.body.staffNotes.trim().slice(0, 500) : undefined;

  if (status !== undefined && !ALLOWED_STATUSES.has(status)) {
    res.status(400).json({ error: 'Invalid appointment status.' });
    return;
  }

  const existingStmt = db.prepare('SELECT * FROM appointments WHERE id = ?');
  const existing = existingStmt.get(id) as DbAppointmentRow | undefined;
  if (!existing) {
    res.status(404).json({ error: 'Appointment not found.' });
    return;
  }

  const nextStatus = status ?? existing.status;
  const nextNotes = staffNotes !== undefined ? staffNotes : existing.staff_notes;
  const now = new Date().toISOString();

  const updateStmt = db.prepare(
    'UPDATE appointments SET status = ?, staff_notes = ?, updated_at = ? WHERE id = ?'
  );
  updateStmt.run(nextStatus, nextNotes, now, id);

  const updated = existingStmt.get(id) as unknown as DbAppointmentRow;
  res.json({ appointment: mapAppointmentRow(updated) });
});

app.delete('/api/appointments/:id', requireAdmin, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    res.status(400).json({ error: 'Invalid appointment ID.' });
    return;
  }

  const deleteStmt = db.prepare('DELETE FROM appointments WHERE id = ?');
  const result = deleteStmt.run(id);
  if (Number(result.changes) === 0) {
    res.status(404).json({ error: 'Appointment not found.' });
    return;
  }
  res.json({ ok: true });
});

async function startServer() {
  if (!IS_PROD) {
    const { createServer } = await import('vite');
    const vite = await createServer({
      server: { middlewareMode: true, allowedHosts: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Siraj Dental Clinic server running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
