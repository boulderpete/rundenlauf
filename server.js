const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { Pool } = require('pg');

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_PIN = process.env.ADMIN_PIN || '0801';
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data.json');

const LAP_DISTANCE_KM = 7.96;
const START_HOUR = 8;
const START_MINUTE = 1;   // 08:01 Uhr (Sonnenaufgang)
const END_HOUR = 16;
const END_MINUTE = 16;    // 16:16 Uhr (Sonnenuntergang)

app.use(express.json());
app.use(express.urlencoded({ extended: false }));

// --- OPTIONALER PASSWORTSCHUTZ (aktiv, sobald APP_PASSWORD in Render gesetzt ist) ---
const APP_PASSWORD = process.env.APP_PASSWORD || '';

function getAuthToken() {
  return crypto
    .createHmac('sha256', APP_PASSWORD)
    .update('rundenlauf-access-v1')
    .digest('hex');
}

function hasValidAuthCookie(req) {
  const cookieHeader = req.headers.cookie || '';
  const match = cookieHeader
    .split(';')
    .map((c) => c.trim())
    .find((c) => c.startsWith('rundenlauf_auth='));
  if (!match) return false;

  const tokenBuf = Buffer.from(match.slice('rundenlauf_auth='.length), 'utf8');
  const expectedBuf = Buffer.from(getAuthToken(), 'utf8');
  return (
    tokenBuf.length === expectedBuf.length &&
    crypto.timingSafeEqual(tokenBuf, expectedBuf)
  );
}

app.post('/auth-login', (req, res) => {
  if (!APP_PASSWORD) return res.redirect(303, '/');
  const inputHash = crypto.createHash('sha256').update(String(req.body.password || '')).digest();
  const targetHash = crypto.createHash('sha256').update(APP_PASSWORD).digest();

  if (crypto.timingSafeEqual(inputHash, targetHash)) {
    const isSecure = req.secure || req.headers['x-forwarded-proto'] === 'https';
    res.setHeader(
      'Set-Cookie',
      `rundenlauf_auth=${getAuthToken()}; Path=/; Max-Age=1209600; HttpOnly; SameSite=Lax${isSecure ? '; Secure' : ''}`
    );
    return res.redirect(303, '/');
  }
  return res.redirect(303, '/?auth_error=1');
});

app.use((req, res, next) => {
  if (!APP_PASSWORD || hasValidAuthCookie(req)) return next();

  if (req.path.startsWith('/api/')) {
    return res.status(401).json({ error: 'Zugang passwortgeschützt. Bitte Seite neu laden.' });
  }

  const hasError = req.query.auth_error === '1';
  res.setHeader('Cache-Control', 'no-store');
  res.status(401).send(`<!DOCTYPE html>
<html lang="de">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Passwortschutz · Rundenlauf Tracker</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f4f6f9; color: #1a202c; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 16px; box-sizing: border-box; }
    .card { background: #fff; border-radius: 16px; padding: 24px; width: 100%; max-width: 380px; box-shadow: 0 4px 16px rgba(15,23,42,0.08); border: 1px solid #e2e8f0; text-align: center; }
    h1 { font-size: 1.25rem; margin: 0 0 6px; }
    p { color: #64748b; font-size: 0.92rem; margin: 0 0 18px; }
    input { width: 100%; padding: 14px; font-size: 1rem; border: 2px solid #e2e8f0; border-radius: 12px; margin-bottom: 12px; box-sizing: border-box; outline: none; }
    input:focus { border-color: #ea580c; }
    button { width: 100%; border: none; border-radius: 14px; padding: 15px; font-size: 1.05rem; font-weight: 800; background: #ea580c; color: #fff; cursor: pointer; }
    .err { background: #fee2e2; color: #991b1b; padding: 10px; border-radius: 10px; font-size: 0.88rem; font-weight: 600; margin-bottom: 12px; }
  </style>
</head>
<body>
  <div class="card">
    <h1>🔒 Rundenlauf Tracker</h1>
    <p>Bitte gib das Teilnehmer-Passwort ein, um die App zu öffnen.</p>
    ${hasError ? '<div class="err">Falsches Passwort. Bitte erneut versuchen.</div>' : ''}
    <form method="POST" action="/auth-login">
      <input type="password" name="password" placeholder="Teilnehmer-Passwort" required autofocus />
      <button type="submit">Zugang freischalten</button>
    </form>
  </div>
</body>
</html>`);
});

app.use(express.static(path.join(__dirname, 'public')));

// In-Memory-Status (wird beim Start geladen und bei jeder Änderung persistent gespeichert)
let state = {
  testMode: false,
  runners: [] // [{ id, name, startedAt: ISO|null, laps: [ISO, ...] }]
};

// Optionales PostgreSQL-Setup für Render.com
let pool = null;
if (process.env.DATABASE_URL) {
  let sslConfig = false;
  try {
    const parsed = new URL(process.env.DATABASE_URL);
    if (
      parsed.hostname.includes('.') &&
      parsed.hostname !== 'localhost' &&
      parsed.hostname !== '127.0.0.1'
    ) {
      sslConfig = { rejectUnauthorized: false };
    }
  } catch (_) {
    sslConfig = { rejectUnauthorized: false };
  }
  pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: sslConfig
  });
}

async function initStorage() {
  if (pool) {
    try {
      await pool.query(`
        CREATE TABLE IF NOT EXISTS app_state (
          id INTEGER PRIMARY KEY,
          data JSONB NOT NULL,
          updated_at TIMESTAMPTZ DEFAULT NOW()
        );
      `);
      const res = await pool.query('SELECT data FROM app_state WHERE id = 1');
      if (res.rows.length > 0 && res.rows[0].data) {
        state = { testMode: false, runners: [], ...res.rows[0].data };
      } else {
        await saveState();
      }
      console.log('Speicher aktiv: PostgreSQL Datenbank');
      return;
    } catch (err) {
      console.error('PostgreSQL nicht erreichbar, nutze lokale Datei als Fallback:', err.message);
      pool = null;
    }
  }

  if (fs.existsSync(DATA_FILE)) {
    try {
      const raw = fs.readFileSync(DATA_FILE, 'utf8');
      state = { testMode: false, runners: [], ...JSON.parse(raw) };
    } catch (err) {
      console.error('Fehler beim Lesen von data.json:', err);
    }
  }
  console.log('Speicher aktiv: Lokale Datei', DATA_FILE);
}

let saveQueue = Promise.resolve();
function saveState() {
  const snapshot = JSON.stringify(state, null, 2);
  saveQueue = saveQueue
    .then(async () => {
      if (pool) {
        await pool.query(
          `INSERT INTO app_state (id, data, updated_at)
           VALUES (1, $1::jsonb, NOW())
           ON CONFLICT (id) DO UPDATE SET data = $1::jsonb, updated_at = NOW()`,
          [snapshot]
        );
      } else {
        await fs.promises.writeFile(DATA_FILE, snapshot, 'utf8');
      }
    })
    .catch((err) => console.error('Speicherfehler:', err));
  return saveQueue;
}

// Deutsche Uhrzeit (Europe/Berlin) unabhängig von der Render-Serverzeitzone (UTC) berechnen
function getBerlinClock(date = new Date()) {
  const parts = new Intl.DateTimeFormat('de-DE', {
    timeZone: 'Europe/Berlin',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hourCycle: 'h23'
  }).formatToParts(date);

  const getPart = (type) =>
    parseInt(parts.find((p) => p.type === type)?.value || '0', 10);

  const hour = getPart('hour') % 24;
  const minute = getPart('minute');
  const second = getPart('second');

  const totalSeconds = hour * 3600 + minute * 60 + second;
  const startSeconds = START_HOUR * 3600 + START_MINUTE * 60;
  const endSeconds = END_HOUR * 3600 + END_MINUTE * 60;

  let phase = 'ACTIVE';
  if (totalSeconds < startSeconds) phase = 'BEFORE';
  else if (totalSeconds >= endSeconds) phase = 'ENDED';

  const timeString = [hour, minute, second]
    .map((v) => String(v).padStart(2, '0'))
    .join(':');

  return {
    hour,
    minute,
    second,
    totalSeconds,
    startSeconds,
    endSeconds,
    phase,
    timeString
  };
}

function isRunningAllowed() {
  if (state.testMode) return true;
  return getBerlinClock().phase === 'ACTIVE';
}

function formatBerlinTime(isoString) {
  if (!isoString) return '';
  return new Intl.DateTimeFormat('de-DE', {
    timeZone: 'Europe/Berlin',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hourCycle: 'h23'
  }).format(new Date(isoString));
}

// --- API ROUTEN ---

app.get('/api/state', (req, res) => {
  const clock = getBerlinClock();
  res.json({
    runners: state.runners,
    testMode: state.testMode,
    clock,
    serverNowMs: Date.now(),
    config: {
      lapDistanceKm: LAP_DISTANCE_KM,
      startTime: '08:01',
      endTime: '16:16'
    }
  });
});

// Läufer anmelden oder bestehendes Profil wieder öffnen
app.post('/api/login', async (req, res) => {
  const cleanName = String(req.body.name || '').trim().replace(/\s+/g, ' ');
  if (cleanName.length < 2 || cleanName.length > 50) {
    return res.status(400).json({ error: 'Bitte gib einen gültigen Namen ein (2–50 Zeichen).' });
  }

  let runner = state.runners.find(
    (r) => r.name.toLowerCase() === cleanName.toLowerCase()
  );

  if (!runner) {
    runner = {
      id: crypto.randomUUID(),
      name: cleanName,
      startedAt: null,
      laps: []
    };
    state.runners.push(runner);
    await saveState();
  }

  res.json({ runner });
});

// Start um 08:01 Uhr drücken
app.post('/api/start', async (req, res) => {
  const now = new Date();
  const clock = getBerlinClock(now);

  // Nach 16:16 Uhr (außer im Testmodus) keinen Start mehr erlauben
  if (!state.testMode && clock.phase === 'ENDED') {
    return res.status(403).json({
      error: 'Der Lauf ist seit 16:16 Uhr (Sonnenuntergang) beendet.'
    });
  }

  const runner = state.runners.find((r) => r.id === req.body.runnerId);
  if (!runner) {
    return res.status(404).json({ error: 'Läuferprofil nicht gefunden. Bitte neu anmelden.' });
  }

  if (!runner.startedAt) {
    if (!state.testMode && clock.phase === 'BEFORE') {
      // Vor 08:01 Uhr gedrückt -> Startzeit exakt auf 08:01:00 Uhr heute setzen
      const msUntilStart =
        (clock.startSeconds - clock.totalSeconds) * 1000 - now.getMilliseconds();
      runner.startedAt = new Date(now.getTime() + msUntilStart).toISOString();
    } else {
      // Ab 08:01 Uhr (oder im Testmodus) -> sofort ab aktuellem Zeitpunkt starten
      runner.startedAt = now.toISOString();
    }
    await saveState();
  }

  res.json({ runner });
});

// Runde loggen (+ 7,96 km)
app.post('/api/lap', async (req, res) => {
  if (!isRunningAllowed()) {
    return res.status(403).json({
      error: 'Runden können nur zwischen 08:01 Uhr und 16:16 Uhr geloggt werden.'
    });
  }

  const runner = state.runners.find((r) => r.id === req.body.runnerId);
  if (!runner) {
    return res.status(404).json({ error: 'Läuferprofil nicht gefunden.' });
  }
  if (!runner.startedAt) {
    return res.status(400).json({ error: 'Bitte drücke zuerst auf Start.' });
  }

  // Schutz vor versehentlichem Doppelklick innerhalb von 5 Sekunden
  const lastTime =
    runner.laps.length > 0
      ? new Date(runner.laps[runner.laps.length - 1]).getTime()
      : 0;
  if (Date.now() - lastTime < 5000) {
    return res.status(429).json({
      error: 'Runde wurde gerade erst erfasst. Bitte kurz warten.'
    });
  }

  runner.laps.push(new Date().toISOString());
  await saveState();

  res.json({ runner });
});

// Letzte Runde rückgängig machen (bei Fehlklick)
app.post('/api/lap/undo', async (req, res) => {
  if (!isRunningAllowed()) {
    return res.status(403).json({ error: 'Der Lauf ist bereits beendet.' });
  }

  const runner = state.runners.find((r) => r.id === req.body.runnerId);
  if (!runner) {
    return res.status(404).json({ error: 'Läuferprofil nicht gefunden.' });
  }
  if (runner.laps.length === 0) {
    return res.status(400).json({ error: 'Keine Runde zum Löschen vorhanden.' });
  }

  runner.laps.pop();
  await saveState();

  res.json({ runner });
});

// --- VERANSTALTER / ADMIN ROUTEN ---

app.post('/api/admin/test-mode', async (req, res) => {
  if (String(req.body.pin) !== ADMIN_PIN) {
    return res.status(401).json({ error: 'Falsche Veranstalter-PIN.' });
  }
  state.testMode = Boolean(req.body.testMode);
  await saveState();
  res.json({ testMode: state.testMode });
});

app.post('/api/admin/reset', async (req, res) => {
  if (String(req.body.pin) !== ADMIN_PIN) {
    return res.status(401).json({ error: 'Falsche Veranstalter-PIN.' });
  }
  state.runners = [];
  await saveState();
  res.json({ ok: true });
});

app.get('/api/admin/export.csv', (req, res) => {
  if (String(req.query.pin) !== ADMIN_PIN) {
    return res.status(401).send('Falsche Veranstalter-PIN.');
  }

  const sorted = [...state.runners].sort((a, b) => {
    if (b.laps.length !== a.laps.length) return b.laps.length - a.laps.length;
    const aLast = a.laps.length ? new Date(a.laps[a.laps.length - 1]).getTime() : Infinity;
    const bLast = b.laps.length ? new Date(b.laps[b.laps.length - 1]).getTime() : Infinity;
    return aLast - bLast;
  });

  const rows = ['Platz;Name;Runden;Kilometer;Startzeit;Letzte Runde;Alle Runden-Uhrzeiten'];
  sorted.forEach((r, idx) => {
    const km = ((r.laps.length * 796) / 100).toFixed(2).replace('.', ',');
    const startStr = formatBerlinTime(r.startedAt);
    const lastLapStr = r.laps.length ? formatBerlinTime(r.laps[r.laps.length - 1]) : '';
    const allLapsStr = r.laps.map((t, i) => `R${i + 1}: ${formatBerlinTime(t)}`).join(' | ');
    const safeName = `"${r.name.replace(/"/g, '""')}"`;
    rows.push(`${idx + 1};${safeName};${r.laps.length};${km};${startStr};${lastLapStr};"${allLapsStr}"`);
  });

  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="rundenlauf-ergebnisse.csv"');
  res.send('\uFEFF' + rows.join('\n'));
});

initStorage().then(() => {
  app.listen(PORT, () => {
    console.log(`Rundenlauf-App läuft auf Port ${PORT}`);
  });
});
