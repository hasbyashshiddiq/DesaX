const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const os = require('os');

const USER_PORT = 3001;
const ADMIN_PORT = 3002;
const DB_PATH = path.join(__dirname, 'database.json');

// Akun Pengelola (Admin) resmi yang telah disiapkan untuk pengujian
const OFFICIAL_ADMIN_EMAIL = 'admin@desax.go.id';
const OFFICIAL_ADMIN_PASSWORD = 'AdminDesaX2026!';

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, storedHash) {
  const [salt, key] = storedHash.split(':');
  const hashBuffer = crypto.scryptSync(password, salt, 64);
  const keyBuffer = Buffer.from(key, 'hex');
  return crypto.timingSafeEqual(hashBuffer, keyBuffer);
}

function maskEmail(email) {
  const [name, domain] = email.split('@');
  if (!name || !domain) return '***';
  const visible = name.slice(0, Math.min(2, name.length));
  return `${visible}***@${domain}`;
}

function initDatabase() {
  if (!fs.existsSync(DB_PATH)) {
    const initialData = {
      users: [
        {
          id: 'admin-001',
          email: OFFICIAL_ADMIN_EMAIL,
          password_hash: hashPassword(OFFICIAL_ADMIN_PASSWORD),
          role: 'admin',
          created_at: new Date().toISOString()
        }
      ],
      surveys: [],
      tokens: {}
    };
    fs.writeFileSync(DB_PATH, JSON.stringify(initialData, null, 2), 'utf8');
  }
}

function readDB() {
  initDatabase();
  try {
    return JSON.parse(fs.readFileSync(DB_PATH, 'utf8'));
  } catch (err) {
    initDatabase();
    return JSON.parse(fs.readFileSync(DB_PATH, 'utf8'));
  }
}

function writeDB(data) {
  const tempPath = `${DB_PATH}.tmp`;
  fs.writeFileSync(tempPath, JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(tempPath, DB_PATH);
}

// Pool koneksi Real-Time SSE untuk Dashboard Admin
const sseClients = new Set();

function broadcastRealTimeUpdate(eventPayload) {
  const message = `data: ${JSON.stringify(eventPayload)}\n\n`;
  for (const client of sseClients) {
    try {
      client.write(message);
    } catch (e) {
      sseClients.delete(client);
    }
  }
}

function getLocalIPAddresses() {
  const interfaces = os.networkInterfaces();
  const addresses = [];
  for (const iface of Object.values(interfaces)) {
    for (const details of iface) {
      if (details.family === 'IPv4' && !details.internal) {
        addresses.push(details.address);
      }
    }
  }
  return addresses;
}

// Middleware Autentikasi
function authenticate(requiredRole) {
  return (req, res, next) => {
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ')
      ? authHeader.slice(7)
      : req.query.token;

    if (!token) {
      return res.status(401).json({ message: 'Sesi tidak ditemukan. Silakan login terlebih dahulu.' });
    }

    const db = readDB();
    const session = db.tokens[token];
    if (!session) {
      return res.status(401).json({ message: 'Sesi telah berakhir atau tidak valid. Silakan login ulang.' });
    }

    if (requiredRole && session.role !== requiredRole) {
      return res.status(403).json({ message: 'Anda tidak memiliki hak akses untuk halaman ini.' });
    }

    req.user = session;
    req.token = token;
    next();
  };
}

// Router API Terpusat (Digunakan bersama oleh Website User & Website Admin)
const apiRouter = express.Router();

// Registrasi Akun Masyarakat
apiRouter.post('/auth/register', (req, res) => {
  const { email, password } = req.body || {};
  const cleanEmail = String(email || '').trim().toLowerCase();
  const cleanPassword = String(password || '');

  if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
    return res.status(400).json({ message: 'Format alamat email tidak valid.' });
  }
  if (cleanPassword.length < 6) {
    return res.status(400).json({ message: 'Password minimal terdiri dari 6 karakter.' });
  }
  if (cleanEmail === OFFICIAL_ADMIN_EMAIL) {
    return res.status(403).json({ message: 'Email ini dikhususkan untuk pengelola sistem.' });
  }

  const db = readDB();
  const exists = db.users.find((u) => u.email === cleanEmail);
  if (exists) {
    return res.status(409).json({ message: 'Email sudah terdaftar. Silakan langsung login.' });
  }

  const newUser = {
    id: `usr-${Date.now()}`,
    email: cleanEmail,
    password_hash: hashPassword(cleanPassword),
    role: 'user',
    created_at: new Date().toISOString()
  };

  db.users.push(newUser);
  const token = crypto.randomBytes(32).toString('hex');
  db.tokens[token] = {
    email: newUser.email,
    role: newUser.role,
    created_at: new Date().toISOString()
  };
  writeDB(db);

  res.status(201).json({
    message: 'Pendaftaran berhasil.',
    token,
    user: { email: newUser.email, role: newUser.role }
  });
});

// Login (Membedakan Hak Akses User vs Admin)
apiRouter.post('/auth/login', (req, res) => {
  const { email, password, portal } = req.body || {};
  const cleanEmail = String(email || '').trim().toLowerCase();
  const cleanPassword = String(password || '');

  if (!cleanEmail || !cleanPassword) {
    return res.status(400).json({ message: 'Email dan password wajib diisi.' });
  }

  const db = readDB();
  const user = db.users.find((u) => u.email === cleanEmail);

  if (!user || !verifyPassword(cleanPassword, user.password_hash)) {
    return res.status(401).json({ message: 'Email atau password salah.' });
  }

  if (portal === 'admin' && user.role !== 'admin') {
    return res.status(403).json({
      message: 'Akses ditolak. Akun masyarakat tidak dapat masuk ke Portal Pengelola (Admin).'
    });
  }

  if (portal === 'user' && user.role === 'admin') {
    return res.status(403).json({
      message: 'Akun pengelola silakan masuk melalui Website Pengelola (Admin).'
    });
  }

  const token = crypto.randomBytes(32).toString('hex');
  db.tokens[token] = {
    email: user.email,
    role: user.role,
    created_at: new Date().toISOString()
  };
  writeDB(db);

  res.json({
    message: 'Login berhasil.',
    token,
    user: { email: user.email, role: user.role }
  });
});

// Cek Sesi Login
apiRouter.get('/auth/me', authenticate(), (req, res) => {
  res.json({ user: { email: req.user.email, role: req.user.role } });
});

// Logout
apiRouter.post('/auth/logout', authenticate(), (req, res) => {
  const db = readDB();
  delete db.tokens[req.token];
  writeDB(db);
  res.json({ message: 'Berhasil keluar.' });
});

// Kirim Survei Masyarakat
apiRouter.post('/surveys', authenticate('user'), (req, res) => {
  const {
    service_type,
    sub_service,
    service_date,
    disability_status,
    scores,
    overall_satisfied,
    feedback
  } = req.body || {};

  const validServices = [
    'Administrasi Kependudukan',
    'Surat Keterangan & Pengantar Umum'
  ];

  const validDisabilities = [
    'Tidak/Non-Disabilitas',
    'Disabilitas Fisik',
    'Disabilitas Intelektual',
    'Disabilitas Mental',
    'Disabilitas Sensorik'
  ];

  if (!validServices.includes(service_type)) {
    return res.status(400).json({ message: 'Jenis pelayanan tidak valid.' });
  }
  if (!service_date || !/^\d{4}-\d{2}-\d{2}$/.test(service_date)) {
    return res.status(400).json({ message: 'Tanggal menerima pelayanan wajib diisi.' });
  }
  if (!validDisabilities.includes(disability_status)) {
    return res.status(400).json({ message: 'Status disabilitas wajib dipilih.' });
  }

  const keys = ['u1', 'u2', 'u3', 'u4', 'u5', 'u6', 'u7', 'u8', 'u9'];
  if (!scores || typeof scores !== 'object') {
    return res.status(400).json({ message: 'Jawaban sembilan unsur survei wajib diisi.' });
  }
  for (const k of keys) {
    const val = Number(scores[k]);
    if (![1, 2, 3, 4].includes(val)) {
      return res.status(400).json({ message: `Pertanyaan ${k.toUpperCase()} wajib dijawab dengan skor 1–4.` });
    }
  }

  if (typeof overall_satisfied !== 'boolean') {
    return res.status(400).json({ message: 'Pertanyaan kepuasan keseluruhan wajib dijawab.' });
  }

  const db = readDB();

  // Cegah pengiriman survei ganda untuk transaksi pelayanan yang sama
  const duplicate = db.surveys.find(
    (s) =>
      s.email === req.user.email &&
      s.service_type === service_type &&
      s.service_date === service_date
  );

  if (duplicate) {
    return res.status(409).json({
      message:
        'Survei ganda terdeteksi: Anda sudah mengirimkan penilaian untuk jenis pelayanan dan tanggal pelayanan yang sama.'
    });
  }

  const newSurvey = {
    id: `srv-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
    email: req.user.email,
    masked_email: maskEmail(req.user.email),
    service_type,
    sub_service: String(sub_service || '').trim(),
    service_date,
    disability_status,
    scores: {
      u1: Number(scores.u1),
      u2: Number(scores.u2),
      u3: Number(scores.u3),
      u4: Number(scores.u4),
      u5: Number(scores.u5),
      u6: Number(scores.u6),
      u7: Number(scores.u7),
      u8: Number(scores.u8),
      u9: Number(scores.u9)
    },
    overall_satisfied,
    feedback: String(feedback || '').trim(),
    submitted_at: new Date().toISOString()
  };

  db.surveys.unshift(newSurvey);
  writeDB(db);

  // Kirim sinyal Real-Time ke seluruh Dashboard Admin yang terbuka
  broadcastRealTimeUpdate({
    type: 'NEW_SURVEY',
    total: db.surveys.length,
    timestamp: newSurvey.submitted_at
  });

  res.status(201).json({
    message: 'Penilaian survei berhasil dikirim dan direkam.',
    id: newSurvey.id
  });
});

// Ambil Semua Data Survei untuk Admin (Informasi email responden disamarkan demi privasi)
apiRouter.get('/admin/surveys', authenticate('admin'), (req, res) => {
  const db = readDB();
  const sanitizedSurveys = db.surveys.map(({ email, ...rest }) => rest);
  res.json({
    surveys: sanitizedSurveys,
    server_time: new Date().toISOString()
  });
});

// Stream Real-Time SSE untuk Dashboard Admin
apiRouter.get('/admin/stream', authenticate('admin'), (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders();

  res.write(`data: ${JSON.stringify({ type: 'CONNECTED' })}\n\n`);
  sseClients.add(res);

  const heartbeat = setInterval(() => {
    try {
      res.write(': ping\n\n');
    } catch (e) {
      clearInterval(heartbeat);
      sseClients.delete(res);
    }
  }, 20000);

  req.on('close', () => {
    clearInterval(heartbeat);
    sseClients.delete(res);
  });
});

// Informasi jaringan untuk QR Code agar otomatis dapat dipindai dari HP
apiRouter.get('/network-info', (req, res) => {
  const ips = getLocalIPAddresses();
  res.json({
    lan_ip: ips[0] || 'localhost',
    all_ips: ips,
    user_port: USER_PORT,
    admin_port: ADMIN_PORT
  });
});

// Server 1: Website Masyarakat (User) -> Port 3001
const userApp = express();
userApp.use(cors());
userApp.use(express.json());
userApp.use('/api', apiRouter);
userApp.use(express.static(path.join(__dirname, 'public-user')));

// Server 2: Website Pengelola (Admin) -> Port 3002
const adminApp = express();
adminApp.use(cors());
adminApp.use(express.json());
adminApp.use('/api', apiRouter);
adminApp.use(express.static(path.join(__dirname, 'public-admin')));

initDatabase();

userApp.listen(USER_PORT, '0.0.0.0', () => {
  const ips = getLocalIPAddresses();
  const lan = ips[0] ? `http://${ips[0]}:${USER_PORT}` : '';
  console.log('=================================================================');
  console.log('  SIKEMAS DESA X - SERVER TERINTEGRASI BERHASIL DIJALANKAN');
  console.log('=================================================================');
  console.log(`  [1] Website Masyarakat (User)  : http://localhost:${USER_PORT}`);
  if (lan) console.log(`      Akses HP (Wi-Fi/Hotspot)   : ${lan}`);
});

adminApp.listen(ADMIN_PORT, '0.0.0.0', () => {
  const ips = getLocalIPAddresses();
  const lan = ips[0] ? `http://${ips[0]}:${ADMIN_PORT}` : '';
  console.log(`  [2] Website Pengelola (Admin)  : http://localhost:${ADMIN_PORT}`);
  if (lan) console.log(`      Akses HP/Laptop Admin      : ${lan}`);
  console.log('-----------------------------------------------------------------');
  console.log(`  Kredensial Login Pengelola (Admin):`);
  console.log(`  Email    : ${OFFICIAL_ADMIN_EMAIL}`);
  console.log(`  Password : ${OFFICIAL_ADMIN_PASSWORD}`);
  console.log('=================================================================');
});