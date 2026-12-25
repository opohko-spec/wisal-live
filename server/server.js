
'use strict';

const express = require('express');
const cors = require('cors');
const admin = require('firebase-admin');

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '32kb' }));

const PORT = Number(process.env.PORT) || 3000;
const OWNER_UID = process.env.OWNER_UID;
const ALLOWED_ORIGIN =
  process.env.ALLOWED_ORIGIN || 'https://opohko-spec.github.io';

if (!process.env.FIREBASE_SERVICE_ACCOUNT_JSON || !OWNER_UID) {
  console.error('Missing required environment variables.');
  process.exit(1);
}

let serviceAccount;

try {
  serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT_JSON);
} catch (error) {
  console.error('Invalid Firebase service account JSON.');
  process.exit(1);
}

admin.initializeApp({
  credential: admin.credential.cert(serviceAccount)
});

app.use(cors({
  origin(origin, callback) {
    if (!origin || origin === ALLOWED_ORIGIN) {
      return callback(null, true);
    }
    return callback(new Error('Origin not allowed'));
  },
  methods: ['GET', 'POST', 'OPTIONS'],
  allowedHeaders: ['Authorization', 'Content-Type']
}));

function requireAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const match = header.match(/^Bearer\s+(.+)$/i);

  if (!match) {
    return res.status(401).json({
      error: 'Authorization token required'
    });
  }

  admin.auth().verifyIdToken(match[1])
    .then(decoded => {
      req.user = decoded;
      next();
    })
    .catch(() => {
      res.status(401).json({
        error: 'Invalid or expired login token'
      });
    });
}

function requireOwner(req, res, next) {
  if (!req.user || req.user.uid !== OWNER_UID) {
    return res.status(403).json({
      error: 'Owner access only'
    });
  }
  next();
}

app.get('/health', (req, res) => {
  res.json({
    ok: true,
    service: 'WISAL LIVE API'
  });
});

app.get('/api/me', requireAuth, (req, res) => {
  const isOwner = req.user.uid === OWNER_UID;

  res.json({
    uid: req.user.uid,
    isOwner,
    role: isOwner ? 'owner' : 'member',
    level: isOwner ? 50 : Number(req.user.level) || 1
  });
});

app.post('/api/owner/activate', requireAuth, requireOwner, async (req, res) => {
  try {
    const userRecord = await admin.auth().getUser(OWNER_UID);
    const existing = userRecord.customClaims || {};

    await admin.auth().setCustomUserClaims(OWNER_UID, {
      ...existing,
      role: 'owner',
      isOwner: true,
      level: 50
    });

    res.json({
      ok: true,
      message: 'Owner permissions assigned.'
    });
  } catch (error) {
    console.error('Owner activation failed:', error.message);
    res.status(500).json({
      error: 'Could not activate owner permissions'
    });
  }
});

/* قائمة الأعضاء ومستوياتهم */
app.get('/api/owner/users', requireAuth, requireOwner, async (req, res) => {
  try {
    const result = await admin.auth().listUsers(100);

    const users = result.users.map(user => ({
      uid: user.uid,
      email: user.email || '',
      displayName: user.displayName || '',
      disabled: user.disabled,
      level: user.uid === OWNER_UID
        ? 50
        : Number(user.customClaims?.level) || 1,
      createdAt: user.metadata.creationTime || '',
      lastSignInAt: user.metadata.lastSignInTime || ''
    }));

    res.json({
      ok: true,
      count: users.length,
      users
    });
  } catch (error) {
    console.error('Users list failed:', error.message);
    res.status(500).json({
      error: 'Could not load users'
    });
  }
});

/* تعديل مستوى العضو - للمالك فقط */
app.post(
  '/api/owner/users/:uid/level',
  requireAuth,
  requireOwner,
  async (req, res) => {
    try {
      const targetUid = req.params.uid;
      const level = req.body?.level;

      if (targetUid === OWNER_UID) {
        return res.status(403).json({
          error: 'Owner level cannot be changed'
        });
      }

      if (!Number.isInteger(level) || level < 1 || level > 50) {
        return res.status(400).json({
          error: 'Level must be an integer from 1 to 50'
        });
      }

      const userRecord = await admin.auth().getUser(targetUid);
      const existing = userRecord.customClaims || {};

      await admin.auth().setCustomUserClaims(targetUid, {
        ...existing,
        level
      });

      res.json({
        ok: true,
        uid: targetUid,
        level
      });
    } catch (error) {
      console.error('Level update failed:', error.message);
      res.status(500).json({
        error: 'Could not update member level'
      });
    }
  }
);

app.use((req, res) => {
  res.status(404).json({
    error: 'Not found'
  });
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`WISAL LIVE API listening on port ${PORT}`);
});
