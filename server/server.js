
'use strict';

const express = require('express');
const cors = require('cors');
const admin = require('firebase-admin');
const { AccessToken } = require('livekit-server-sdk');

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '32kb' }));

const PORT = Number(process.env.PORT) || 3000;
const OWNER_UID = process.env.OWNER_UID;
const ALLOWED_ORIGIN =
  process.env.ALLOWED_ORIGIN || 'https://opohko-spec.github.io';

const LIVEKIT_API_KEY = process.env.LIVEKIT_API_KEY;
const LIVEKIT_API_SECRET = process.env.LIVEKIT_API_SECRET;
const LIVEKIT_URL = process.env.LIVEKIT_URL;

if (
  !process.env.FIREBASE_SERVICE_ACCOUNT_JSON ||
  !OWNER_UID ||
  !LIVEKIT_API_KEY ||
  !LIVEKIT_API_SECRET ||
  !LIVEKIT_URL
) {
  console.error('Missing required environment variables.');
  process.exit(1);
}

let serviceAccount;

try {
  serviceAccount = JSON.parse(
    process.env.FIREBASE_SERVICE_ACCOUNT_JSON
  );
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

/* فحص الخادم */
app.get('/health', (req, res) => {
  res.json({
    ok: true,
    service: 'WISAL LIVE API'
  });
});

/* بيانات العضو */
app.get('/api/me', requireAuth, (req, res) => {
  const isOwner = req.user.uid === OWNER_UID;

  res.json({
    uid: req.user.uid,
    isOwner,
    role: isOwner ? 'owner' : 'member',
    level: isOwner ? 50 : Number(req.user.level) || 1
  });
});

/* تفعيل المالك */
app.post(
  '/api/owner/activate',
  requireAuth,
  requireOwner,
  async (req, res) => {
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
  }
);

/* إصدار تذكرة دخول الغرفة الصوتية */
app.post(
  '/api/livekit/token',
  requireAuth,
  async (req, res) => {
    try {
      const roomName = String(
        req.body?.roomName || ''
      ).trim();

      if (
        !roomName ||
        roomName.length > 80 ||
        !/^[a-zA-Z0-9_-]+$/.test(roomName)
      ) {
        return res.status(400).json({
          error: 'Invalid room name'
        });
      }

      const user = await admin.auth().getUser(req.user.uid);

      if (user.disabled) {
        return res.status(403).json({
          error: 'Account disabled'
        });
      }

      const isOwner = req.user.uid === OWNER_UID;

      const token = new AccessToken(
        LIVEKIT_API_KEY,
        LIVEKIT_API_SECRET,
        {
          identity: req.user.uid,
          name: user.displayName || user.email || 'WISAL Member',
          ttl: '10m'
        }
      );

      token.addGrant({
        roomJoin: true,
        room: roomName,
        canPublish: true,
        canSubscribe: true,
        canPublishData: true
      });

      const jwt = await token.toJwt();

      res.json({
        ok: true,
        token: jwt,
        serverUrl: LIVEKIT_URL,
        roomName,
        isOwner
      });
    } catch (error) {
      console.error('LiveKit token failed:', error.message);
      res.status(500).json({
        error: 'Could not create room access token'
      });
    }
  }
);

/* قائمة الأعضاء */
app.get(
  '/api/owner/users',
  requireAuth,
  requireOwner,
  async (req, res) => {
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
  }
);

/* تعديل مستوى العضو */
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

      if (
        !Number.isInteger(level) ||
        level < 1 ||
        level > 50
      ) {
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

/* المسارات غير الموجودة */
app.use((req, res) => {
  res.status(404).json({
    error: 'Not found'
  });
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`WISAL LIVE API listening on port ${PORT}`);
});
