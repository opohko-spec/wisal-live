
'use strict';

const express = require('express');
const cors = require('cors');
const admin = require('firebase-admin');
const crypto = require('crypto');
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

const IMAGEKIT_PRIVATE_KEY = process.env.IMAGEKIT_PRIVATE_KEY;
const IMAGEKIT_PUBLIC_KEY = process.env.IMAGEKIT_PUBLIC_KEY;
const IMAGEKIT_URL_ENDPOINT = process.env.IMAGEKIT_URL_ENDPOINT;

const METERED_USERNAME = process.env.METERED_USERNAME;
const METERED_CREDENTIAL = process.env.METERED_CREDENTIAL;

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

if (!admin.apps.length) {
  admin.initializeApp({
    credential: admin.credential.cert(serviceAccount)
  });
}

const db = admin.firestore();

const GIFT_CATALOG = {
  rose:  { name: 'وردة', cost: 50, xp: 10 },
  crown: { name: 'تاج', cost: 250, xp: 50 },
  car:   { name: 'سيارة', cost: 1000, xp: 200 }
};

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

/* ImageKit secure upload authentication */
app.get('/api/imagekit/auth', requireAuth, async (req, res) => {
  try {
    if (
      !IMAGEKIT_PRIVATE_KEY ||
      !IMAGEKIT_PUBLIC_KEY ||
      !IMAGEKIT_URL_ENDPOINT
    ) {
      return res.status(503).json({
        error: 'ImageKit is not configured'
      });
    }

    const user = await admin.auth().getUser(req.user.uid);

    if (user.disabled) {
      return res.status(403).json({
        error: 'Account disabled'
      });
    }

    const token = crypto.randomUUID();
    const expire = Math.floor(Date.now() / 1000) + 30 * 60;

    const signature = crypto
      .createHmac('sha1', IMAGEKIT_PRIVATE_KEY)
      .update(token + expire)
      .digest('hex');

    res.set('Cache-Control', 'no-store');

    return res.json({
      token,
      expire,
      signature,
      publicKey: IMAGEKIT_PUBLIC_KEY,
      urlEndpoint: IMAGEKIT_URL_ENDPOINT
    });
  } catch (error) {
    console.error('ImageKit authentication failed:', error.message);

    return res.status(500).json({
      error: 'Could not create image upload authentication'
    });
  }
});

/* Metered TURN configuration - protected endpoint */
app.get('/api/turn/ice-servers', requireAuth, async (req, res) => {
  try {
    if (!METERED_USERNAME || !METERED_CREDENTIAL) {
      return res.status(503).json({
        error: 'TURN service is not configured'
      });
    }

    const user = await admin.auth().getUser(req.user.uid);

    if (user.disabled) {
      return res.status(403).json({
        error: 'Account disabled'
      });
    }

    res.set('Cache-Control', 'no-store');

    return res.json({
      iceServers: [
        {
          urls: 'stun:stun.relay.metered.ca:80'
        },
        {
          urls: 'turn:global.relay.metered.ca:80',
          username: METERED_USERNAME,
          credential: METERED_CREDENTIAL
        },
        {
          urls: 'turn:global.relay.metered.ca:80?transport=tcp',
          username: METERED_USERNAME,
          credential: METERED_CREDENTIAL
        },
        {
          urls: 'turn:global.relay.metered.ca:443',
          username: METERED_USERNAME,
          credential: METERED_CREDENTIAL
        },
        {
          urls: 'turns:global.relay.metered.ca:443?transport=tcp',
          username: METERED_USERNAME,
          credential: METERED_CREDENTIAL
        }
      ]
    });
  } catch (error) {
    console.error('TURN configuration failed:', error.message);

    return res.status(500).json({
      error: 'Could not load TURN configuration'
    });
  }
});

/* Health check */
app.get('/health', (req, res) => {
  res.json({
    ok: true,
    service: 'WISAL LIVE API'
  });
});

/* Current user */
app.get('/api/me', requireAuth, async (req, res) => {
  try {
    const isOwner = req.user.uid === OWNER_UID;
    const snap = await db.collection('users').doc(req.user.uid).get();
    const data = snap.exists ? snap.data() : {};
    
  res.json({
  uid: req.user.uid,
  ownerUid: OWNER_UID,
  numericId: data.numericId || '',
  coins: Number(data.coins ?? 0),
  isOwner,
  role: isOwner ? 'owner' : 'member',
  level: isOwner ? 50 : Number(data.level) || 1
});
  } catch (error) {
    console.error('User profile failed:', error.message);

    res.status(500).json({
      error: 'Could not load user profile'
    });
  }
});

/* Owner activation */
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

    await db.collection('users').doc(OWNER_UID).set(
      { level: 50 },
      { merge: true }
    );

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

/* LiveKit token */
app.post('/api/livekit/token', requireAuth, async (req, res) => {
  try {
    const roomName = String(req.body?.roomName || '').trim();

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
});
/* Secure daily reward claim */
app.post('/api/rewards/daily-claim', requireAuth, async (req, res) => {
  const uid = req.user.uid;

  const userRef = db.collection('users').doc(uid);
  const dailyRef = userRef.collection('rewards').doc('dailyLogin');
  const ledgerRef = db.collection('coinTransactions').doc();

  try {
    const result = await db.runTransaction(async (tx) => {
      const [userSnap, dailySnap] = await Promise.all([
        tx.get(userRef),
        tx.get(dailyRef)
      ]);

      if (!userSnap.exists) {
        throw new Error('USER_NOT_FOUND');
      }

      const now = Date.now();
      const lastClaim = dailySnap.exists
        ? dailySnap.data().lastClaimAt
        : null;

      if (lastClaim && typeof lastClaim.toMillis === 'function') {
        if (now - lastClaim.toMillis() < 24 * 60 * 60 * 1000) {
          throw new Error('ALREADY_CLAIMED');
        }
      }

      const currentCoins = Number(userSnap.data().coins || 0);

      if (!Number.isSafeInteger(currentCoins) || currentCoins < 0) {
        throw new Error('INVALID_BALANCE');
      }

      const newBalance = currentCoins + 20;

      tx.update(userRef, {
        coins: newBalance
      });

      tx.set(dailyRef, {
        lastClaimAt: admin.firestore.FieldValue.serverTimestamp(),
        reward: 20
      });

      tx.set(ledgerRef, {
        uid,
        type: 'daily_reward',
        amount: 20,
        balanceAfter: newBalance,
        createdAt: admin.firestore.FieldValue.serverTimestamp()
      });

      return { coins: newBalance };
    });

    res.json({
      ok: true,
      reward: 20,
      coins: result.coins
    });

  } catch (error) {
    if (error.message === 'ALREADY_CLAIMED') {
      return res.status(429).json({
        error: 'لقد حصلت على المكافأة اليومية بالفعل'
      });
    }

    if (error.message === 'USER_NOT_FOUND') {
      return res.status(404).json({
        error: 'المستخدم غير موجود'
      });
    }

    console.error('Daily reward failed:', error.message);

    res.status(500).json({
      error: 'تعذر استلام المكافأة اليومية'
    });
  }
});
/* Send gifts */
app.post('/api/gifts/send', requireAuth, async (req, res) => {
  const senderUid = req.user.uid;
  const { roomId, recipientUid, giftId, requestId } = req.body || {};
  const gift = GIFT_CATALOG[giftId];

  if (!roomId || !recipientUid || !gift || !requestId) {
    return res.status(400).json({
      error: 'بيانات الهدية غير مكتملة'
    });
  }

  if (recipientUid === senderUid) {
    return res.status(400).json({
      error: 'لا يمكنك إرسال هدية لنفسك'
    });
  }

  const senderRef = db.collection('users').doc(senderUid);
  const receiverRef = db.collection('users').doc(recipientUid);
  const txRef = db.collection('giftTransactions').doc(String(requestId));

  const msgRef = db.collection('rooms')
    .doc(String(roomId))
    .collection('messages')
    .doc();

  try {
    const result = await db.runTransaction(async (t) => {
      const existingTx = await t.get(txRef);

      if (existingTx.exists) return existingTx.data();

      const [senderSnap, receiverSnap] = await Promise.all([
        t.get(senderRef),
        t.get(receiverRef)
      ]);

      if (!senderSnap.exists || !receiverSnap.exists) {
        throw new Error('USER_NOT_FOUND');
      }

      const senderData = senderSnap.data() || {};
      const receiverData = receiverSnap.data() || {};

      const senderCoins = Number(senderData.coins ?? 0);
      const receiverCoins = Number(receiverData.coins ?? 0);

      if (senderCoins < gift.cost) {
        throw new Error('INSUFFICIENT_COINS');
      }

      const nextSenderCoins = senderCoins - gift.cost;
      const nextReceiverCoins = receiverCoins + gift.cost;
      const nextXp = Number(senderData.xp ?? 0) + gift.xp;

      const nextLevel =
        senderUid === OWNER_UID
          ? 50
          : Math.min(
              50,
              Math.max(
                Number(senderData.level ?? 1),
                Math.floor(nextXp / 500) + 1
              )
            );

      t.update(senderRef, {
        coins: nextSenderCoins,
        xp: nextXp,
        level: nextLevel
      });

      t.update(receiverRef, {
        coins: nextReceiverCoins
      });

      const senderNumericId = senderData.numericId || '----';
      const recipientNumericId = receiverData.numericId || '----';

      const record = {
        requestId: String(requestId),
        roomId: String(roomId),
        senderUid,
        senderNumericId,
        recipientUid,
        recipientNumericId,
        giftId,
        giftName: gift.name,
        cost: gift.cost,
        createdAt: admin.firestore.FieldValue.serverTimestamp()
      };

      t.set(txRef, record);

      t.set(msgRef, {
        type: 'gift',
        senderUid,
        senderNumericId,
        senderName: senderData.name || 'عضو وصال',
        recipientUid,
        recipientNumericId,
        giftName: gift.name,
        cost: gift.cost,
        text: `🎁 أرسل ${gift.name} (🪙${gift.cost}) إلى ID: ${recipientNumericId}`,
        createdAt: admin.firestore.FieldValue.serverTimestamp()
      });

      return {
        senderCoins: nextSenderCoins,
        level: nextLevel,
        giftName: gift.name,
        cost: gift.cost
      };
    });

    return res.json({
      ok: true,
      ...result
    });
  } catch (error) {
    if (error.message === 'INSUFFICIENT_COINS') {
      return res.status(409).json({
        error: 'رصيد العملات غير كافٍ'
      });
    }

    if (error.message === 'USER_NOT_FOUND') {
      return res.status(404).json({
        error: 'المستخدم غير موجود'
      });
    }

    console.error('Gift send failed:', error.message);

    return res.status(500).json({
      error: 'تعذر إتمام عملية الإهداء'
    });
  }
});
/* Public member search for private chat */
app.get('/api/members/search', requireAuth, async (req, res) => {
  try {
    const q = String(req.query.q || '').trim().toLowerCase();

    if (q.length > 40) {
      return res.status(400).json({
        error: 'Search text is too long'
      });
    }

    const snap = await db.collection('users')
      .limit(200)
      .get();

    const members = [];

    snap.forEach(doc => {
      if (doc.id === req.user.uid) return;

      const data = doc.data() || {};
      const name = String(
        data.displayName || data.name || 'عضو وصال'
      );
      const numericId = String(data.numericId || '');

      if (
        q &&
        !name.toLowerCase().includes(q) &&
        !numericId.includes(q)
      ) return;

      members.push({
        uid: doc.id,
        name,
        numericId,
        photoURL: data.photoURL || ''
      });
    });

    return res.json({
      ok: true,
      members: members.slice(0, 30)
    });

  } catch (error) {
    console.error('Member search failed:', error.message);

    return res.status(500).json({
      error: 'تعذر تحميل قائمة الأعضاء'
    });
  }
});
/* Owner users list */
app.get('/api/owner/users', requireAuth, requireOwner, async (req, res) => {
  try {
    const [authResult, fsSnap] = await Promise.all([
      admin.auth().listUsers(100),
      db.collection('users').get()
    ]);

    const fsMap = new Map();

    fsSnap.forEach(docSnap => {
      fsMap.set(docSnap.id, docSnap.data() || {});
    });

    const users = authResult.users.map(user => {
      const profile = fsMap.get(user.uid) || {};

      return {
        uid: user.uid,
        numericId: profile.numericId || '',
        email: user.email || '',
        name: profile.name || user.displayName || '',
        coins: Number(profile.coins ?? 0),
        disabled: user.disabled,
        level: user.uid === OWNER_UID
          ? 50
          : Number(profile.level ?? user.customClaims?.level) || 1
      };
    });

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

/* Owner change member level */
app.post('/api/owner/users/:uid/level', requireAuth, requireOwner, async (req, res) => {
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

    await Promise.all([
      admin.auth().setCustomUserClaims(targetUid, {
        ...existing,
        level
      }),
      db.collection('users').doc(targetUid).set(
        { level },
        { merge: true }
      )
    ]);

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
});
/* WISAL HOST ROOMS */

app.get('/api/host-rooms', requireAuth, async (req, res) => {
  try {
    const snap = await db.collection('hostRooms').get();

    const rooms = snap.docs.map(doc => ({
      ...doc.data(),
      hostUid: doc.id
    }));

    res.json({ ok: true, rooms });
  } catch (error) {
    console.error('Host rooms list failed:', error.message);
    res.status(500).json({ error: 'تعذر تحميل غرف المضيفين' });
  }
});

app.post('/api/host-rooms/me', requireAuth, async (req, res) => {
  try {
    const title = String(req.body?.title || '').trim();
    const description = String(req.body?.description || '').trim();

    if (title.length < 3 || title.length > 40) {
      return res.status(400).json({
        error: 'اسم الغرفة يجب أن يكون بين 3 و40 حرفاً'
      });
    }

    if (description.length > 160) {
      return res.status(400).json({
        error: 'وصف الغرفة طويل جداً'
      });
    }

    const account = await admin.auth().getUser(req.user.uid);

    if (account.disabled) {
      return res.status(403).json({ error: 'الحساب معطل' });
    }

    const userDoc = await db.collection('users')
      .doc(req.user.uid).get();

    const userData = userDoc.exists ? userDoc.data() : {};

    const roomData = {
      roomId: 'host_' + req.user.uid,
      hostUid: req.user.uid,
      hostName: userData.displayName ||
        userData.name ||
        account.displayName ||
        account.email ||
        'مضيف وصال',
      hostPhoto: userData.photoURL || '',
      title,
      description,
      updatedAt: admin.firestore.FieldValue.serverTimestamp()
    };

    const ref = db.collection('hostRooms').doc(req.user.uid);
    const old = await ref.get();

    if (!old.exists) {
      roomData.createdAt =
        admin.firestore.FieldValue.serverTimestamp();
    }

    await ref.set(roomData, { merge: true });

    res.json({ ok: true, room: roomData });
  } catch (error) {
    console.error('Host room save failed:', error.message);
    res.status(500).json({ error: 'تعذر حفظ الغرفة' });
  }
});

/* Owner Royal Gift - Free for owner only */
app.post(
  '/api/gifts/owner-special',
  requireAuth,
  requireOwner,
  async (req, res) => {
    try {
      const senderUid = req.user.uid;
      const roomId = String(req.body?.roomId || '').trim();
      const recipientUid = String(req.body?.recipientUid || '').trim();
      const requestId = String(req.body?.requestId || '').trim();

      if (
        !roomId ||
        roomId.length > 120 ||
        roomId.includes('/') ||
        !recipientUid ||
        recipientUid === senderUid ||
        !requestId ||
        !/^[a-zA-Z0-9_-]{8,120}$/.test(requestId)
      ) {
        return res.status(400).json({
          error: 'بيانات الهدية الملكية غير صحيحة'
        });
      }

      const recipientRef = db.collection('users').doc(recipientUid);

      const memberRef = db.collection('voiceRooms')
        .doc(roomId)
        .collection('members')
        .doc(recipientUid);

      const txRef = db.collection('ownerGiftTransactions')
        .doc(senderUid + '_' + requestId);

      const msgRef = db.collection('rooms')
        .doc(roomId)
        .collection('messages')
        .doc();

      const result = await db.runTransaction(async (tx) => {
        const oldTx = await tx.get(txRef);

        if (oldTx.exists) {
          return {
            alreadySent: true,
            giftName: 'هدية عبود الملكية'
          };
        }

        const [recipientSnap, memberSnap] = await Promise.all([
          tx.get(recipientRef),
          tx.get(memberRef)
        ]);

        if (!recipientSnap.exists) {
          throw new Error('RECIPIENT_NOT_FOUND');
        }

        if (!memberSnap.exists) {
          throw new Error('RECIPIENT_NOT_IN_ROOM');
        }

        const recipientData = recipientSnap.data() || {};

        const record = {
          requestId,
          roomId,
          senderUid,
          recipientUid,
          recipientName:
            recipientData.name ||
            recipientData.displayName ||
            'عضو وصال',
          giftId: 'aboud_royal',
          giftName: 'هدية عبود الملكية',
          cost: 0,
          createdAt: admin.firestore.FieldValue.serverTimestamp()
        };

        tx.set(txRef, record);

        tx.set(msgRef, {
          type: 'gift',
          giftId: 'aboud_royal',
          giftName: 'هدية عبود الملكية',
          cost: 0,
          senderUid,
          senderName: 'مالك وصال لايف',
          recipientUid,
          recipientName: record.recipientName,
          text:
            '👑 مالك وصال لايف أهدى ' +
            record.recipientName +
            ' هدية عبود الملكية 👑',
          createdAt: admin.firestore.FieldValue.serverTimestamp()
        });

        return {
          alreadySent: false,
          giftName: 'هدية عبود الملكية',
          cost: 0,
          recipientName: record.recipientName
        };
      });

      return res.json({
        ok: true,
        ...result
      });

    } catch (error) {
      if (error.message === 'RECIPIENT_NOT_FOUND') {
        return res.status(404).json({
          error: 'المستلم غير موجود'
        });
      }

      if (error.message === 'RECIPIENT_NOT_IN_ROOM') {
        return res.status(400).json({
          error: 'يجب أن يكون المستلم داخل الغرفة'
        });
      }

      console.error('Owner royal gift failed:', error.message);

      return res.status(500).json({
        error: 'تعذر إرسال الهدية الملكية'
      });
    }
  }
);

/* Daily free luck game - one play per 24 hours */
app.post('/api/luck/daily-play', requireAuth, async (req, res) => {
  const uid = req.user.uid;
  const userRef = db.collection('users').doc(uid);
  const luckRef = userRef.collection('rewards').doc('dailyLuck');
  const ledgerRef = db.collection('coinTransactions').doc();

  const prizes = [
    { max: 70000, multiplier: 1 },
    { max: 90000, multiplier: 2 },
    { max: 98000, multiplier: 5 },
    { max: 99500, multiplier: 10 },
    { max: 99950, multiplier: 100 },
    { max: 99999, multiplier: 1000 },
    { max: 100000, multiplier: 10000 }
  ];

  try {
    const result = await db.runTransaction(async (tx) => {
      const [userSnap, luckSnap] = await Promise.all([
        tx.get(userRef),
        tx.get(luckRef)
      ]);

      if (!userSnap.exists) throw new Error('USER_NOT_FOUND');

      const now = Date.now();
      const lastPlay = luckSnap.exists
        ? luckSnap.data().lastPlayAt
        : null;

      if (lastPlay && typeof lastPlay.toMillis === 'function') {
        if (now - lastPlay.toMillis() < 24 * 60 * 60 * 1000) {
          throw new Error('ALREADY_PLAYED');
        }
      }

      const currentCoins = Number(userSnap.data().coins || 0);

      if (!Number.isSafeInteger(currentCoins) || currentCoins < 0) {
        throw new Error('INVALID_BALANCE');
      }

      const roll = crypto.randomInt(100000);
      const prize = prizes.find(item => roll < item.max);
      const reward = prize.multiplier;
      const newBalance = currentCoins + reward;

      if (!Number.isSafeInteger(newBalance)) {
        throw new Error('BALANCE_LIMIT');
      }

      tx.update(userRef, { coins: newBalance });

      tx.set(luckRef, {
        lastPlayAt: admin.firestore.FieldValue.serverTimestamp(),
        reward,
        multiplier: prize.multiplier
      });

      tx.set(ledgerRef, {
        uid,
        type: 'daily_luck_reward',
        amount: reward,
        multiplier: prize.multiplier,
        balanceAfter: newBalance,
        createdAt: admin.firestore.FieldValue.serverTimestamp()
      });

      return {
        coins: newBalance,
        reward,
        multiplier: prize.multiplier,
        nextClaimAt: now + 24 * 60 * 60 * 1000
      };
    });

    return res.json({ ok: true, ...result });

  } catch (error) {
    if (error.message === 'ALREADY_PLAYED') {
      return res.status(429).json({
        error: 'لقد استخدمت محاولة الحظ اليوم. عُد بعد مرور 24 ساعة.'
      });
    }

    if (error.message === 'USER_NOT_FOUND') {
      return res.status(404).json({
        error: 'المستخدم غير موجود'
      });
    }

    console.error('Daily luck failed:', error.message);

    return res.status(500).json({
      error: 'تعذر تنفيذ محاولة الحظ'
    });
  }
});

/* Not found */
app.use((req, res) => {
  res.status(404).json({
    error: 'Not found'
  });
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`WISAL LIVE API listening on port ${PORT}`);
});
