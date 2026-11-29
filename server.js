const express = require('express');
const crypto = require('crypto');
const admin = require('firebase-admin');

const path = require('path');
const fs = require('fs');

// Initialize Firebase Admin with service account credentials, env var or project ID
if (!admin.apps.length) {
    const defaultKeyPath = path.join(__dirname, 'noor-418f3-firebase-adminsdk-fbsvc-b625414e03.json');
    const serviceAccountPath = process.env.GOOGLE_APPLICATION_CREDENTIALS || (fs.existsSync(defaultKeyPath) ? defaultKeyPath : null);

    if (process.env.FIREBASE_SERVICE_ACCOUNT_BASE64) {
        try {
            const rawJson = Buffer.from(process.env.FIREBASE_SERVICE_ACCOUNT_BASE64, 'base64').toString('utf8');
            const sa = JSON.parse(rawJson);
            admin.initializeApp({
                credential: admin.credential.cert(sa),
                projectId: sa.project_id || 'noor-418f3'
            });
            console.log('[Firebase Admin] Initialized from FIREBASE_SERVICE_ACCOUNT_BASE64');
        } catch (e) {
            console.error('[Firebase Admin] Error parsing FIREBASE_SERVICE_ACCOUNT_BASE64:', e.message);
        }
    } else if (process.env.FIREBASE_SERVICE_ACCOUNT) {
        try {
            const sa = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT);
            admin.initializeApp({
                credential: admin.credential.cert(sa),
                projectId: sa.project_id || 'noor-418f3'
            });
            console.log('[Firebase Admin] Initialized from FIREBASE_SERVICE_ACCOUNT');
        } catch (e) {
            console.error('[Firebase Admin] Error parsing FIREBASE_SERVICE_ACCOUNT:', e.message);
        }
    } else if (serviceAccountPath && fs.existsSync(serviceAccountPath)) {
        const serviceAccount = require(serviceAccountPath);
        admin.initializeApp({
            credential: admin.credential.cert(serviceAccount),
            projectId: serviceAccount.project_id || 'noor-418f3'
        });
        console.log('[Firebase Admin] Initialized with Service Account file');
    } else {
        admin.initializeApp({
            projectId: process.env.FIREBASE_PROJECT_ID || 'noor-418f3'
        });
        console.log('[Firebase Admin] Initialized with Application Default Credentials / Project ID');
    }
}

const db = admin.firestore();
const app = express();

const SALLA_APP_ID = process.env.SALLA_APP_ID || '617127874';
const SALLA_WEBHOOK_SECRET = process.env.SALLA_WEBHOOK_SECRET || '';

const PLAN_CONFIG = {
    trial: { days: 3, label: 'تجريبي (3 أيام)' },
    monthly: { days: 30, label: 'شهري (30 يوماً)' },
    quarterly: { days: 90, label: 'ربع سنوي (90 يوماً)' },
    semi_annual: { days: 180, label: 'نصف سنوي (180 يوماً)' },
    yearly: { days: 365, label: 'سنوي (365 يوماً)' },
    lifetime: { days: 36500, label: 'دائم (مدى الحياة ♾️)' }
};

function resolvePlanDetails(planInput, durationDays, amount) {
    const normalized = String(planInput || '').trim().toLowerCase();
    const parsedDays = parseInt(durationDays, 10);
    if (!isNaN(parsedDays) && parsedDays > 0) {
        if (parsedDays >= 365 && (normalized === 'yearly' || normalized === 'annual' || !normalized)) {
            return { plan: 'yearly', days: 365, label: PLAN_CONFIG.yearly.label };
        }
        if (PLAN_CONFIG[normalized]) {
            return { plan: normalized, days: parsedDays, label: PLAN_CONFIG[normalized].label };
        }
        return { plan: 'custom', days: parsedDays, label: `مخصص (${parsedDays} يوماً)` };
    }
    if (normalized === 'annual' || normalized === 'year' || normalized === 'yearly' || normalized.includes('سنوي') || normalized.includes('365')) {
        return { plan: 'yearly', days: 365, label: PLAN_CONFIG.yearly.label };
    }
    if (normalized === 'monthly' || normalized === 'month' || normalized.includes('شهري') || normalized.includes('30')) {
        return { plan: 'monthly', days: 30, label: PLAN_CONFIG.monthly.label };
    }
    if (PLAN_CONFIG[normalized]) {
        return { plan: normalized, days: PLAN_CONFIG[normalized].days, label: PLAN_CONFIG[normalized].label };
    }
    const numAmount = Number(amount);
    if (!isNaN(numAmount) && numAmount >= 300) {
        return { plan: 'yearly', days: 365, label: PLAN_CONFIG.yearly.label };
    }
    return { plan: 'monthly', days: 30, label: PLAN_CONFIG.monthly.label };
}

function toMillis(ts) {
    if (!ts) return 0;
    if (typeof ts.toDate === 'function') return ts.toDate().getTime();
    if (typeof ts === 'number') return ts;
    const parsed = new Date(ts).getTime();
    return isNaN(parsed) ? 0 : parsed;
}

function verifySallaWebhookSignature(rawBody, signatureHeader, secret = process.env.SALLA_WEBHOOK_SECRET || SALLA_WEBHOOK_SECRET) {
    if (!secret || !signatureHeader || !rawBody) {
        return false;
    }
    const cleanSig = String(signatureHeader).trim().replace(/^sha256=/i, '').toLowerCase();
    if (!/^[a-f0-9]{64}$/.test(cleanSig)) {
        return false;
    }
    const payloadBuf = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(String(rawBody), 'utf8');
    const expectedHex = crypto.createHmac('sha256', secret).update(payloadBuf).digest('hex').toLowerCase();
    try {
        return crypto.timingSafeEqual(Buffer.from(cleanSig, 'hex'), Buffer.from(expectedHex, 'hex'));
    } catch (_) {
        return false;
    }
}

function buildSallaEventId(headers, body) {
    const explicitId = (headers && (headers['x-salla-event-id'] || headers['x-event-id'])) || (body && (body.id || body.event_id));
    if (explicitId) {
        return `salla_${String(explicitId).replace(/[^a-zA-Z0-9_-]/g, '_')}`;
    }
    const dataId = body && body.data ? (body.data.id || body.data.order_id || body.data.reference_id || '') : '';
    const statusSlug = body && body.data && body.data.status ? (body.data.status.slug || body.data.status.name || body.data.status) : '';
    const paymentStatus = body && body.data ? (body.data.payment_status || '') : '';
    const fingerprint = JSON.stringify({
        event: body && body.event,
        merchant: body && body.merchant,
        dataId,
        statusSlug,
        paymentStatus,
        createdAt: body && body.created_at
    });
    return 'salla_' + crypto.createHash('sha256').update(fingerprint).digest('hex').slice(0, 32);
}

function evaluateSubscriptionSnapshot(subDocData, userDisabled, deviceBindingData, currentDeviceId, pendingOrderDoc = null, nowMs = Date.now()) {
    const expiresAtMs = subDocData ? toMillis(subDocData.expiresAt) : 0;
    const startAtMs = subDocData ? toMillis(subDocData.startAt) : 0;

    let subStatus = 'none';
    if (pendingOrderDoc && (!subDocData || subDocData.status !== 'active' || (expiresAtMs > 0 && expiresAtMs <= nowMs))) {
        subStatus = 'pending_approval';
    }
    if (subDocData) {
        if (userDisabled || subDocData.status === 'suspended') {
            subStatus = 'suspended';
        } else if (subDocData.status === 'cancelled') {
            subStatus = 'cancelled';
        } else if (subDocData.status === 'expired' || (expiresAtMs > 0 && expiresAtMs <= nowMs)) {
            subStatus = 'expired';
        } else if (subDocData.status === 'active') {
            subStatus = 'active';
        } else if (subDocData.status) {
            subStatus = subDocData.status;
        }
    }

    const proEnabled = subStatus === 'active' && !userDisabled && (expiresAtMs === 0 || expiresAtMs > nowMs);
    const remainingDays = proEnabled && expiresAtMs > nowMs
        ? Math.max(0, Math.ceil((expiresAtMs - nowMs) / (24 * 60 * 60 * 1000)))
        : 0;

    let deviceStatus = 'UNBOUND';
    let boundDeviceId = null;
    if (deviceBindingData) {
        boundDeviceId = deviceBindingData.deviceId || null;
        if (deviceBindingData.status === 'BLOCKED') {
            deviceStatus = 'BLOCKED';
        } else if (deviceBindingData.status === 'BOUND') {
            if (currentDeviceId && boundDeviceId && boundDeviceId !== currentDeviceId) {
                deviceStatus = 'MISMATCH';
            } else {
                deviceStatus = 'BOUND';
            }
        } else {
            deviceStatus = deviceBindingData.status || 'UNBOUND';
        }
    }

    const authorized = proEnabled && deviceStatus !== 'MISMATCH' && deviceStatus !== 'BLOCKED';

    return {
        authorized,
        proEnabled,
        subscription: {
            status: subStatus,
            plan: subDocData ? (subDocData.plan || 'monthly') : (pendingOrderDoc ? pendingOrderDoc.plan : 'none'),
            planLabel: subDocData ? (subDocData.planLabel || (PLAN_CONFIG[subDocData.plan]?.label || 'شهري (30 يوماً)')) : (pendingOrderDoc ? pendingOrderDoc.planLabel : 'غير مشترك'),
            startAt: startAtMs ? new Date(startAtMs).toISOString() : null,
            expiresAt: expiresAtMs ? new Date(expiresAtMs).toISOString() : null,
            remainingDays,
            sallaAppId: SALLA_APP_ID,
            lastOrderId: subDocData ? (subDocData.lastOrderId || null) : null
        },
        deviceBinding: {
            status: deviceStatus,
            boundDeviceId
        },
        pendingOrder: pendingOrderDoc ? {
            orderId: pendingOrderDoc.orderId || pendingOrderDoc.id || null,
            plan: pendingOrderDoc.plan,
            planLabel: pendingOrderDoc.planLabel,
            status: pendingOrderDoc.status,
            paymentMethod: pendingOrderDoc.paymentMethod || 'bank_transfer',
            transferReference: pendingOrderDoc.transferReference || null
        } : null,
        serverTime: new Date(nowMs).toISOString()
    };
}

app.use(express.json({
    limit: '5mb',
    verify: (req, _res, buf) => {
        req.rawBody = buf;
    }
}));

// Public Health Check Endpoint
app.get('/health', (req, res) => {
    res.json({
        status: 'UP',
        service: 'noor-device-auth-server',
        timestamp: new Date().toISOString()
    });
});

// In-memory rate limiting map: ip/uid -> array of timestamps
const rateLimits = new Map();
function checkRateLimit(key, maxRequests = 10, windowMs = 60000) {
    const now = Date.now();
    const timestamps = (rateLimits.get(key) || []).filter(t => now - t < windowMs);
    if (timestamps.length >= maxRequests) {
        return false;
    }
    timestamps.push(now);
    rateLimits.set(key, timestamps);
    return true;
}

// Authentication & Session Middleware
async function authenticateToken(req, res, next) {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return res.status(401).json({ error: 'Missing or invalid Authorization header', code: 'MISSING_AUTH_HEADER' });
    }

    const idToken = authHeader.split('Bearer ')[1];
    try {
        // Cryptographically verify Firebase ID Token (signature, exp, aud, iss) via Google x509 certs
        let decodedToken;
        try {
            decodedToken = await admin.auth().verifyIdToken(idToken, false);
        } catch (verifyErr) {
            return res.status(401).json({ error: 'Invalid authentication token: ' + verifyErr.message, code: 'INVALID_ID_TOKEN' });
        }

        req.user = decodedToken;
        next();
    } catch (err) {
        return res.status(401).json({ error: 'Authentication failed: ' + err.message });
    }
}

// 1. GET /api/device/challenge
// Generates a cryptographically random challenge for possession proof
app.get('/api/device/challenge', authenticateToken, async (req, res) => {
    const uid = req.user.uid;
    if (!checkRateLimit(`chal_${uid}`, 20, 60000)) {
        return res.status(429).json({ error: 'Too many requests. Please slow down.' });
    }

    try {
        const nonce = crypto.randomBytes(32).toString('hex');
        const challengeRef = db.collection('device_challenges').doc(uid);
        await challengeRef.set({
            uid: uid,
            nonce: nonce,
            createdAt: admin.firestore.FieldValue.serverTimestamp(),
            expiresAt: Date.now() + (5 * 60 * 1000) // 5 minutes validity
        });

        res.json({ nonce, expiresAt: Date.now() + (5 * 60 * 1000) });
    } catch (e) {
        res.status(500).json({ error: 'Failed to create challenge: ' + e.message });
    }
});

// 2. POST /api/device/register
// Registers and binds the device using atomic transaction and Keystore signature verification
app.post('/api/device/register', authenticateToken, async (req, res) => {
    const uid = req.user.uid;
    const { deviceId, publicKeyPem, signature, clientMetadata } = req.body;

    if (!deviceId || !publicKeyPem || !signature) {
        return res.status(400).json({ error: 'Missing deviceId, publicKeyPem, or signature' });
    }

    if (!checkRateLimit(`reg_${uid}`, 5, 60000)) {
        return res.status(429).json({ error: 'Rate limit exceeded for device registration' });
    }

    try {
        // Step A: Retrieve and verify challenge
        const challengeDoc = await db.collection('device_challenges').doc(uid).get();
        if (!challengeDoc.exists) {
            return res.status(400).json({ error: 'No active challenge found. Request challenge first.' });
        }

        const challengeData = challengeDoc.data();
        if (Date.now() > challengeData.expiresAt) {
            return res.status(400).json({ error: 'Challenge expired. Please request a new challenge.' });
        }

        // Step B: Verify cryptographic signature (Proof of Possession of Keystore Key)
        // Data signed is: "${uid}:${deviceId}:${nonce}"
        const dataToVerify = `${uid}:${deviceId}:${challengeData.nonce}`;
        const verifier = crypto.createVerify('SHA256');
        verifier.update(Buffer.from(dataToVerify, 'utf-8'));
        const isSignatureValid = verifier.verify(publicKeyPem, signature, 'base64');

        if (!isSignatureValid) {
            // Log security incident
            await db.collection('audit_logs').add({
                eventType: 'SECURITY_ALERT_INVALID_SIGNATURE',
                uid,
                deviceId,
                timestamp: admin.firestore.FieldValue.serverTimestamp()
            });
            return res.status(403).json({ error: 'Cryptographic proof of possession failed. Invalid signature.' });
        }

        // Step C: Atomic Firestore Transaction for One-Device-Per-Account Enforcement
        const bindingRef = db.collection('device_bindings').doc(uid);
        await db.runTransaction(async (transaction) => {
            const currentDoc = await transaction.get(bindingRef);
            if (currentDoc.exists) {
                const existing = currentDoc.data();
                if (existing.status === 'BLOCKED') {
                    throw new Error('DEVICE_BLOCKED: This account device binding is blocked by administrator');
                }
                if (existing.status === 'BOUND') {
                    if (existing.deviceId !== deviceId) {
                        throw new Error(`SECOND_DEVICE_REJECTED: Account is already bound to device ${existing.deviceId}`);
                    }
                    if (existing.publicKeyPem && existing.publicKeyPem !== publicKeyPem) {
                        throw new Error('KEY_REPLACEMENT_FORBIDDEN: Public key replacement is prohibited on registered device');
                    }
                }
            }

            const bindingRecord = {
                uid: uid,
                deviceId: deviceId,
                publicKeyPem: publicKeyPem,
                status: 'BOUND',
                boundAt: admin.firestore.FieldValue.serverTimestamp(),
                lastVerifiedAt: admin.firestore.FieldValue.serverTimestamp(),
                clientMetadata: clientMetadata || {}
            };

            transaction.set(bindingRef, bindingRecord);

            // Audit log inside transaction
            const auditRef = db.collection('audit_logs').doc();
            transaction.set(auditRef, {
                eventType: 'DEVICE_BOUND',
                uid,
                deviceId,
                timestamp: admin.firestore.FieldValue.serverTimestamp()
            });

            // Consume challenge
            transaction.delete(db.collection('device_challenges').doc(uid));

            return bindingRecord;
        });

        const subSnap = await fetchServerSubscriptionSnapshot(uid, deviceId);
        res.json({
            success: true,
            message: 'Device bound successfully',
            status: 'BOUND',
            deviceId,
            proEnabled: subSnap.proEnabled,
            authorized: subSnap.authorized,
            subscription: subSnap.subscription,
            pendingOrder: subSnap.pendingOrder
        });
    } catch (err) {
        if (err.message && err.message.startsWith('DEVICE_BLOCKED')) {
            return res.status(403).json({ error: err.message, code: 'DEVICE_BLOCKED' });
        }
        if (err.message && err.message.startsWith('SECOND_DEVICE_REJECTED')) {
            return res.status(409).json({ error: err.message, code: 'DEVICE_ALREADY_BOUND' });
        }
        res.status(500).json({ error: 'Binding transaction failed: ' + err.message });
    }
});

// 3. POST /api/device/verify
// Verifies that the incoming request is genuinely from the one registered device AND evaluates subscription
app.post('/api/device/verify', authenticateToken, async (req, res) => {
    const uid = req.user.uid;
    const { deviceId, signature, challengeNonce } = req.body;

    if (!deviceId || !signature || !challengeNonce) {
        return res.status(400).json({ error: 'Missing deviceId, signature, or challengeNonce' });
    }

    try {
        const bindingDoc = await db.collection('device_bindings').doc(uid).get();
        if (!bindingDoc.exists) {
            return res.status(404).json({ error: 'No device bound for this account', code: 'DEVICE_NOT_BOUND' });
        }

        const binding = bindingDoc.data();
        if (binding.status === 'BLOCKED') {
            return res.status(403).json({ error: 'تم حظر هذا الجهاز إدارياً', code: 'DEVICE_BLOCKED' });
        }
        if (binding.status !== 'BOUND' || binding.deviceId !== deviceId) {
            return res.status(403).json({ error: 'Device mismatch or unapproved device', code: 'DEVICE_MISMATCH' });
        }

        // Verify signature over "${uid}:${deviceId}:${challengeNonce}"
        const dataToVerify = `${uid}:${deviceId}:${challengeNonce}`;
        const verifier = crypto.createVerify('SHA256');
        verifier.update(Buffer.from(dataToVerify, 'utf-8'));
        const isValid = verifier.verify(binding.publicKeyPem, signature, 'base64');

        if (!isValid) {
            return res.status(403).json({ error: 'Invalid signature for registered device' });
        }

        // Update lastVerifiedAt
        await db.collection('device_bindings').doc(uid).update({
            lastVerifiedAt: admin.firestore.FieldValue.serverTimestamp()
        });

        const subSnap = await fetchServerSubscriptionSnapshot(uid, deviceId);
        res.json({
            verified: true,
            deviceId,
            status: 'BOUND',
            proEnabled: subSnap.proEnabled,
            authorized: subSnap.authorized,
            subscription: subSnap.subscription,
            pendingOrder: subSnap.pendingOrder
        });
    } catch (e) {
        res.status(500).json({ error: 'Verification failed: ' + e.message });
    }
});

// 4. POST /api/device/unbind
// Releases device binding (allows user to bind a new device)
app.post('/api/device/unbind', authenticateToken, async (req, res) => {
    const uid = req.user.uid;
    const { deviceId, signature, reason } = req.body;

    try {
        const bindingRef = db.collection('device_bindings').doc(uid);
        await db.runTransaction(async (transaction) => {
            const currentDoc = await transaction.get(bindingRef);
            if (!currentDoc.exists) {
                throw new Error('NO_BINDING_FOUND');
            }

            const data = currentDoc.data();
            if (data.deviceId !== deviceId) {
                throw new Error('UNAUTHORIZED_DEVICE_UNBIND');
            }

            // Verify signature proof for unbinding
            const dataToVerify = `UNBIND:${uid}:${deviceId}`;
            const verifier = crypto.createVerify('SHA256');
            verifier.update(Buffer.from(dataToVerify, 'utf-8'));
            const isValid = verifier.verify(data.publicKeyPem, signature, 'base64');
            if (!isValid) {
                throw new Error('INVALID_UNBIND_SIGNATURE');
            }

            transaction.delete(bindingRef);

            const auditRef = db.collection('audit_logs').doc();
            transaction.set(auditRef, {
                eventType: 'DEVICE_UNBOUND',
                uid,
                deviceId,
                reason: reason || 'USER_REQUESTED',
                timestamp: admin.firestore.FieldValue.serverTimestamp()
            });
        });

        res.json({ success: true, message: 'Device unbound successfully' });
    } catch (err) {
        res.status(400).json({ error: err.message });
    }
});

// Helper: Fetch live server-side subscription & device snapshot for a user
async function fetchServerSubscriptionSnapshot(uid, currentDeviceId = null) {
    const [userRecord, subDoc, bindingDoc, ordersSnap] = await Promise.all([
        admin.auth().getUser(uid).catch(() => null),
        db.collection('subscriptions').doc(uid).get(),
        db.collection('device_bindings').doc(uid).get(),
        db.collection('orders').where('uid', '==', uid).get().catch(() => ({ docs: [] }))
    ]);

    const subData = subDoc.exists ? subDoc.data() : null;
    const bindingData = bindingDoc.exists ? bindingDoc.data() : null;
    const userDisabled = userRecord ? !!userRecord.disabled : false;

    let pendingOrderDoc = null;
    if (ordersSnap && ordersSnap.docs) {
        const pendingDocs = ordersSnap.docs
            .map(d => ({ id: d.id, ...d.data() }))
            .filter(o => o.status === 'pending_approval')
            .sort((a, b) => toMillis(b.createdAt) - toMillis(a.createdAt));
        if (pendingDocs.length > 0) {
            pendingOrderDoc = pendingDocs[0];
        }
    }

    const snapshot = evaluateSubscriptionSnapshot(subData, userDisabled, bindingData, currentDeviceId, pendingOrderDoc);

    // Auto-persist expired status if timestamp lapsed while stored status was active
    if (subDoc.exists && subData && subData.status === 'active' && snapshot.subscription.status === 'expired') {
        await db.collection('subscriptions').doc(uid).update({
            status: 'expired',
            updatedAt: admin.firestore.FieldValue.serverTimestamp()
        }).catch(() => {});
    }

    return snapshot;
}

// 5. GET & POST /api/subscription/status | /api/subscription/verify
// Authoritative server-side subscription verification (never trust client-only state)
async function handleSubscriptionVerify(req, res) {
    const uid = req.user.uid;
    const currentDeviceId = (req.body && req.body.deviceId) || (req.query && req.query.deviceId) || null;
    try {
        const snapshot = await fetchServerSubscriptionSnapshot(uid, currentDeviceId);
        res.json(snapshot);
    } catch (e) {
        res.status(500).json({ error: 'فشل التحقق من حالة الاشتراك من الخادم: ' + e.message, code: 'SUBSCRIPTION_VERIFY_ERROR' });
    }
}
app.get('/api/subscription/status', authenticateToken, handleSubscriptionVerify);
app.post('/api/subscription/verify', authenticateToken, handleSubscriptionVerify);

// 6. POST /api/orders/bank-transfer
// Submits a bank transfer receipt for admin review. NEVER activates subscription before admin approval.
app.post('/api/orders/bank-transfer', authenticateToken, async (req, res) => {
    const uid = req.user.uid;
    const email = req.user.email || req.body.email || '';
    if (!checkRateLimit(`bank_${uid}`, 10, 60000)) {
        return res.status(429).json({ error: 'محاولات كثيرة جداً، يرجى المحاولة لاحقاً' });
    }

    const {
        plan,
        transferReference,
        bankName,
        senderName,
        amount,
        receiptImageBase64,
        receiptFileName,
        notes
    } = req.body || {};

    const cleanPlan = (plan === 'yearly' || plan === 'monthly') ? plan : null;
    if (!cleanPlan) {
        return res.status(400).json({ error: 'يرجى اختيار باقة صالحة: شهري (30 يوماً) أو سنوي (365 يوماً)' });
    }
    if (!transferReference || String(transferReference).trim().length < 3) {
        return res.status(400).json({ error: 'رقم مرجع الحوالة مطلوب' });
    }
    if (!senderName || String(senderName).trim().length < 2) {
        return res.status(400).json({ error: 'اسم المحوّل مطلوب' });
    }
    if (!receiptImageBase64 || String(receiptImageBase64).trim().length < 20) {
        return res.status(400).json({ error: 'إرفاق صورة إيصال التحويل البنكي إلزامي' });
    }
    if (String(receiptImageBase64).length > 3500000) {
        return res.status(400).json({ error: 'حجم صورة الإيصال كبير جداً (الحد الأقصى 2.5 ميجابايت)' });
    }

    const refClean = String(transferReference).trim();
    const planDetails = PLAN_CONFIG[cleanPlan];

    try {
        // Prevent duplicate transfer reference reuse across orders
        const dupSnap = await db.collection('orders').where('transferReference', '==', refClean).get();
        const hasActiveOrUsedDup = dupSnap.docs.some(d => {
            const st = d.data().status;
            return st === 'approved' || st === 'pending_approval';
        });
        if (hasActiveOrUsedDup) {
            return res.status(409).json({ error: 'رقم الحوالة البنكية مستخدم مسبقاً في طلب قيد المراجعة أو معتمد.' });
        }

        const orderId = `BANK_${Date.now()}_${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
        const orderDoc = {
            orderId,
            uid,
            email,
            source: 'bank_transfer',
            paymentMethod: 'bank_transfer',
            sallaAppId: SALLA_APP_ID,
            plan: cleanPlan,
            planLabel: planDetails.label,
            durationDays: planDetails.days,
            amount: Number(amount) || (cleanPlan === 'yearly' ? 299 : 49),
            currency: 'SAR',
            transferReference: refClean,
            bankName: String(bankName || 'تحويل بنكي').trim(),
            senderName: String(senderName).trim(),
            receiptImageBase64: String(receiptImageBase64).trim(),
            receiptFileName: String(receiptFileName || 'receipt.jpg').trim(),
            notes: String(notes || '').trim(),
            status: 'pending_approval',
            activated: false,
            createdAt: admin.firestore.FieldValue.serverTimestamp(),
            updatedAt: admin.firestore.FieldValue.serverTimestamp()
        };

        await db.collection('orders').doc(orderId).set(orderDoc);

        await db.collection('audit_logs').add({
            eventType: 'BANK_TRANSFER_SUBMITTED',
            uid,
            orderId,
            plan: cleanPlan,
            transferReference: refClean,
            timestamp: admin.firestore.FieldValue.serverTimestamp()
        });

        res.status(201).json({
            success: true,
            orderId,
            status: 'pending_approval',
            activated: false,
            message: 'تم استلام طلب التحويل البنكي والإيصال بنجاح. سيتم تفعيل اشتراكك فور مراجعة الدفع واعتماده من الإدارة.'
        });
    } catch (e) {
        res.status(500).json({ error: 'فشل حفظ طلب التحويل البنكي: ' + e.message });
    }
});

// 7. GET /api/orders/my-orders
app.get('/api/orders/my-orders', authenticateToken, async (req, res) => {
    try {
        const snap = await db.collection('orders').where('uid', '==', req.user.uid).get();
        const orders = snap.docs
            .map(d => {
                const data = d.data();
                return {
                    orderId: data.orderId || d.id,
                    source: data.source || 'salla',
                    paymentMethod: data.paymentMethod || 'online',
                    plan: data.plan,
                    planLabel: data.planLabel,
                    durationDays: data.durationDays,
                    amount: data.amount,
                    currency: data.currency || 'SAR',
                    transferReference: data.transferReference || null,
                    status: data.status,
                    activated: !!data.activated,
                    rejectionReason: data.rejectionReason || null,
                    createdAt: toMillis(data.createdAt) ? new Date(toMillis(data.createdAt)).toISOString() : null
                };
            })
            .sort((a, b) => (b.createdAt || '').localeCompare(a.createdAt || ''));

        res.json({ orders });
    } catch (e) {
        res.status(500).json({ error: 'فشل جلب طلباتك: ' + e.message });
    }
});

// 8. POST /api/webhooks/salla
// Processes Salla App Store & Order Webhooks for App ID 617127874 with HMAC verification & idempotency
app.post('/api/webhooks/salla', async (req, res) => {
    const signature = req.headers['x-salla-signature'] || req.headers['x-salla-hmac-sha256'];
    const rawBody = req.rawBody || JSON.stringify(req.body || {});
    const secret = process.env.SALLA_WEBHOOK_SECRET || SALLA_WEBHOOK_SECRET;

    if (!verifySallaWebhookSignature(rawBody, signature, secret)) {
        await db.collection('audit_logs').add({
            eventType: 'SALLA_WEBHOOK_INVALID_SIGNATURE',
            sallaAppId: SALLA_APP_ID,
            ip: req.ip,
            timestamp: admin.firestore.FieldValue.serverTimestamp()
        }).catch(() => {});
        return res.status(401).json({ error: 'Invalid Salla webhook signature' });
    }

    const payload = req.body || {};
    const eventName = String(payload.event || '').toLowerCase();
    const data = payload.data || {};
    const incomingAppId = payload.app_id || data.app_id || (data.app && data.app.id);
    if (incomingAppId && String(incomingAppId) !== String(SALLA_APP_ID)) {
        return res.status(403).json({ error: 'Mismatched Salla App ID' });
    }

    const eventId = buildSallaEventId(req.headers, payload);
    const orderIdRaw = data.reference_id || data.id || data.order_id || eventId;
    const orderId = `SALLA_${String(orderIdRaw).replace(/[^a-zA-Z0-9_-]/g, '_')}`;

    const customerEmail = String(
        (data.customer && data.customer.email) ||
        data.customer_email ||
        data.email ||
        ''
    ).trim().toLowerCase();

    const paymentMethod = String(
        data.payment_method ||
        (data.payment && data.payment.method) ||
        'online'
    ).toLowerCase();

    const paymentStatus = String(
        data.payment_status ||
        (data.payment && data.payment.status) ||
        (data.status && (data.status.slug || data.status.name || data.status)) ||
        ''
    ).toLowerCase();

    const firstItem = Array.isArray(data.items) && data.items.length > 0 ? data.items[0] : {};
    const totalAmount = (data.amounts && data.amounts.total && data.amounts.total.amount) || data.amount || data.price || 0;
    const planHint = data.plan || firstItem.sku || firstItem.name || data.plan_name || '';
    const planInfo = resolvePlanDetails(planHint, data.duration_days, totalAmount);

    try {
        // Atomic idempotency gate: reject duplicate webhook delivery
        const eventRef = db.collection('webhook_events').doc(eventId);
        const alreadyProcessed = await db.runTransaction(async (tx) => {
            const evDoc = await tx.get(eventRef);
            if (evDoc.exists) {
                return true;
            }
            tx.set(eventRef, {
                eventId,
                eventName,
                orderId,
                sallaAppId: SALLA_APP_ID,
                receivedAt: admin.firestore.FieldValue.serverTimestamp()
            });
            return false;
        });

        if (alreadyProcessed) {
            return res.status(200).json({ received: true, duplicate: true, eventId });
        }

        // Determine event action
        const isCancellationOrExpiry = eventName.includes('cancel') ||
            eventName.includes('expired') ||
            eventName.includes('refund') ||
            ['canceled', 'cancelled', 'refunded', 'expired'].includes(paymentStatus);

        const isBankTransferPending = paymentMethod.includes('bank') &&
            !['paid', 'completed', 'confirmed', 'approved'].includes(paymentStatus);

        const isConfirmedPayment = !isBankTransferPending && (
            eventName === 'app.subscription.started' ||
            eventName === 'app.subscription.renewed' ||
            eventName === 'order.payment.updated' && ['paid', 'completed', 'confirmed'].includes(paymentStatus) ||
            ['paid', 'completed', 'confirmed'].includes(paymentStatus)
        );

        // Locate or provision Firebase user if email exists
        let targetUser = null;
        if (customerEmail) {
            try {
                targetUser = await admin.auth().getUserByEmail(customerEmail);
            } catch (e) {
                if (e.code === 'auth/user-not-found' && isConfirmedPayment) {
                    targetUser = await admin.auth().createUser({
                        email: customerEmail,
                        password: crypto.randomBytes(12).toString('base64url')
                    });
                }
            }
        }

        const orderRef = db.collection('orders').doc(orderId);

        if (isCancellationOrExpiry) {
            await orderRef.set({
                orderId,
                uid: targetUser ? targetUser.uid : null,
                email: customerEmail,
                source: 'salla',
                sallaAppId: SALLA_APP_ID,
                status: 'cancelled',
                updatedAt: admin.firestore.FieldValue.serverTimestamp()
            }, { merge: true });

            if (targetUser) {
                await db.collection('subscriptions').doc(targetUser.uid).set({
                    status: 'cancelled',
                    cancelledAt: admin.firestore.FieldValue.serverTimestamp(),
                    cancelReason: `Salla event: ${eventName}`,
                    updatedAt: admin.firestore.FieldValue.serverTimestamp()
                }, { merge: true });
            }

            await db.collection('audit_logs').add({
                eventType: 'SALLA_WEBHOOK_CANCELLED',
                orderId,
                uid: targetUser ? targetUser.uid : null,
                email: customerEmail,
                eventName,
                timestamp: admin.firestore.FieldValue.serverTimestamp()
            });

            return res.status(200).json({ received: true, action: 'cancelled', orderId });
        }

        if (!isConfirmedPayment) {
            // Store pending order without activating subscription
            await orderRef.set({
                orderId,
                uid: targetUser ? targetUser.uid : null,
                email: customerEmail,
                source: 'salla',
                paymentMethod,
                sallaAppId: SALLA_APP_ID,
                plan: planInfo.plan,
                planLabel: planInfo.label,
                durationDays: planInfo.days,
                amount: Number(totalAmount) || 0,
                currency: 'SAR',
                status: 'pending_approval',
                activated: false,
                sallaRawEvent: eventName,
                createdAt: admin.firestore.FieldValue.serverTimestamp(),
                updatedAt: admin.firestore.FieldValue.serverTimestamp()
            }, { merge: true });

            await db.collection('audit_logs').add({
                eventType: 'SALLA_ORDER_PENDING_PAYMENT',
                orderId,
                email: customerEmail,
                paymentMethod,
                paymentStatus,
                timestamp: admin.firestore.FieldValue.serverTimestamp()
            });

            return res.status(200).json({ received: true, action: 'pending_approval', activated: false, orderId });
        }

        if (!targetUser) {
            return res.status(202).json({ received: true, action: 'no_customer_email', orderId });
        }

        // Confirmed payment: activate/extend inside atomic transaction guarding duplicate activation per orderId
        const activationResult = await db.runTransaction(async (tx) => {
            const existingOrder = await tx.get(orderRef);
            if (existingOrder.exists && existingOrder.data().activated === true) {
                return { alreadyActivated: true };
            }

            const subRef = db.collection('subscriptions').doc(targetUser.uid);
            const subDoc = await tx.get(subRef);
            const nowMs = Date.now();
            let baseMs = nowMs;
            if (subDoc.exists) {
                const curExpMs = toMillis(subDoc.data().expiresAt);
                if (curExpMs > nowMs && subDoc.data().status === 'active') {
                    baseMs = curExpMs;
                }
            }
            const newExpDate = new Date(baseMs + (planInfo.days * 24 * 60 * 60 * 1000));

            tx.set(subRef, {
                uid: targetUser.uid,
                email: customerEmail,
                status: 'active',
                plan: planInfo.plan,
                planLabel: planInfo.label,
                sallaAppId: SALLA_APP_ID,
                lastOrderId: orderId,
                startAt: subDoc.exists && subDoc.data().startAt ? subDoc.data().startAt : admin.firestore.Timestamp.fromDate(new Date(nowMs)),
                expiresAt: admin.firestore.Timestamp.fromDate(newExpDate),
                suspendedAt: null,
                updatedAt: admin.firestore.FieldValue.serverTimestamp(),
                lastModifiedBy: `salla-webhook:${eventName}`
            }, { merge: true });

            tx.set(orderRef, {
                orderId,
                uid: targetUser.uid,
                email: customerEmail,
                source: 'salla',
                paymentMethod,
                sallaAppId: SALLA_APP_ID,
                plan: planInfo.plan,
                planLabel: planInfo.label,
                durationDays: planInfo.days,
                amount: Number(totalAmount) || 0,
                currency: 'SAR',
                status: 'approved',
                activated: true,
                activatedAt: admin.firestore.FieldValue.serverTimestamp(),
                updatedAt: admin.firestore.FieldValue.serverTimestamp()
            }, { merge: true });

            const auditRef = db.collection('audit_logs').doc();
            tx.set(auditRef, {
                eventType: 'SALLA_WEBHOOK_ACTIVATED',
                uid: targetUser.uid,
                email: customerEmail,
                orderId,
                plan: planInfo.plan,
                durationDays: planInfo.days,
                sallaAppId: SALLA_APP_ID,
                timestamp: admin.firestore.FieldValue.serverTimestamp()
            });

            return { alreadyActivated: false, expiresAt: newExpDate.toISOString() };
        });

        res.status(200).json({
            received: true,
            action: activationResult.alreadyActivated ? 'already_activated' : 'activated',
            orderId,
            uid: targetUser.uid,
            plan: planInfo.plan,
            expiresAt: activationResult.expiresAt || null
        });
    } catch (e) {
        res.status(500).json({ error: 'Salla webhook processing failed: ' + e.message });
    }
});

// Serve static files for Noor Admin Dashboard
app.use(express.static(path.join(__dirname, 'public')));

const ADMIN_EMAILS = ['cursoryousef@gmail.com', 'admin@noor.com'];

// Admin verification middleware
async function requireAdmin(req, res, next) {
    const isExplicitAdmin = req.user && (
        req.user.admin === true ||
        req.user.role === 'admin' ||
        (req.user.email && ADMIN_EMAILS.includes(req.user.email.toLowerCase()))
    );
    if (!isExplicitAdmin) {
        return res.status(403).json({ error: 'عذراً، صلاحيات المدير مطلوبة للوصول إلى هذه الوظيفة.' });
    }
    next();
}

async function requireStaff(req, res, next) {
    const isStaff = req.user && (
        req.user.admin === true ||
        req.user.role === 'admin' ||
        req.user.role === 'support' ||
        (req.user.email && ADMIN_EMAILS.includes(req.user.email.toLowerCase()))
    );
    if (!isStaff) {
        return res.status(403).json({ error: 'عذراً، صلاحيات الإدارة أو الدعم مطلوبة.' });
    }
    next();
}

// -------------------------------------------------------------
// Noor Admin Management & Subscription Control APIs
// -------------------------------------------------------------

// Helper to log administrative operations
async function logAdminAction(adminUid, adminEmail, action, targetUid, details = {}) {
    try {
        await db.collection('audit_logs').add({
            eventType: 'ADMIN_ACTION',
            adminUid: adminUid || 'SYSTEM',
            adminEmail: adminEmail || 'admin',
            action,
            targetUid,
            details,
            timestamp: admin.firestore.FieldValue.serverTimestamp()
        });
    } catch (e) {
        console.error('[Audit Log Error]', e.message);
    }
}

// 1. GET /api/admin/metrics
// Returns summary statistics of users, subscriptions, devices, and orders
app.get('/api/admin/metrics', authenticateToken, requireStaff, async (req, res) => {
    try {
        const [usersResult, subsSnapshot, bindingsSnapshot, ordersSnapshot] = await Promise.all([
            admin.auth().listUsers(1000),
            db.collection('subscriptions').get(),
            db.collection('device_bindings').get(),
            db.collection('orders').get()
        ]);

        const totalAccounts = usersResult.users.length;
        const disabledAccounts = usersResult.users.filter(u => u.disabled).length;

        const now = Date.now();
        const warningWindowMs = 3 * 24 * 60 * 60 * 1000; // 3 days

        let activeCount = 0;
        let expiredCount = 0;
        let suspendedCount = 0;
        let cancelledCount = 0;
        let expiringSoonCount = 0;

        subsSnapshot.forEach(doc => {
            const data = doc.data();
            const expiresAtMs = toMillis(data.expiresAt);
            const isSuspended = data.status === 'suspended';
            const isCancelled = data.status === 'cancelled';
            const isExpired = !isSuspended && !isCancelled && (data.status === 'expired' || (expiresAtMs > 0 && expiresAtMs <= now));
            const isExpiringSoon = !isSuspended && !isCancelled && !isExpired && (expiresAtMs > now && (expiresAtMs - now) <= warningWindowMs);

            if (isSuspended) {
                suspendedCount++;
            } else if (isCancelled) {
                cancelledCount++;
            } else if (isExpired) {
                expiredCount++;
            } else if (data.status === 'active') {
                activeCount++;
            }

            if (isExpiringSoon) {
                expiringSoonCount++;
            }
        });

        let pendingOrdersCount = 0;
        let approvedOrdersCount = 0;
        ordersSnapshot.forEach(doc => {
            const st = doc.data().status;
            if (st === 'pending_approval') pendingOrdersCount++;
            else if (st === 'approved') approvedOrdersCount++;
        });

        res.json({
            totalAccounts,
            disabledAccounts,
            activeCount,
            expiredCount,
            suspendedCount,
            cancelledCount,
            expiringSoonCount,
            boundDevicesCount: bindingsSnapshot.size,
            pendingOrdersCount,
            approvedOrdersCount,
            sallaAppId: SALLA_APP_ID,
            timestamp: new Date().toISOString()
        });
    } catch (e) {
        res.status(500).json({ error: 'فشل جلب الإحصائيات: ' + e.message });
    }
});

// 2. GET /api/admin/users
// Returns list of users with their subscription details, roles, and device bindings
app.get('/api/admin/users', authenticateToken, requireStaff, async (req, res) => {
    try {
        const { search, status, plan } = req.query;
        const [usersResult, subsSnapshot, bindingsSnapshot] = await Promise.all([
            admin.auth().listUsers(1000),
            db.collection('subscriptions').get(),
            db.collection('device_bindings').get()
        ]);

        const subsMap = new Map();
        subsSnapshot.forEach(doc => subsMap.set(doc.id, doc.data()));

        const bindingsMap = new Map();
        bindingsSnapshot.forEach(doc => bindingsMap.set(doc.id, doc.data()));

        const now = Date.now();

        let list = usersResult.users.map(u => {
            const sub = subsMap.get(u.uid) || null;
            const binding = bindingsMap.get(u.uid) || null;

            let computedStatus = 'pending';
            let expiresAtMs = null;
            let startAtMs = null;

            if (sub) {
                if (sub.expiresAt) {
                    expiresAtMs = toMillis(sub.expiresAt);
                }
                if (sub.startAt) {
                    startAtMs = toMillis(sub.startAt);
                }

                if (sub.status === 'suspended' || u.disabled) {
                    computedStatus = 'suspended';
                } else if (sub.status === 'cancelled') {
                    computedStatus = 'cancelled';
                } else if (expiresAtMs && expiresAtMs <= now) {
                    computedStatus = 'expired';
                } else if (sub.status === 'active') {
                    computedStatus = 'active';
                } else {
                    computedStatus = sub.status || 'pending';
                }
            }

            const remainingDays = (computedStatus === 'active' && expiresAtMs && expiresAtMs > now)
                ? Math.max(0, Math.ceil((expiresAtMs - now) / (24 * 60 * 60 * 1000)))
                : 0;

            const isEmailAdmin = u.email && ADMIN_EMAILS.includes(u.email.toLowerCase());
            const role = (u.customClaims && u.customClaims.role) ||
                ((u.customClaims && u.customClaims.admin) || isEmailAdmin ? 'admin' : 'customer');

            return {
                uid: u.uid,
                email: u.email || 'بدون بريد',
                displayName: u.displayName || '',
                disabled: u.disabled,
                isAdmin: role === 'admin',
                role,
                metadata: {
                    creationTime: u.metadata.creationTime,
                    lastSignInTime: u.metadata.lastSignInTime
                },
                subscription: sub ? {
                    plan: sub.plan || 'monthly',
                    planLabel: sub.planLabel || (PLAN_CONFIG[sub.plan]?.label || 'شهري (30 يوماً)'),
                    status: computedStatus,
                    rawStatus: sub.status,
                    startAt: startAtMs ? new Date(startAtMs).toISOString() : null,
                    expiresAt: expiresAtMs ? new Date(expiresAtMs).toISOString() : null,
                    remainingDays,
                    lastOrderId: sub.lastOrderId || null,
                    adminNotes: sub.adminNotes || '',
                    lastModifiedBy: sub.lastModifiedBy || ''
                } : null,
                deviceBinding: binding ? {
                    deviceId: binding.deviceId,
                    status: binding.status,
                    boundAt: binding.boundAt ? (binding.boundAt.toDate ? binding.boundAt.toDate().toISOString() : binding.boundAt) : null,
                    lastVerifiedAt: binding.lastVerifiedAt ? (binding.lastVerifiedAt.toDate ? binding.lastVerifiedAt.toDate().toISOString() : binding.lastVerifiedAt) : null,
                    clientMetadata: binding.clientMetadata || {}
                } : null
            };
        });

        // Apply filters
        if (search) {
            const q = search.trim().toLowerCase();
            list = list.filter(u =>
                u.email.toLowerCase().includes(q) ||
                u.uid.toLowerCase().includes(q) ||
                (u.deviceBinding && u.deviceBinding.deviceId && u.deviceBinding.deviceId.toLowerCase().includes(q)) ||
                (u.subscription && u.subscription.lastOrderId && u.subscription.lastOrderId.toLowerCase().includes(q))
            );
        }

        if (status && status !== 'all') {
            list = list.filter(u => u.subscription && u.subscription.status === status);
        }

        if (plan && plan !== 'all') {
            list = list.filter(u => u.subscription && u.subscription.plan === plan);
        }

        res.json({ users: list, total: list.length });
    } catch (e) {
        res.status(500).json({ error: 'فشل جلب المستخدمين: ' + e.message });
    }
});

// 3. POST /api/admin/users/create
// Creates a new user with temporary password and subscription
app.post('/api/admin/users/create', authenticateToken, requireAdmin, async (req, res) => {
    const { email, password, plan, durationDays, adminNotes } = req.body;
    if (!email || !password) {
        return res.status(400).json({ error: 'البريد الإلكتروني وكلمة المرور مطلوبان' });
    }
    if (password.length < 6) {
        return res.status(400).json({ error: 'كلمة المرور يجب ألا تقل عن 6 أحرف' });
    }

    try {
        const newUser = await admin.auth().createUser({
            email: email.trim(),
            password: password.trim()
        });

        const planDetails = resolvePlanDetails(plan || 'monthly', durationDays);
        const now = new Date();
        const expires = new Date(now.getTime() + (planDetails.days * 24 * 60 * 60 * 1000));

        const subData = {
            uid: newUser.uid,
            email: newUser.email,
            status: 'active',
            plan: planDetails.plan,
            planLabel: planDetails.label,
            sallaAppId: SALLA_APP_ID,
            startAt: admin.firestore.Timestamp.fromDate(now),
            expiresAt: admin.firestore.Timestamp.fromDate(expires),
            createdAt: admin.firestore.FieldValue.serverTimestamp(),
            updatedAt: admin.firestore.FieldValue.serverTimestamp(),
            suspendedAt: null,
            adminNotes: adminNotes || 'تم الإنشاء والتفعيل يدوياً بواسطة لوحة الإدارة',
            lastModifiedBy: req.user.email || req.user.uid
        };

        await db.collection('subscriptions').doc(newUser.uid).set(subData);

        await logAdminAction(req.user.uid, req.user.email, 'CREATE_USER', newUser.uid, {
            email: newUser.email,
            plan: subData.plan,
            durationDays: planDetails.days
        });

        res.json({
            success: true,
            message: 'تم إنشاء المستخدم وتفعيل اشتراكه بنجاح',
            user: {
                uid: newUser.uid,
                email: newUser.email
            }
        });
    } catch (e) {
        res.status(500).json({ error: 'فشل إنشاء المستخدم: ' + e.message });
    }
});

// 4. POST /api/admin/users/set-role
// Controls user role & access privileges (admin | support | customer)
app.post('/api/admin/users/set-role', authenticateToken, requireAdmin, async (req, res) => {
    const { targetUid, role } = req.body || {};
    if (!targetUid || !['admin', 'support', 'customer'].includes(role)) {
        return res.status(400).json({ error: 'يرجى تحديد المستخدم وصلاحية صالحة (admin / support / customer)' });
    }
    if (targetUid === req.user.uid && role !== 'admin') {
        return res.status(400).json({ error: 'لا يمكنك إزالة صلاحية المدير عن حسابك الحالي' });
    }

    try {
        await admin.auth().setCustomUserClaims(targetUid, {
            admin: role === 'admin',
            role
        });

        await logAdminAction(req.user.uid, req.user.email, 'SET_USER_ROLE', targetUid, { role });

        res.json({
            success: true,
            message: `تم تحديث صلاحية المستخدم إلى (${role}) بنجاح`,
            role
        });
    } catch (e) {
        res.status(500).json({ error: 'فشل تحديث صلاحيات المستخدم: ' + e.message });
    }
});

// 5. POST /api/admin/users/send-password-reset
app.post('/api/admin/users/send-password-reset', authenticateToken, requireAdmin, async (req, res) => {
    const { email } = req.body;
    if (!email) {
        return res.status(400).json({ error: 'البريد الإلكتروني مطلوب' });
    }

    try {
        const link = await admin.auth().generatePasswordResetLink(email.trim());
        await logAdminAction(req.user.uid, req.user.email, 'PASSWORD_RESET_LINK_GENERATED', null, { email });

        res.json({
            success: true,
            message: 'تم توليد رابط إعادة تعيين كلمة المرور بنجاح',
            resetLink: link
        });
    } catch (e) {
        res.status(500).json({ error: 'فشل إرسال أو توليد رابط كلمة المرور: ' + e.message });
    }
});

// 6. POST /api/admin/subscriptions/update
app.post('/api/admin/subscriptions/update', authenticateToken, requireAdmin, async (req, res) => {
    const { uid, plan, durationDays, customExpiresAt, adminNotes, status } = req.body;
    if (!uid) {
        return res.status(400).json({ error: 'معرف المستخدم UID مطلوب' });
    }

    try {
        const subRef = db.collection('subscriptions').doc(uid);
        const subDoc = await subRef.get();

        const updateData = {
            updatedAt: admin.firestore.FieldValue.serverTimestamp(),
            lastModifiedBy: req.user.email || req.user.uid,
            sallaAppId: SALLA_APP_ID
        };

        if (adminNotes !== undefined) {
            updateData.adminNotes = adminNotes;
        }

        if (plan) {
            const pInfo = resolvePlanDetails(plan, durationDays);
            updateData.plan = pInfo.plan;
            updateData.planLabel = pInfo.label;
        }

        if (status) {
            updateData.status = status;
            if (status === 'suspended') {
                updateData.suspendedAt = admin.firestore.FieldValue.serverTimestamp();
            } else if (status === 'active') {
                updateData.suspendedAt = null;
                updateData.cancelledAt = null;
            }
        }

        if (customExpiresAt) {
            const expDate = new Date(customExpiresAt);
            if (!isNaN(expDate.getTime())) {
                updateData.expiresAt = admin.firestore.Timestamp.fromDate(expDate);
            }
        } else if (durationDays) {
            const days = parseInt(durationDays, 10);
            if (!isNaN(days) && days > 0) {
                let baseDate = new Date();
                if (subDoc.exists) {
                    const currentExpMs = toMillis(subDoc.data().expiresAt);
                    if (currentExpMs > baseDate.getTime()) {
                        baseDate = new Date(currentExpMs);
                    }
                }
                const newExp = new Date(baseDate.getTime() + (days * 24 * 60 * 60 * 1000));
                updateData.expiresAt = admin.firestore.Timestamp.fromDate(newExp);
            }
        }

        if (!subDoc.exists) {
            const now = new Date();
            updateData.uid = uid;
            updateData.createdAt = admin.firestore.FieldValue.serverTimestamp();
            updateData.startAt = admin.firestore.Timestamp.fromDate(now);
            if (!updateData.status) updateData.status = 'active';
            if (!updateData.plan) {
                updateData.plan = 'monthly';
                updateData.planLabel = PLAN_CONFIG.monthly.label;
            }
            if (!updateData.expiresAt) {
                const exp = new Date(now.getTime() + 30 * 24 * 60 * 60 * 1000);
                updateData.expiresAt = admin.firestore.Timestamp.fromDate(exp);
            }
            await subRef.set(updateData);
        } else {
            await subRef.update(updateData);
        }

        await logAdminAction(req.user.uid, req.user.email, 'UPDATE_SUBSCRIPTION', uid, updateData);

        res.json({
            success: true,
            message: 'تم تحديث بيانات الاشتراك بنجاح',
            updated: updateData
        });
    } catch (e) {
        res.status(500).json({ error: 'فشل تحديث الاشتراك: ' + e.message });
    }
});

// 7. POST /api/admin/subscriptions/extend
app.post('/api/admin/subscriptions/extend', authenticateToken, requireAdmin, async (req, res) => {
    const { uid, days, plan } = req.body;
    const addDays = parseInt(days, 10);
    if (!uid || isNaN(addDays) || addDays <= 0) {
        return res.status(400).json({ error: 'معرف المستخدم وعدد الأيام الصحيحة مطلوبة' });
    }

    try {
        const subRef = db.collection('subscriptions').doc(uid);
        const doc = await subRef.get();
        const now = new Date();
        let baseDate = now;

        if (doc.exists) {
            const currentExpMs = toMillis(doc.data().expiresAt);
            if (currentExpMs > now.getTime()) {
                baseDate = new Date(currentExpMs);
            }
        }

        const newExpiresAt = new Date(baseDate.getTime() + (addDays * 24 * 60 * 60 * 1000));
        const patch = {
            status: 'active',
            startAt: (doc.exists && doc.data().startAt) ? doc.data().startAt : admin.firestore.Timestamp.fromDate(now),
            expiresAt: admin.firestore.Timestamp.fromDate(newExpiresAt),
            suspendedAt: null,
            cancelledAt: null,
            updatedAt: admin.firestore.FieldValue.serverTimestamp(),
            lastModifiedBy: req.user.email || req.user.uid
        };
        if (plan) {
            const pInfo = resolvePlanDetails(plan, addDays);
            patch.plan = pInfo.plan;
            patch.planLabel = pInfo.label;
        }
        await subRef.set(patch, { merge: true });

        await logAdminAction(req.user.uid, req.user.email, 'EXTEND_SUBSCRIPTION', uid, {
            addedDays: addDays,
            newExpiresAt: newExpiresAt.toISOString()
        });

        res.json({
            success: true,
            message: `تم تجديد/تمديد الاشتراك بنجاح بمقدار ${addDays} يوماً`,
            expiresAt: newExpiresAt.toISOString()
        });
    } catch (e) {
        res.status(500).json({ error: 'فشل تمديد الاشتراك: ' + e.message });
    }
});

// 8. POST /api/admin/subscriptions/toggle-status
app.post('/api/admin/subscriptions/toggle-status', authenticateToken, requireAdmin, async (req, res) => {
    const { uid, status, disableAuthUser } = req.body;
    if (!uid || !['active', 'suspended'].includes(status)) {
        return res.status(400).json({ error: 'معرف المستخدم والحالة (active أو suspended) مطلوبان' });
    }

    try {
        const subRef = db.collection('subscriptions').doc(uid);
        await subRef.set({
            status: status,
            suspendedAt: status === 'suspended' ? admin.firestore.FieldValue.serverTimestamp() : null,
            updatedAt: admin.firestore.FieldValue.serverTimestamp(),
            lastModifiedBy: req.user.email || req.user.uid
        }, { merge: true });

        if (disableAuthUser !== undefined) {
            await admin.auth().updateUser(uid, {
                disabled: status === 'suspended'
            });
        }

        await logAdminAction(req.user.uid, req.user.email, status === 'suspended' ? 'SUSPEND_SUBSCRIPTION' : 'ACTIVATE_SUBSCRIPTION', uid, {
            status,
            authDisabled: status === 'suspended'
        });

        res.json({
            success: true,
            message: status === 'suspended' ? 'تم إيقاف الاشتراك بنجاح' : 'تم استئناف وتفعيل الاشتراك بنجاح'
        });
    } catch (e) {
        res.status(500).json({ error: 'فشل تغيير حالة الاشتراك: ' + e.message });
    }
});

// 9. POST /api/admin/subscriptions/cancel
app.post('/api/admin/subscriptions/cancel', authenticateToken, requireAdmin, async (req, res) => {
    const { uid, reason } = req.body || {};
    if (!uid) {
        return res.status(400).json({ error: 'معرف المستخدم UID مطلوب' });
    }

    try {
        await db.collection('subscriptions').doc(uid).set({
            status: 'cancelled',
            cancelledAt: admin.firestore.FieldValue.serverTimestamp(),
            cancelReason: reason || 'إلغاء من لوحة الإدارة',
            updatedAt: admin.firestore.FieldValue.serverTimestamp(),
            lastModifiedBy: req.user.email || req.user.uid
        }, { merge: true });

        await logAdminAction(req.user.uid, req.user.email, 'CANCEL_SUBSCRIPTION', uid, {
            reason: reason || 'إلغاء من لوحة الإدارة'
        });

        res.json({
            success: true,
            message: 'تم إلغاء الاشتراك وإيقاف مزايا Pro بنجاح'
        });
    } catch (e) {
        res.status(500).json({ error: 'فشل إلغاء الاشتراك: ' + e.message });
    }
});

// 10. POST /api/admin/reset-device
// Releases device binding for a user from Admin Dashboard
app.post('/api/admin/reset-device', authenticateToken, requireAdmin, async (req, res) => {
    const targetUid = req.body.targetUid || req.body.uid;
    const reason = req.body.reason || 'إعادة تعيين الجهاز من لوحة الإدارة';
    if (!targetUid) {
        return res.status(400).json({ error: 'معرف المستخدم targetUid مطلوب' });
    }

    try {
        const bindingRef = db.collection('device_bindings').doc(targetUid);
        const doc = await bindingRef.get();
        const prevDeviceId = doc.exists ? doc.data().deviceId : null;

        await bindingRef.delete();

        await db.collection('audit_logs').add({
            eventType: 'ADMIN_DEVICE_RESET',
            adminUid: req.user.uid,
            adminEmail: req.user.email || 'admin',
            targetUid,
            previousDeviceId: prevDeviceId,
            reason,
            timestamp: admin.firestore.FieldValue.serverTimestamp()
        });

        res.json({
            success: true,
            message: 'تم فك ربط الجهاز بنجاح، ويمكن للعميل الآن ربط جهاز جديد.'
        });
    } catch (e) {
        res.status(500).json({ error: 'فشل فك ربط الجهاز: ' + e.message });
    }
});

// 11. POST /api/admin/devices/toggle-block
// Blocks or unblocks a bound device
app.post('/api/admin/devices/toggle-block', authenticateToken, requireAdmin, async (req, res) => {
    const { targetUid, blocked, reason } = req.body || {};
    if (!targetUid || typeof blocked !== 'boolean') {
        return res.status(400).json({ error: 'targetUid و blocked مطلوبان' });
    }

    try {
        const bindingRef = db.collection('device_bindings').doc(targetUid);
        const doc = await bindingRef.get();
        if (!doc.exists) {
            return res.status(404).json({ error: 'لا يوجد جهاز مربوط لهذا المستخدم' });
        }
        const nextStatus = blocked ? 'BLOCKED' : 'BOUND';
        await bindingRef.update({
            status: nextStatus,
            blockReason: blocked ? (reason || 'حظر من لوحة الإدارة') : null,
            updatedAt: admin.firestore.FieldValue.serverTimestamp()
        });

        await logAdminAction(req.user.uid, req.user.email, blocked ? 'BLOCK_DEVICE' : 'UNBLOCK_DEVICE', targetUid, {
            deviceId: doc.data().deviceId,
            reason: reason || ''
        });

        res.json({
            success: true,
            status: nextStatus,
            message: blocked ? 'تم حظر الجهاز المربوط بنجاح' : 'تم رفع الحظر عن الجهاز بنجاح'
        });
    } catch (e) {
        res.status(500).json({ error: 'فشل تغيير حالة حظر الجهاز: ' + e.message });
    }
});

// 12. GET /api/admin/orders
// Lists and searches Salla & Bank Transfer orders
app.get('/api/admin/orders', authenticateToken, requireStaff, async (req, res) => {
    try {
        const { search, status, source } = req.query;
        const snap = await db.collection('orders').get();
        let orders = snap.docs.map(doc => {
            const d = doc.data();
            return {
                orderId: d.orderId || doc.id,
                uid: d.uid || null,
                email: d.email || 'غير محدد',
                source: d.source || 'salla',
                paymentMethod: d.paymentMethod || 'online',
                sallaAppId: d.sallaAppId || SALLA_APP_ID,
                plan: d.plan || 'monthly',
                planLabel: d.planLabel || 'شهري (30 يوماً)',
                durationDays: d.durationDays || 30,
                amount: d.amount || 0,
                currency: d.currency || 'SAR',
                transferReference: d.transferReference || '',
                bankName: d.bankName || '',
                senderName: d.senderName || '',
                receiptImageBase64: d.receiptImageBase64 || null,
                receiptFileName: d.receiptFileName || '',
                notes: d.notes || '',
                status: d.status || 'pending_approval',
                activated: !!d.activated,
                rejectionReason: d.rejectionReason || '',
                approvedBy: d.approvedBy || '',
                createdAt: toMillis(d.createdAt) ? new Date(toMillis(d.createdAt)).toISOString() : null,
                activatedAt: toMillis(d.activatedAt) ? new Date(toMillis(d.activatedAt)).toISOString() : null
            };
        });

        if (search) {
            const q = String(search).trim().toLowerCase();
            orders = orders.filter(o =>
                o.orderId.toLowerCase().includes(q) ||
                o.email.toLowerCase().includes(q) ||
                (o.uid && o.uid.toLowerCase().includes(q)) ||
                (o.transferReference && o.transferReference.toLowerCase().includes(q)) ||
                (o.senderName && o.senderName.toLowerCase().includes(q))
            );
        }

        if (status && status !== 'all') {
            orders = orders.filter(o => o.status === status);
        }

        if (source && source !== 'all') {
            orders = orders.filter(o => o.source === source);
        }

        orders.sort((a, b) => (b.createdAt || '').localeCompare(a.createdAt || ''));
        res.json({ orders, total: orders.length });
    } catch (e) {
        res.status(500).json({ error: 'فشل جلب الطلبات: ' + e.message });
    }
});

// 13. POST /api/admin/orders/create-manual
// Creates a manual order (Salla or Bank Transfer) from Admin Dashboard
app.post('/api/admin/orders/create-manual', authenticateToken, requireAdmin, async (req, res) => {
    const { email, plan, source, transferReference, amount, notes, approveImmediately } = req.body || {};
    if (!email) {
        return res.status(400).json({ error: 'البريد الإلكتروني للعميل مطلوب' });
    }
    const planInfo = resolvePlanDetails(plan || 'monthly');
    try {
        let userRecord;
        try {
            userRecord = await admin.auth().getUserByEmail(email.trim());
        } catch (e) {
            if (e.code === 'auth/user-not-found') {
                userRecord = await admin.auth().createUser({
                    email: email.trim(),
                    password: crypto.randomBytes(12).toString('base64url')
                });
            } else {
                throw e;
            }
        }

        const orderId = `${source === 'salla' ? 'SALLA' : 'MANUAL'}_${Date.now()}_${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
        const now = new Date();
        const orderRef = db.collection('orders').doc(orderId);

        await orderRef.set({
            orderId,
            uid: userRecord.uid,
            email: userRecord.email,
            source: source || 'bank_transfer',
            paymentMethod: source === 'salla' ? 'salla_manual' : 'bank_transfer',
            sallaAppId: SALLA_APP_ID,
            plan: planInfo.plan,
            planLabel: planInfo.label,
            durationDays: planInfo.days,
            amount: Number(amount) || (planInfo.plan === 'yearly' ? 299 : 49),
            currency: 'SAR',
            transferReference: String(transferReference || orderId).trim(),
            notes: String(notes || '').trim(),
            status: approveImmediately ? 'approved' : 'pending_approval',
            activated: !!approveImmediately,
            createdAt: admin.firestore.FieldValue.serverTimestamp(),
            updatedAt: admin.firestore.FieldValue.serverTimestamp(),
            ...(approveImmediately ? {
                activatedAt: admin.firestore.FieldValue.serverTimestamp(),
                approvedBy: req.user.email || req.user.uid
            } : {})
        });

        if (approveImmediately) {
            const subRef = db.collection('subscriptions').doc(userRecord.uid);
            const subDoc = await subRef.get();
            let baseMs = now.getTime();
            if (subDoc.exists) {
                const curExpMs = toMillis(subDoc.data().expiresAt);
                if (curExpMs > baseMs && subDoc.data().status === 'active') baseMs = curExpMs;
            }
            const expDate = new Date(baseMs + (planInfo.days * 24 * 60 * 60 * 1000));
            await subRef.set({
                uid: userRecord.uid,
                email: userRecord.email,
                status: 'active',
                plan: planInfo.plan,
                planLabel: planInfo.label,
                sallaAppId: SALLA_APP_ID,
                lastOrderId: orderId,
                startAt: (subDoc.exists && subDoc.data().startAt) ? subDoc.data().startAt : admin.firestore.Timestamp.fromDate(now),
                expiresAt: admin.firestore.Timestamp.fromDate(expDate),
                suspendedAt: null,
                cancelledAt: null,
                updatedAt: admin.firestore.FieldValue.serverTimestamp(),
                lastModifiedBy: req.user.email || req.user.uid
            }, { merge: true });
        }

        await logAdminAction(req.user.uid, req.user.email, 'CREATE_MANUAL_ORDER', userRecord.uid, {
            orderId,
            plan: planInfo.plan,
            approveImmediately: !!approveImmediately
        });

        res.status(201).json({ success: true, orderId, message: 'تم تسجيل الطلب بنجاح' });
    } catch (e) {
        res.status(500).json({ error: 'فشل إنشاء الطلب: ' + e.message });
    }
});

// 14. POST /api/admin/orders/approve
// Approves a pending bank transfer / Salla order atomically and activates subscription
app.post('/api/admin/orders/approve', authenticateToken, requireAdmin, async (req, res) => {
    const { orderId, planOverride, durationDaysOverride, adminNotes } = req.body || {};
    if (!orderId) {
        return res.status(400).json({ error: 'معرف الطلب orderId مطلوب' });
    }

    try {
        const orderRef = db.collection('orders').doc(orderId);
        const result = await db.runTransaction(async (tx) => {
            const orderDoc = await tx.get(orderRef);
            if (!orderDoc.exists) {
                throw new Error('ORDER_NOT_FOUND');
            }
            const orderData = orderDoc.data();
            if (orderData.activated === true || orderData.status === 'approved') {
                throw new Error('ORDER_ALREADY_ACTIVATED');
            }

            let targetUid = orderData.uid;
            if (!targetUid && orderData.email) {
                const u = await admin.auth().getUserByEmail(orderData.email).catch(() => null);
                if (u) targetUid = u.uid;
            }
            if (!targetUid) {
                throw new Error('TARGET_USER_NOT_FOUND');
            }

            const planInfo = resolvePlanDetails(
                planOverride || orderData.plan || 'monthly',
                durationDaysOverride || orderData.durationDays
            );

            const subRef = db.collection('subscriptions').doc(targetUid);
            const subDoc = await tx.get(subRef);
            const nowMs = Date.now();
            let baseMs = nowMs;
            if (subDoc.exists) {
                const curExpMs = toMillis(subDoc.data().expiresAt);
                if (curExpMs > nowMs && subDoc.data().status === 'active') {
                    baseMs = curExpMs;
                }
            }
            const newExpDate = new Date(baseMs + (planInfo.days * 24 * 60 * 60 * 1000));

            tx.set(subRef, {
                uid: targetUid,
                email: orderData.email || '',
                status: 'active',
                plan: planInfo.plan,
                planLabel: planInfo.label,
                sallaAppId: SALLA_APP_ID,
                lastOrderId: orderId,
                startAt: (subDoc.exists && subDoc.data().startAt) ? subDoc.data().startAt : admin.firestore.Timestamp.fromDate(new Date(nowMs)),
                expiresAt: admin.firestore.Timestamp.fromDate(newExpDate),
                suspendedAt: null,
                cancelledAt: null,
                adminNotes: adminNotes || `تم التفعيل بعد اعتماد الطلب ${orderId}`,
                updatedAt: admin.firestore.FieldValue.serverTimestamp(),
                lastModifiedBy: req.user.email || req.user.uid
            }, { merge: true });

            tx.update(orderRef, {
                uid: targetUid,
                plan: planInfo.plan,
                planLabel: planInfo.label,
                durationDays: planInfo.days,
                status: 'approved',
                activated: true,
                activatedAt: admin.firestore.FieldValue.serverTimestamp(),
                approvedBy: req.user.email || req.user.uid,
                adminNotes: adminNotes || orderData.adminNotes || '',
                updatedAt: admin.firestore.FieldValue.serverTimestamp()
            });

            const auditRef = db.collection('audit_logs').doc();
            tx.set(auditRef, {
                eventType: 'ADMIN_ACTION',
                action: 'APPROVE_ORDER',
                adminUid: req.user.uid,
                adminEmail: req.user.email || 'admin',
                targetUid,
                details: {
                    orderId,
                    plan: planInfo.plan,
                    durationDays: planInfo.days,
                    expiresAt: newExpDate.toISOString()
                },
                timestamp: admin.firestore.FieldValue.serverTimestamp()
            });

            return { targetUid, expiresAt: newExpDate.toISOString(), plan: planInfo.plan };
        });

        res.json({
            success: true,
            message: 'تم اعتماد الدفع وتفعيل اشتراك العميل بنجاح',
            ...result
        });
    } catch (e) {
        if (e.message === 'ORDER_NOT_FOUND') {
            return res.status(404).json({ error: 'الطلب غير موجود' });
        }
        if (e.message === 'ORDER_ALREADY_ACTIVATED') {
            return res.status(409).json({ error: 'تم اعتماد وتفعيل هذا الطلب مسبقاً — يُمنع تكرار استخدام الطلب' });
        }
        if (e.message === 'TARGET_USER_NOT_FOUND') {
            return res.status(400).json({ error: 'لم يتم العثور على حساب عميل مرتبط بهذا الطلب' });
        }
        res.status(500).json({ error: 'فشل اعتماد الطلب: ' + e.message });
    }
});

// 15. POST /api/admin/orders/reject
app.post('/api/admin/orders/reject', authenticateToken, requireAdmin, async (req, res) => {
    const { orderId, reason } = req.body || {};
    if (!orderId) {
        return res.status(400).json({ error: 'معرف الطلب orderId مطلوب' });
    }

    try {
        const orderRef = db.collection('orders').doc(orderId);
        const doc = await orderRef.get();
        if (!doc.exists) {
            return res.status(404).json({ error: 'الطلب غير موجود' });
        }
        if (doc.data().activated === true) {
            return res.status(409).json({ error: 'لا يمكن رفض طلب تم تفعيله مسبقاً' });
        }

        await orderRef.update({
            status: 'rejected',
            activated: false,
            rejectionReason: reason || 'لم يتم تأكيد وصول الحوالة البنكية',
            rejectedBy: req.user.email || req.user.uid,
            updatedAt: admin.firestore.FieldValue.serverTimestamp()
        });

        await logAdminAction(req.user.uid, req.user.email, 'REJECT_ORDER', doc.data().uid || null, {
            orderId,
            reason: reason || 'لم يتم تأكيد وصول الحوالة البنكية'
        });

        res.json({
            success: true,
            message: 'تم رفض الطلب وتحديث حالته دون تفعيل الاشتراك'
        });
    } catch (e) {
        res.status(500).json({ error: 'فشل رفض الطلب: ' + e.message });
    }
});

// 16. POST /api/admin/users/delete
app.post('/api/admin/users/delete', authenticateToken, requireAdmin, async (req, res) => {
    const { uid, confirm } = req.body;
    if (!uid || confirm !== true) {
        return res.status(400).json({ error: 'يرجى تأكيد الحذف النهائي' });
    }

    try {
        await admin.auth().deleteUser(uid);
        await db.collection('subscriptions').doc(uid).delete();
        await db.collection('device_bindings').doc(uid).delete();

        await logAdminAction(req.user.uid, req.user.email, 'DELETE_USER', uid);

        res.json({
            success: true,
            message: 'تم حذف المستخدم وبياناته نهائياً'
        });
    } catch (e) {
        res.status(500).json({ error: 'فشل حذف المستخدم: ' + e.message });
    }
});

// 17. GET /api/admin/audit-logs
app.get('/api/admin/audit-logs', authenticateToken, requireStaff, async (req, res) => {
    try {
        const limit = parseInt(req.query.limit, 10) || 100;
        const snapshot = await db.collection('audit_logs')
            .orderBy('timestamp', 'desc')
            .limit(limit)
            .get();

        const logs = [];
        snapshot.forEach(doc => {
            const data = doc.data();
            logs.push({
                id: doc.id,
                ...data,
                timestamp: data.timestamp && data.timestamp.toDate ? data.timestamp.toDate().toISOString() : data.timestamp
            });
        });

        res.json({ logs });
    } catch (e) {
        res.status(500).json({ error: 'فشل جلب سجل العمليات: ' + e.message });
    }
});

const PORT = process.env.PORT || 8080;
const HOST = process.env.HOST || '0.0.0.0';
if (require.main === module) {
    const server = app.listen(PORT, HOST, () => {
        console.log(`Noor Device Auth & Admin Server listening on http://${HOST}:${PORT}`);
    });
    // Set keep-alive timeouts to prevent Cloudflare/Render edge Connection Reset (ECONNRESET)
    server.keepAliveTimeout = 65000;
    server.headersTimeout = 66000;
}

module.exports = {
    app,
    checkRateLimit,
    SALLA_APP_ID,
    PLAN_CONFIG,
    resolvePlanDetails,
    verifySallaWebhookSignature,
    buildSallaEventId,
    evaluateSubscriptionSnapshot
};
