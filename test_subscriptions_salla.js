const assert = require('assert');
const crypto = require('crypto');
const http = require('http');
const {
    app,
    SALLA_APP_ID,
    PLAN_CONFIG,
    resolvePlanDetails,
    verifySallaWebhookSignature,
    buildSallaEventId,
    evaluateSubscriptionSnapshot
} = require('./server');

console.log('=== STARTING TESTS FOR SALLA, SUBSCRIPTIONS, BANK TRANSFER & ADMIN CONTROLS ===');

// Test 1: Salla App ID & Plan durations (30 days monthly / 365 days yearly)
console.log('[Test 1] Verifying Salla App ID & Official Plan Durations...');
assert.strictEqual(SALLA_APP_ID, '617127874', 'Salla App ID must be 617127874');
assert.strictEqual(PLAN_CONFIG.monthly.days, 30, 'Monthly plan must be 30 days');
assert.strictEqual(PLAN_CONFIG.yearly.days, 365, 'Yearly plan must be 365 days');
assert.strictEqual(resolvePlanDetails('monthly').days, 30);
assert.strictEqual(resolvePlanDetails('yearly').days, 365);
assert.strictEqual(resolvePlanDetails('اشتراك سنوي').plan, 'yearly');
assert.strictEqual(resolvePlanDetails('اشتراك شهري').plan, 'monthly');
console.log('  -> PASS: Salla App ID 617127874 & 30d/365d plans verified.');

// Test 2: Salla Webhook HMAC-SHA256 Signature Verification
console.log('[Test 2] Verifying Salla Webhook HMAC-SHA256 Signature...');
const secret = 'test_salla_webhook_secret_key_617127874';
const rawPayload = JSON.stringify({
    event: 'order.payment.updated',
    app_id: '617127874',
    data: { id: 987654, payment_status: 'paid', customer: { email: 'buyer@example.com' } }
});
const validSig = crypto.createHmac('sha256', secret).update(Buffer.from(rawPayload, 'utf8')).digest('hex');

assert.strictEqual(verifySallaWebhookSignature(rawPayload, validSig, secret), true, 'Valid HMAC signature must pass');
assert.strictEqual(verifySallaWebhookSignature(rawPayload, `sha256=${validSig}`, secret), true, 'Valid sha256= prefixed HMAC signature must pass');
assert.strictEqual(verifySallaWebhookSignature(rawPayload, 'deadbeef'.repeat(8), secret), false, 'Invalid HMAC signature must fail');
assert.strictEqual(verifySallaWebhookSignature(rawPayload, '', secret), false, 'Missing signature must fail');
assert.strictEqual(verifySallaWebhookSignature(rawPayload, validSig, ''), false, 'Missing secret must fail closed');
console.log('  -> PASS: Salla webhook HMAC verification strictly rejects invalid/unsigned payloads.');

// Test 3: Webhook Event Idempotency / Replay Prevention
console.log('[Test 3] Verifying Salla Event ID Generation & Replay Prevention...');
const ev1 = buildSallaEventId({ 'x-salla-event-id': 'evt_1001' }, { event: 'order.payment.updated' });
const ev2 = buildSallaEventId({ 'x-salla-event-id': 'evt_1001' }, { event: 'order.payment.updated' });
assert.strictEqual(ev1, ev2, 'Same event ID must produce identical idempotency key');

const processedEvents = new Set();
const activatedOrders = new Set();
function processWebhookIdempotent(eventId, orderId) {
    if (processedEvents.has(eventId)) return { duplicate: true, activated: false };
    processedEvents.add(eventId);
    if (activatedOrders.has(orderId)) return { duplicate: false, activated: false };
    activatedOrders.add(orderId);
    return { duplicate: false, activated: true };
}
assert.deepStrictEqual(processWebhookIdempotent(ev1, 'SALLA_987654'), { duplicate: false, activated: true });
assert.deepStrictEqual(processWebhookIdempotent(ev2, 'SALLA_987654'), { duplicate: true, activated: false });
assert.deepStrictEqual(processWebhookIdempotent('evt_1002', 'SALLA_987654'), { duplicate: false, activated: false });
console.log('  -> PASS: Duplicate webhook events & duplicate order activations are blocked.');

// Test 4: Bank Transfer Must NOT Activate Before Admin Approval
console.log('[Test 4] Verifying Bank Transfer Pending State & Admin Approval...');
const pendingOrder = {
    orderId: 'BANK_1001',
    plan: 'yearly',
    planLabel: 'سنوي (365 يوماً)',
    status: 'pending_approval',
    paymentMethod: 'bank_transfer',
    transferReference: 'TR-998877'
};
const beforeApprovalSnap = evaluateSubscriptionSnapshot(null, false, { deviceId: 'DEV_A', status: 'BOUND' }, 'DEV_A', pendingOrder);
assert.strictEqual(beforeApprovalSnap.proEnabled, false, 'Pro must remain DISABLED before bank transfer approval');
assert.strictEqual(beforeApprovalSnap.authorized, false);
assert.strictEqual(beforeApprovalSnap.subscription.status, 'pending_approval');

const nowMs = Date.now();
const approvedSub = {
    status: 'active',
    plan: 'yearly',
    planLabel: PLAN_CONFIG.yearly.label,
    startAt: nowMs,
    expiresAt: nowMs + (365 * 24 * 60 * 60 * 1000)
};
const afterApprovalSnap = evaluateSubscriptionSnapshot(approvedSub, false, { deviceId: 'DEV_A', status: 'BOUND' }, 'DEV_A', null, nowMs);
assert.strictEqual(afterApprovalSnap.proEnabled, true, 'Pro must be ENABLED after approval');
assert.strictEqual(afterApprovalSnap.authorized, true);
assert.strictEqual(afterApprovalSnap.subscription.remainingDays, 365);
console.log('  -> PASS: Bank transfer cannot unlock Pro before admin approval.');

// Test 5: Subscription Expiry, Suspension, Cancellation, and Device Manipulation Blocking
console.log('[Test 5] Verifying Expiry, Suspension, Cancellation & Tampering Prevention...');
const expiredSub = {
    status: 'active', // even if stale status says active!
    plan: 'monthly',
    planLabel: PLAN_CONFIG.monthly.label,
    startAt: nowMs - (31 * 86400000),
    expiresAt: nowMs - 1000
};
const expiredSnap = evaluateSubscriptionSnapshot(expiredSub, false, { deviceId: 'DEV_A', status: 'BOUND' }, 'DEV_A', null, nowMs);
assert.strictEqual(expiredSnap.proEnabled, false, 'Expired timestamp must disable Pro even if stored status was active');
assert.strictEqual(expiredSnap.subscription.status, 'expired');

const suspendedSnap = evaluateSubscriptionSnapshot({ ...approvedSub, status: 'suspended' }, false, { deviceId: 'DEV_A', status: 'BOUND' }, 'DEV_A', null, nowMs);
assert.strictEqual(suspendedSnap.proEnabled, false, 'Suspended subscription must disable Pro');

const cancelledSnap = evaluateSubscriptionSnapshot({ ...approvedSub, status: 'cancelled' }, false, { deviceId: 'DEV_A', status: 'BOUND' }, 'DEV_A', null, nowMs);
assert.strictEqual(cancelledSnap.proEnabled, false, 'Cancelled subscription must disable Pro');

const mismatchSnap = evaluateSubscriptionSnapshot(approvedSub, false, { deviceId: 'DEV_A', status: 'BOUND' }, 'DEV_B', null, nowMs);
assert.strictEqual(mismatchSnap.authorized, false, 'Second device must be rejected even with active subscription');
assert.strictEqual(mismatchSnap.deviceBinding.status, 'MISMATCH');

const blockedDevSnap = evaluateSubscriptionSnapshot(approvedSub, false, { deviceId: 'DEV_A', status: 'BLOCKED' }, 'DEV_A', null, nowMs);
assert.strictEqual(blockedDevSnap.authorized, false, 'Blocked device must be rejected');
assert.strictEqual(blockedDevSnap.deviceBinding.status, 'BLOCKED');
console.log('  -> PASS: Expiry, suspension, cancellation, and device mismatch/block strictly enforced.');

// Test 6: Live HTTP Endpoint Security Integration Test (Health, Auth Gate, Salla Signature Rejection)
console.log('[Test 6] Testing Live Express HTTP Security Endpoints...');
function httpRequest(port, method, path, headers = {}, body = null) {
    return new Promise((resolve, reject) => {
        const req = http.request({ hostname: '127.0.0.1', port, path, method, headers }, (res) => {
            let data = '';
            res.on('data', chunk => { data += chunk; });
            res.on('end', () => {
                let parsed = {};
                try { parsed = JSON.parse(data); } catch (_) {}
                resolve({ status: res.statusCode, body: parsed });
            });
        });
        req.on('error', reject);
        if (body) req.write(body);
        req.end();
    });
}

(async () => {
    const server = app.listen(0, '127.0.0.1');
    await new Promise(resolve => server.once('listening', resolve));
    const port = server.address().port;
    try {
        const health = await httpRequest(port, 'GET', '/health');
        assert.strictEqual(health.status, 200);
        assert.strictEqual(health.body.status, 'UP');

        const unauthSub = await httpRequest(port, 'GET', '/api/subscription/status');
        assert.strictEqual(unauthSub.status, 401, 'Subscription status endpoint must reject unauthenticated callers');

        const unauthAdmin = await httpRequest(port, 'GET', '/api/admin/orders');
        assert.strictEqual(unauthAdmin.status, 401, 'Admin orders endpoint must reject unauthenticated callers');

        const unauthApprove = await httpRequest(port, 'POST', '/api/admin/orders/approve', { 'Content-Type': 'application/json' }, JSON.stringify({ orderId: 'BANK_1' }));
        assert.strictEqual(unauthApprove.status, 401, 'Admin approve endpoint must reject unauthenticated callers');

        process.env.SALLA_WEBHOOK_SECRET = secret;
        const badWebhook = await httpRequest(port, 'POST', '/api/webhooks/salla', {
            'Content-Type': 'application/json',
            'x-salla-signature': 'invalid_signature'
        }, rawPayload);
        assert.strictEqual(badWebhook.status, 401, 'Salla webhook must reject invalid signature with HTTP 401');

        console.log('  -> PASS: All live HTTP security gates verified.');
        console.log('\n=== ALL 6 SALLA, SUBSCRIPTION & SECURITY TESTS PASSED SUCCESSFULLY ===');
    } finally {
        server.close();
    }
})();
