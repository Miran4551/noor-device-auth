// Noor Subscription & User Management Dashboard Logic
// Interacts with Firebase Auth & Backend REST Endpoints

// 1. Firebase Client Configuration
const firebaseConfig = {
    apiKey: "AIzaSyDBBY2B7VokyPyTNMa8Ld5TaXwIgmzfOxE",
    authDomain: "noor-418f3.firebaseapp.com",
    projectId: "noor-418f3",
    storageBucket: "noor-418f3.firebasestorage.app"
};

// Initialize Firebase App
if (!firebase.apps.length) {
    firebase.initializeApp(firebaseConfig);
}
const auth = firebase.auth();

// Global State
let currentAdminUser = null;
let currentIdToken = null;
let allUsersData = [];
let allOrdersData = [];
let selectedUser = null;
let selectedOrder = null;
let debounceTimer = null;
let ordersDebounceTimer = null;

// DOM Elements
const loginSection = document.getElementById('loginSection');
const appLayout = document.getElementById('appLayout');
const loginAlert = document.getElementById('loginAlert');
const btnLogin = document.getElementById('btnLogin');
const adminEmailDisplay = document.getElementById('adminEmailDisplay');
const adminAvatarText = document.getElementById('adminAvatarText');
const currentTimeDisplay = document.getElementById('currentTime');

// Realtime Clock
function updateClock() {
    const now = new Date();
    currentTimeDisplay.textContent = now.toLocaleTimeString('ar-SA', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}
setInterval(updateClock, 1000);
updateClock();

// Toast helper
function showToast(message, isError = false) {
    const toast = document.getElementById('toastNotification');
    const msg = document.getElementById('toastMessage');
    msg.textContent = message;
    if (isError) {
        toast.style.borderColor = 'var(--accent-coral)';
        toast.style.boxShadow = '0 8px 30px rgba(255, 82, 82, 0.4)';
    } else {
        toast.style.borderColor = 'var(--primary-cyan)';
        toast.style.boxShadow = '0 8px 30px var(--primary-cyan-glow)';
    }
    toast.classList.remove('hidden');
    setTimeout(() => {
        toast.classList.add('hidden');
    }, 3500);
}

// 2. Auth State Listener
auth.onAuthStateChanged(async (user) => {
    if (user) {
        try {
            // Check admin or support custom claim
            const tokenResult = await user.getIdTokenResult(true);
            const hasStaffClaim = !!(tokenResult.claims.admin || tokenResult.claims.role === 'admin' || tokenResult.claims.role === 'support');
            if (!hasStaffClaim) {
                auth.signOut();
                showLoginError('هذا الحساب ليس لديه صلاحيات الإدارة. يرجى الدخول بحساب المدير المعتمد.');
                return;
            }

            currentAdminUser = user;
            currentIdToken = tokenResult.token;

            // Update UI
            adminEmailDisplay.textContent = user.email;
            adminAvatarText.textContent = (user.email || 'A').charAt(0).toUpperCase();

            loginSection.classList.remove('active');
            appLayout.classList.remove('hidden');

            // Load initial data
            loadDashboardMetrics();
            loadUsers();
            loadOrders();
        } catch (e) {
            showLoginError('حدث خطأ أثناء التحقق من الصلاحيات: ' + e.message);
        }
    } else {
        currentAdminUser = null;
        currentIdToken = null;
        loginSection.classList.add('active');
        appLayout.classList.add('hidden');
    }
});

function showLoginError(msg) {
    loginAlert.textContent = msg;
    loginAlert.classList.remove('hidden');
}

// 3. Login & Logout Handlers
async function handleLogin(e) {
    e.preventDefault();
    loginAlert.classList.add('hidden');
    const email = document.getElementById('adminEmail').value.trim();
    const password = document.getElementById('adminPassword').value;

    btnLogin.disabled = true;
    btnLogin.querySelector('.btn-text').textContent = 'جارٍ التحقق...';
    btnLogin.querySelector('.spinner').classList.remove('hidden');

    try {
        await auth.signInWithEmailAndPassword(email, password);
    } catch (err) {
        showLoginError('فشل تسجيل الدخول: ' + (err.code === 'auth/wrong-password' || err.code === 'auth/user-not-found' ? 'بيانات الاعتماد غير صحيحة' : err.message));
    } finally {
        btnLogin.disabled = false;
        btnLogin.querySelector('.btn-text').textContent = 'تسجيل الدخول للإدارة';
        btnLogin.querySelector('.spinner').classList.add('hidden');
    }
}

async function handleLogout() {
    if (confirm('هل أنت متأكد من رغبتك في تسجيل الخروج؟')) {
        await auth.signOut();
    }
}

// 4. Tab Navigation
function switchTab(tabId) {
    document.querySelectorAll('.sidebar-nav .nav-item').forEach(el => el.classList.remove('active'));
    document.querySelectorAll('.dashboard-tab').forEach(el => el.classList.remove('active'));

    const tabLink = document.querySelector(`.sidebar-nav a[href="#${tabId}"]`);
    if (tabLink) tabLink.classList.add('active');

    const tabEl = document.getElementById(`tab-${tabId}`);
    if (tabEl) tabEl.classList.add('active');

    const topbarTitle = document.getElementById('topbarTitle');
    if (tabId === 'overview') topbarTitle.textContent = 'لوحة المؤشرات والتحليلات';
    if (tabId === 'users') topbarTitle.textContent = 'إدارة الحسابات وتفعيل الاشتراكات';
    if (tabId === 'orders') {
        topbarTitle.textContent = 'إدارة الطلبات والتحويلات البنكية (سلة App ID: 617127874)';
        loadOrders();
    }
    if (tabId === 'audit') {
        topbarTitle.textContent = 'سجل التدقيق والعمليات الإدارية والأمنية';
        loadAuditLogs();
    }
}

function refreshCurrentView() {
    loadDashboardMetrics();
    loadUsers();
    loadOrders();
    const activeTab = document.querySelector('.dashboard-tab.active');
    if (activeTab && activeTab.id === 'tab-audit') {
        loadAuditLogs();
    }
    showToast('تم تحديث البيانات بنجاح');
}

// Helper: API Fetch wrapper with Auth Bearer
async function apiFetch(endpoint, options = {}) {
    if (!currentIdToken && currentAdminUser) {
        currentIdToken = await currentAdminUser.getIdToken();
    }

    const headers = {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${currentIdToken}`,
        ...(options.headers || {})
    };

    const res = await fetch(endpoint, {
        ...options,
        headers
    });

    if (res.status === 401 || res.status === 403) {
        const data = await res.json().catch(() => ({}));
        throw new Error(data.error || 'جلسة غير مصرح بها أو منتهية الصلاحية');
    }

    const json = await res.json();
    if (!res.ok) {
        throw new Error(json.error || 'فشلت العملية في الخادم');
    }
    return json;
}

// 5. Load Metrics
async function loadDashboardMetrics() {
    try {
        const data = await apiFetch('/api/admin/metrics');
        document.getElementById('metricTotal').textContent = data.totalAccounts || 0;
        document.getElementById('metricActive').textContent = data.activeCount || 0;
        document.getElementById('metricExpiringSoon').textContent = data.expiringSoonCount || 0;
        document.getElementById('metricExpired').textContent = data.expiredCount || 0;
        document.getElementById('metricSuspended').textContent = data.suspendedCount || 0;
        document.getElementById('metricBoundDevices').textContent = data.boundDevicesCount || 0;
        const pendingCount = data.pendingOrdersCount || 0;
        const pendingEl = document.getElementById('metricPendingOrders');
        if (pendingEl) pendingEl.textContent = pendingCount;
        const navBadge = document.getElementById('navPendingOrdersBadge');
        if (navBadge) {
            navBadge.textContent = pendingCount;
            navBadge.classList.toggle('hidden', pendingCount <= 0);
        }
    } catch (e) {
        console.error('Error fetching metrics:', e.message);
    }
}

// 6. Load & Render Users
async function loadUsers() {
    try {
        const data = await apiFetch('/api/admin/users');
        allUsersData = data.users || [];
        renderUsersTable(allUsersData);
        renderRecentUsers(allUsersData);
    } catch (e) {
        document.getElementById('usersTableBody').innerHTML = `<tr><td colspan="7" class="text-center py-6 text-coral">فشل جلب المستخدمين: ${e.message}</td></tr>`;
    }
}

function renderUsersTable(users) {
    const tbody = document.getElementById('usersTableBody');
    document.getElementById('usersCountMeta').textContent = `عرض ${users.length} مستخدم`;

    if (!users || users.length === 0) {
        tbody.innerHTML = `<tr><td colspan="7" class="text-center py-8 text-muted">لا يوجد مستخدمون يطابقون معايير البحث</td></tr>`;
        return;
    }

    tbody.innerHTML = users.map(user => {
        const sub = user.subscription;
        const binding = user.deviceBinding;

        // Status Badge
        let statusHtml = '<span class="status-pill status-expired"><span class="pill-dot"></span>غير مفعل</span>';
        if (sub) {
            if (sub.status === 'active') {
                // Check if expiring within 3 days
                const now = Date.now();
                const exp = sub.expiresAt ? new Date(sub.expiresAt).getTime() : 0;
                if (exp > now && (exp - now) < (3 * 24 * 60 * 60 * 1000)) {
                    statusHtml = '<span class="status-pill status-expiring"><span class="pill-dot"></span>ينتهي قريباً</span>';
                } else {
                    statusHtml = '<span class="status-pill status-active"><span class="pill-dot"></span>نشط</span>';
                }
            } else if (sub.status === 'suspended') {
                statusHtml = '<span class="status-pill status-suspended"><span class="pill-dot"></span>موقوف</span>';
            } else if (sub.status === 'cancelled') {
                statusHtml = '<span class="status-pill status-expired"><span class="pill-dot"></span>ملغى</span>';
            } else if (sub.status === 'expired') {
                statusHtml = '<span class="status-pill status-expired"><span class="pill-dot"></span>منتهي</span>';
            }
        }

        // Plan Badge
        const planClass = sub ? sub.plan : 'monthly';
        const planLabel = sub ? sub.planLabel : 'شهري';

        // Dates
        const startStr = sub && sub.startAt ? formatDate(sub.startAt) : '---';
        const expStr = sub && sub.expiresAt ? formatDate(sub.expiresAt) : '---';

        // Device
        const deviceHtml = binding && binding.deviceId 
            ? `<span class="device-pill" title="${binding.deviceId}"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 18h.01M8 21h8a2 2 0 002-2V5a2 2 0 00-2-2H8a2 2 0 00-2 2v14a2 2 0 002 2z"/></svg>${binding.deviceId.substring(0, 16)}...</span>`
            : `<span class="device-pill none">لم يربط بعد</span>`;

        return `
            <tr>
                <td>
                    <div class="user-cell">
                        <span class="user-email-main">${user.email}</span>
                        <span class="user-uid-sub">${user.uid}</span>
                    </div>
                </td>
                <td><span class="plan-badge ${planClass}">${planLabel}</span></td>
                <td>${statusHtml}</td>
                <td class="text-muted">${startStr}</td>
                <td><strong>${expStr}</strong></td>
                <td>${deviceHtml}</td>
                <td>
                    <button class="btn btn-outline btn-sm" onclick="openUserDetailsModal('${user.uid}')">إدارة وتفاصيل</button>
                </td>
            </tr>
        `;
    }).join('');
}

function renderRecentUsers(users) {
    const tbody = document.getElementById('recentUsersTableBody');
    const recent = [...users].slice(0, 5);

    if (recent.length === 0) {
        tbody.innerHTML = `<tr><td colspan="6" class="text-center py-6 text-muted">لا يوجد مستخدمون حالياً</td></tr>`;
        return;
    }

    tbody.innerHTML = recent.map(user => {
        const sub = user.subscription;
        const binding = user.deviceBinding;
        const expStr = sub && sub.expiresAt ? formatDate(sub.expiresAt) : '---';
        const planLabel = sub ? sub.planLabel : 'شهري';

        let statusBadge = '<span class="status-pill status-active"><span class="pill-dot"></span>نشط</span>';
        if (!sub) statusBadge = '<span class="status-pill status-expired"><span class="pill-dot"></span>غير مفعل</span>';
        else if (sub.status === 'suspended') statusBadge = '<span class="status-pill status-suspended"><span class="pill-dot"></span>موقوف</span>';
        else if (sub.status === 'cancelled') statusBadge = '<span class="status-pill status-expired"><span class="pill-dot"></span>ملغى</span>';
        else if (sub.status === 'expired') statusBadge = '<span class="status-pill status-expired"><span class="pill-dot"></span>منتهي</span>';

        return `
            <tr>
                <td>
                    <div class="user-cell">
                        <span class="user-email-main">${user.email}</span>
                    </div>
                </td>
                <td><span class="plan-badge">${planLabel}</span></td>
                <td>${statusBadge}</td>
                <td>${expStr}</td>
                <td>${binding ? binding.deviceId.substring(0, 16) + '...' : 'لا يوجد'}</td>
                <td>
                    <button class="btn btn-outline btn-sm" onclick="openUserDetailsModal('${user.uid}')">تحكم</button>
                </td>
            </tr>
        `;
    }).join('');
}

function formatDate(isoOrTimestamp) {
    if (!isoOrTimestamp) return '---';
    const date = new Date(isoOrTimestamp);
    if (isNaN(date.getTime())) return '---';
    return date.toLocaleDateString('ar-SA', { year: 'numeric', month: 'short', day: 'numeric' });
}

// 7. Filtering & Search
function debounceFilterUsers() {
    clearTimeout(debounceTimer);
    debounceTimer = setTimeout(filterUsers, 300);
}

function filterUsers() {
    const search = document.getElementById('userSearchInput').value.trim().toLowerCase();
    const status = document.getElementById('filterStatus').value;
    const plan = document.getElementById('filterPlan').value;

    const now = Date.now();
    const warningWindowMs = 3 * 24 * 60 * 60 * 1000;

    let filtered = allUsersData.filter(u => {
        const emailMatch = u.email.toLowerCase().includes(search);
        const uidMatch = u.uid.toLowerCase().includes(search);
        const devMatch = u.deviceBinding && u.deviceBinding.deviceId && u.deviceBinding.deviceId.toLowerCase().includes(search);

        if (!emailMatch && !uidMatch && !devMatch) return false;

        const sub = u.subscription;
        if (status !== 'all') {
            if (!sub) return false;
            const exp = sub.expiresAt ? new Date(sub.expiresAt).getTime() : 0;
            const isExpSoon = sub.status === 'active' && exp > now && (exp - now) <= warningWindowMs;

            if (status === 'expiring') {
                if (!isExpSoon) return false;
            } else if (status === 'active') {
                if (sub.status !== 'active' || isExpSoon) return false;
            } else if (sub.status !== status) {
                return false;
            }
        }

        if (plan !== 'all') {
            if (!sub || sub.plan !== plan) return false;
        }

        return true;
    });

    renderUsersTable(filtered);
}

// 8. Modals Management
function openModal(id) {
    document.getElementById(id).classList.remove('hidden');
}

function closeModal(id) {
    document.getElementById(id).classList.add('hidden');
}

function openCreateUserModal() {
    document.getElementById('formCreateUser').reset();
    document.getElementById('newUserCustomDaysWrap').classList.add('hidden');
    generateRandomPassword();
    openModal('modalCreateUser');
}

function handlePlanSelectionChange(selectEl, customWrapId) {
    const wrap = document.getElementById(customWrapId);
    if (selectEl.value === 'custom') {
        wrap.classList.remove('hidden');
    } else {
        wrap.classList.add('hidden');
    }
}

function generateRandomPassword() {
    const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%';
    let pass = '';
    for (let i = 0; i < 10; i++) {
        pass += chars.charAt(Math.floor(Math.random() * chars.length));
    }
    document.getElementById('newUserPassword').value = pass;
}

async function submitCreateUser(e) {
    e.preventDefault();
    const email = document.getElementById('newUserEmail').value.trim();
    const password = document.getElementById('newUserPassword').value.trim();
    const plan = document.getElementById('newUserPlan').value;
    const durationDays = document.getElementById('newUserCustomDays').value;
    const adminNotes = document.getElementById('newUserNotes').value.trim();

    const submitBtn = document.getElementById('btnSubmitCreateUser');
    submitBtn.disabled = true;
    submitBtn.textContent = 'جارٍ الإنشاء...';

    try {
        await apiFetch('/api/admin/users/create', {
            method: 'POST',
            body: JSON.stringify({ email, password, plan, durationDays, adminNotes })
        });
        showToast('تم إنشاء المستخدم وتفعيل حسابه بنجاح');
        closeModal('modalCreateUser');
        loadUsers();
        loadDashboardMetrics();
    } catch (err) {
        alert('خطأ في إنشاء الحساب: ' + err.message);
    } finally {
        submitBtn.disabled = false;
        submitBtn.textContent = 'إنشاء وتفعيل';
    }
}

// 9. User Details & Subscription Edit
function openUserDetailsModal(uid) {
    selectedUser = allUsersData.find(u => u.uid === uid);
    if (!selectedUser) return;

    document.getElementById('detailEmailHeading').textContent = selectedUser.email;
    document.getElementById('detailUidBadge').textContent = 'UID: ' + selectedUser.uid;

    const sub = selectedUser.subscription;
    const binding = selectedUser.deviceBinding;

    // Status Banner
    const dot = document.getElementById('detailStatusDot');
    const title = document.getElementById('detailStatusTitle');
    const subtitle = document.getElementById('detailStatusSubtitle');
    const startSubtitle = document.getElementById('detailStartSubtitle');
    const btnSuspend = document.getElementById('btnToggleSuspend');

    if (sub && sub.status === 'suspended') {
        dot.style.background = 'var(--secondary-purple)';
        dot.style.boxShadow = '0 0 12px var(--secondary-purple)';
        title.textContent = 'الاشتراك موقوف إدارياً';
        subtitle.textContent = 'تم إيقاف صلاحية التطبيق لهذا المستخدم';
        btnSuspend.textContent = 'استئناف وتفعيل الاشتراك';
        btnSuspend.className = 'btn btn-primary btn-sm';
    } else if (sub && sub.status === 'cancelled') {
        dot.style.background = 'var(--accent-coral)';
        dot.style.boxShadow = '0 0 12px var(--accent-coral)';
        title.textContent = 'الاشتراك ملغى';
        subtitle.textContent = `تم إلغاء الاشتراك (${sub.planLabel || ''})`;
        btnSuspend.textContent = 'إعادة تفعيل الاشتراك';
        btnSuspend.className = 'btn btn-primary btn-sm';
    } else if (!sub || sub.status === 'expired') {
        dot.style.background = 'var(--accent-coral)';
        dot.style.boxShadow = '0 0 12px var(--accent-coral)';
        title.textContent = sub ? 'الاشتراك منتهي الصلاحية' : 'حساب غير مشترك بعد';
        subtitle.textContent = sub ? `انتهى في: ${formatDate(sub.expiresAt)}` : 'بانتظار التفعيل أو الدفع';
        btnSuspend.textContent = 'تفعيل وتجديد الاشتراك';
        btnSuspend.className = 'btn btn-primary btn-sm';
    } else {
        dot.style.background = 'var(--accent-green)';
        dot.style.boxShadow = '0 0 12px var(--accent-green)';
        title.textContent = 'الاشتراك نشط وسارٍ';
        subtitle.textContent = sub ? `ينتهي في: ${formatDate(sub.expiresAt)}` : 'غير محدد';
        btnSuspend.textContent = 'إيقاف الاشتراك مؤقتاً';
        btnSuspend.className = 'btn btn-warning btn-sm';
    }

    if (startSubtitle) {
        const startText = sub && sub.startAt ? formatDate(sub.startAt) : '---';
        const remText = sub && typeof sub.remainingDays === 'number' ? `${sub.remainingDays} يوم` : '0 يوم';
        startSubtitle.textContent = `تاريخ التفعيل: ${startText} | المتبقي: ${remText} | الصلاحية: ${selectedUser.role || 'customer'}`;
    }

    // Populate Edit Form & Role
    document.getElementById('editPlan').value = sub ? sub.plan : 'monthly';
    document.getElementById('editAdminNotes').value = sub ? sub.adminNotes : '';
    const roleSelect = document.getElementById('editUserRole');
    if (roleSelect) {
        roleSelect.value = selectedUser.role || (selectedUser.isAdmin ? 'admin' : 'customer');
    }

    if (sub && sub.expiresAt) {
        const d = new Date(sub.expiresAt);
        const offset = d.getTimezoneOffset() * 60000;
        const localISOTime = (new Date(d.getTime() - offset)).toISOString().slice(0, 16);
        document.getElementById('editExpiresAt').value = localISOTime;
    } else {
        document.getElementById('editExpiresAt').value = '';
    }

    // Populate Device Info
    const deviceStatusText = document.getElementById('deviceStatusText');
    const deviceIdText = document.getElementById('deviceIdText');
    const metaList = document.getElementById('deviceMetaList');
    const btnResetDevice = document.getElementById('btnResetDevice');
    const btnToggleBlockDevice = document.getElementById('btnToggleBlockDevice');

    if (binding && binding.deviceId) {
        const isBlocked = binding.status === 'BLOCKED';
        deviceStatusText.textContent = isBlocked ? 'الجهاز المربوط (محظور إدارياً ⛔):' : 'الجهاز المعتمد والنشط:';
        deviceIdText.textContent = binding.deviceId;
        btnResetDevice.classList.remove('hidden');
        if (btnToggleBlockDevice) {
            btnToggleBlockDevice.classList.remove('hidden');
            btnToggleBlockDevice.textContent = isBlocked ? 'رفع الحظر عن الجهاز' : 'حظر الجهاز المربوط';
        }

        const meta = binding.clientMetadata || {};
        metaList.innerHTML = `
            <div><strong>الحالة:</strong> ${isBlocked ? 'محظور (BLOCKED)' : 'مربوط ومعتمد (BOUND)'}</div>
            <div><strong>الشركة والموديل:</strong> ${meta.manufacturer || 'غير محدد'} ${meta.model || ''}</div>
            <div><strong>إصدار أندرويد:</strong> Android ${meta.osVersion || '---'}</div>
            <div><strong>تاريخ الربط:</strong> ${formatDate(binding.boundAt)}</div>
            <div><strong>آخر تحقق بنجاح:</strong> ${formatDate(binding.lastVerifiedAt)}</div>
        `;
    } else {
        deviceStatusText.textContent = 'حالة الجهاز:';
        deviceIdText.textContent = 'لا يوجد جهاز مربوط حالياً (سيتم الربط بأول جهاز يسجل دخوله)';
        metaList.innerHTML = '<div>يمكن للمستخدم تسجيل الدخول من أي هاتف ليتم اعتماده كجهازه الوحيد.</div>';
        btnResetDevice.classList.add('hidden');
        if (btnToggleBlockDevice) btnToggleBlockDevice.classList.add('hidden');
    }

    openModal('modalUserDetails');
}

// Submit Subscription Update
async function submitSubscriptionUpdate(e) {
    e.preventDefault();
    if (!selectedUser) return;

    const plan = document.getElementById('editPlan').value;
    const expiresAt = document.getElementById('editExpiresAt').value;
    const adminNotes = document.getElementById('editAdminNotes').value;

    try {
        await apiFetch('/api/admin/subscriptions/update', {
            method: 'POST',
            body: JSON.stringify({
                uid: selectedUser.uid,
                plan,
                customExpiresAt: expiresAt ? new Date(expiresAt).toISOString() : null,
                adminNotes
            })
        });

        showToast('تم حفظ تعديلات الاشتراك بنجاح');
        closeModal('modalUserDetails');
        loadUsers();
        loadDashboardMetrics();
    } catch (err) {
        alert('فشل التعديل: ' + err.message);
    }
}

// Quick Extend Days
async function quickExtendDays(days) {
    if (!selectedUser) return;
    try {
        await apiFetch('/api/admin/subscriptions/extend', {
            method: 'POST',
            body: JSON.stringify({
                uid: selectedUser.uid,
                days: days
            })
        });
        showToast(`تم تمديد الاشتراك بمقدار ${days} يوماً بنجاح`);
        loadUsers().then(() => openUserDetailsModal(selectedUser.uid));
        loadDashboardMetrics();
    } catch (err) {
        alert('فشل التمديد: ' + err.message);
    }
}

async function quickExtendCustom() {
    const val = parseInt(document.getElementById('quickExtendCustomInput').value, 10);
    if (isNaN(val) || val <= 0) {
        alert('يرجى إدخال عدد أيام صالح');
        return;
    }
    await quickExtendDays(val);
    document.getElementById('quickExtendCustomInput').value = '';
}

// Convert to Lifetime Plan
async function setLifetimePlan() {
    if (!selectedUser) return;
    if (!confirm(`هل أنت متأكد من رغبتك في تحويل حساب [${selectedUser.email}] إلى اشتراك دائم (مدى الحياة ♾️)؟`)) {
        return;
    }

    try {
        const farFuture = new Date();
        farFuture.setFullYear(farFuture.getFullYear() + 100); // 100 years into future

        await apiFetch('/api/admin/subscriptions/update', {
            method: 'POST',
            body: JSON.stringify({
                uid: selectedUser.uid,
                plan: 'lifetime',
                customExpiresAt: farFuture.toISOString(),
                status: 'active',
                adminNotes: (selectedUser.subscription?.adminNotes ? selectedUser.subscription.adminNotes + ' | ' : '') + 'تمت الترقية إلى اشتراك دائم مدى الحياة'
            })
        });

        showToast('تم تفعيل الاشتراك الدائم (مدى الحياة) بنجاح ♾️');
        loadUsers().then(() => openUserDetailsModal(selectedUser.uid));
        loadDashboardMetrics();
    } catch (err) {
        alert('فشل تعيين الاشتراك الدائم: ' + err.message);
    }
}

// Toggle Suspension
async function toggleUserSuspension() {
    if (!selectedUser) return;
    const currentSub = selectedUser.subscription;
    const isSuspended = currentSub && currentSub.status === 'suspended';
    const nextStatus = isSuspended ? 'active' : 'suspended';

    const confirmMsg = isSuspended
        ? 'هل تريد استئناف اشتراك وتفعيل حساب هذا المستخدم؟'
        : 'هل تريد إيقاف اشتراك هذا المستخدم مؤقتاً ومنعه من استخدام التطبيق؟';

    if (!confirm(confirmMsg)) return;

    try {
        await apiFetch('/api/admin/subscriptions/toggle-status', {
            method: 'POST',
            body: JSON.stringify({
                uid: selectedUser.uid,
                status: nextStatus,
                disableAuthUser: true
            })
        });
        showToast(isSuspended ? 'تم استئناف الاشتراك بنجاح' : 'تم إيقاف الاشتراك بنجاح');
        loadUsers().then(() => openUserDetailsModal(selectedUser.uid));
        loadDashboardMetrics();
    } catch (err) {
        alert('فشل تغيير الحالة: ' + err.message);
    }
}

// Reset Device Binding
async function confirmResetDevice() {
    if (!selectedUser) return;
    const reason = prompt('يرجى كتابة سبب فك ربط الجهاز (مثلاً: تغيير هاتف العميل، صيانة، فقدان الجهاز):', 'طلب المستخدم تغيير الجهاز');
    if (!reason) return;

    try {
        await apiFetch('/api/admin/reset-device', {
            method: 'POST',
            body: JSON.stringify({
                targetUid: selectedUser.uid,
                reason
            })
        });
        showToast('تم فك ربط الجهاز بنجاح. يمكن للمستخدم الآن ربط هاتفه الجديد.');
        loadUsers().then(() => openUserDetailsModal(selectedUser.uid));
        loadDashboardMetrics();
    } catch (err) {
        alert('فشل فك ربط الجهاز: ' + err.message);
    }
}

// Send Password Reset
async function sendPasswordResetLink() {
    if (!selectedUser) return;
    try {
        const res = await apiFetch('/api/admin/users/send-password-reset', {
            method: 'POST',
            body: JSON.stringify({ email: selectedUser.email })
        });

        document.getElementById('generatedResetLinkInput').value = res.resetLink;
        openModal('modalPasswordLink');
    } catch (err) {
        alert('فشل توليد رابط كلمة المرور: ' + err.message);
    }
}

function copyResetLink() {
    const input = document.getElementById('generatedResetLinkInput');
    input.select();
    input.setSelectionRange(0, 99999);
    navigator.clipboard.writeText(input.value);
    showToast('تم نسخ الرابط بنجاح إلى الحافظة');
}

// Delete User
async function confirmDeleteUser() {
    if (!selectedUser) return;
    const confirmPrompt = prompt(`تحذير أمني شديد: سيتم حذف المستخدم [${selectedUser.email}] نهائياً مع كافة بياناته وجهازه المربوط.\n\nلتأكيد الحذف النهائي، اكتب كلمة (حذف):`);
    if (confirmPrompt !== 'حذف') {
        alert('تم إلغاء عملية الحذف');
        return;
    }

    try {
        await apiFetch('/api/admin/users/delete', {
            method: 'POST',
            body: JSON.stringify({
                uid: selectedUser.uid,
                confirm: true
            })
        });
        showToast('تم حذف المستخدم بنجاح');
        closeModal('modalUserDetails');
        loadUsers();
        loadDashboardMetrics();
    } catch (err) {
        alert('فشل حذف المستخدم: ' + err.message);
    }
}

// Cancel Subscription
async function cancelUserSubscription() {
    if (!selectedUser) return;
    const reason = prompt(`هل أنت متأكد من إلغاء اشتراك [${selectedUser.email}] وإيقاف مزايا Pro فوراً؟\nأدخل سبب الإلغاء:`, 'إلغاء الاشتراك من الإدارة');
    if (!reason) return;

    try {
        await apiFetch('/api/admin/subscriptions/cancel', {
            method: 'POST',
            body: JSON.stringify({
                uid: selectedUser.uid,
                reason
            })
        });
        showToast('تم إلغاء الاشتراك وإيقاف مزايا Pro بنجاح');
        loadUsers().then(() => openUserDetailsModal(selectedUser.uid));
        loadDashboardMetrics();
    } catch (err) {
        alert('فشل إلغاء الاشتراك: ' + err.message);
    }
}

// Block / Unblock Bound Device
async function toggleBlockDevice() {
    if (!selectedUser || !selectedUser.deviceBinding) return;
    const currentlyBlocked = selectedUser.deviceBinding.status === 'BLOCKED';
    const nextBlocked = !currentlyBlocked;
    const reason = prompt(
        nextBlocked ? 'سبب حظر الجهاز:' : 'سبب رفع الحظر عن الجهاز:',
        nextBlocked ? 'نشاط غير مصرح به' : 'تمت المراجعة ورفع الحظر'
    );
    if (!reason) return;

    try {
        await apiFetch('/api/admin/devices/toggle-block', {
            method: 'POST',
            body: JSON.stringify({
                targetUid: selectedUser.uid,
                blocked: nextBlocked,
                reason
            })
        });
        showToast(nextBlocked ? 'تم حظر الجهاز بنجاح' : 'تم رفع الحظر عن الجهاز بنجاح');
        loadUsers().then(() => openUserDetailsModal(selectedUser.uid));
    } catch (err) {
        alert('فشل تغيير حالة حظر الجهاز: ' + err.message);
    }
}

// Update User Role
async function updateUserRole() {
    if (!selectedUser) return;
    const role = document.getElementById('editUserRole').value;
    try {
        await apiFetch('/api/admin/users/set-role', {
            method: 'POST',
            body: JSON.stringify({
                targetUid: selectedUser.uid,
                role
            })
        });
        showToast('تم تحديث صلاحية المستخدم بنجاح');
        loadUsers().then(() => openUserDetailsModal(selectedUser.uid));
    } catch (err) {
        alert('فشل تحديث الصلاحية: ' + err.message);
    }
}

// 10. Orders & Salla Bank Transfers Management
async function loadOrders() {
    const tbody = document.getElementById('ordersTableBody');
    if (!tbody) return;
    try {
        const data = await apiFetch('/api/admin/orders');
        allOrdersData = data.orders || [];
        filterOrders();
    } catch (e) {
        tbody.innerHTML = `<tr><td colspan="8" class="text-center py-6 text-coral">فشل جلب الطلبات: ${e.message}</td></tr>`;
    }
}

function debounceFilterOrders() {
    clearTimeout(ordersDebounceTimer);
    ordersDebounceTimer = setTimeout(filterOrders, 300);
}

function filterOrders() {
    const searchEl = document.getElementById('orderSearchInput');
    const statusEl = document.getElementById('filterOrderStatus');
    const sourceEl = document.getElementById('filterOrderSource');
    if (!searchEl || !statusEl || !sourceEl) return;

    const q = searchEl.value.trim().toLowerCase();
    const st = statusEl.value;
    const src = sourceEl.value;

    const filtered = allOrdersData.filter(o => {
        const matchQ = !q ||
            (o.orderId && o.orderId.toLowerCase().includes(q)) ||
            (o.email && o.email.toLowerCase().includes(q)) ||
            (o.transferReference && o.transferReference.toLowerCase().includes(q)) ||
            (o.senderName && o.senderName.toLowerCase().includes(q));
        if (!matchQ) return false;
        if (st !== 'all' && o.status !== st) return false;
        if (src !== 'all' && o.source !== src) return false;
        return true;
    });

    renderOrdersTable(filtered);
}

function renderOrdersTable(orders) {
    const tbody = document.getElementById('ordersTableBody');
    const meta = document.getElementById('ordersCountMeta');
    if (meta) meta.textContent = `عرض ${orders.length} طلب`;
    if (!tbody) return;

    if (!orders.length) {
        tbody.innerHTML = `<tr><td colspan="8" class="text-center py-8 text-muted">لا توجد طلبات مطابقة</td></tr>`;
        return;
    }

    tbody.innerHTML = orders.map(o => {
        let stBadge = '<span class="status-pill status-expiring"><span class="pill-dot"></span>بانتظار اعتماد الدفع</span>';
        if (o.status === 'approved') stBadge = '<span class="status-pill status-active"><span class="pill-dot"></span>معتمد ومفعل</span>';
        else if (o.status === 'rejected') stBadge = '<span class="status-pill status-expired"><span class="pill-dot"></span>مرفوض</span>';
        else if (o.status === 'cancelled') stBadge = '<span class="status-pill status-suspended"><span class="pill-dot"></span>ملغى</span>';

        const srcLabel = o.source === 'salla' ? 'سلة (617127874)' : 'تحويل بنكي';
        return `
            <tr>
                <td style="font-family:var(--font-en); font-size:12px;"><strong>${o.orderId}</strong></td>
                <td>
                    <div class="user-cell">
                        <span class="user-email-main">${o.email}</span>
                        <span class="user-uid-sub">${o.senderName || o.uid || ''}</span>
                    </div>
                </td>
                <td><span class="plan-badge ${o.plan}">${o.planLabel}</span></td>
                <td>${srcLabel} <div class="user-uid-sub">${o.bankName || o.paymentMethod}</div></td>
                <td style="font-family:var(--font-en); font-size:12px;">${o.transferReference || '---'}<div class="user-uid-sub">${o.amount || 0} ${o.currency || 'SAR'}</div></td>
                <td>${stBadge}</td>
                <td class="text-muted">${formatDate(o.createdAt)}</td>
                <td>
                    <button class="btn btn-outline btn-sm" onclick="openOrderReceiptModal('${o.orderId}')">مراجعة واعتماد</button>
                </td>
            </tr>
        `;
    }).join('');
}

function openOrderReceiptModal(orderId) {
    selectedOrder = allOrdersData.find(o => o.orderId === orderId);
    if (!selectedOrder) return;

    document.getElementById('orderDetailIdBadge').textContent = `ORDER: ${selectedOrder.orderId}`;
    document.getElementById('orderAdminNotes').value = selectedOrder.adminNotes || selectedOrder.rejectionReason || '';

    document.getElementById('orderMetaList').innerHTML = `
        <div><strong>البريد الإلكتروني:</strong> ${selectedOrder.email}</div>
        <div><strong>الباقة:</strong> ${selectedOrder.planLabel} (${selectedOrder.durationDays} يوماً)</div>
        <div><strong>المصدر:</strong> ${selectedOrder.source === 'salla' ? 'متجر سلة (App ID: 617127874)' : 'تحويل بنكي'}</div>
        <div><strong>اسم المحوّل / البنك:</strong> ${selectedOrder.senderName || '---'} / ${selectedOrder.bankName || '---'}</div>
        <div><strong>مرجع الحوالة:</strong> ${selectedOrder.transferReference || '---'}</div>
        <div><strong>المبلغ:</strong> ${selectedOrder.amount || 0} ${selectedOrder.currency || 'SAR'}</div>
        <div><strong>الحالة الحالية:</strong> ${selectedOrder.status} ${selectedOrder.activated ? '(مفعل ✓)' : '(غير مفعل)'}</div>
        <div><strong>ملاحظات العميل:</strong> ${selectedOrder.notes || 'لا توجد'}</div>
    `;

    const receiptWrap = document.getElementById('orderReceiptContainer');
    if (selectedOrder.receiptImageBase64) {
        const src = selectedOrder.receiptImageBase64.startsWith('data:')
            ? selectedOrder.receiptImageBase64
            : `data:image/jpeg;base64,${selectedOrder.receiptImageBase64}`;
        receiptWrap.innerHTML = `<img src="${src}" alt="إيصال التحويل" style="max-width:100%; max-height:340px; border-radius:8px; object-fit:contain;">`;
    } else {
        receiptWrap.innerHTML = `<span class="text-muted">لا توجد صورة إيصال مرفقة لهذا الطلب</span>`;
    }

    const canReview = !selectedOrder.activated && selectedOrder.status === 'pending_approval';
    document.getElementById('btnApproveOrder').disabled = !canReview;
    document.getElementById('btnRejectOrder').disabled = !canReview;

    openModal('modalOrderReceipt');
}

async function approveSelectedOrder() {
    if (!selectedOrder) return;
    if (!confirm(`هل تؤكد استلام المبلغ واعتماد الطلب (${selectedOrder.orderId}) وتفعيل اشتراك (${selectedOrder.email})؟`)) return;
    const adminNotes = document.getElementById('orderAdminNotes').value.trim();

    try {
        await apiFetch('/api/admin/orders/approve', {
            method: 'POST',
            body: JSON.stringify({
                orderId: selectedOrder.orderId,
                adminNotes
            })
        });
        showToast('تم اعتماد الدفع وتفعيل اشتراك العميل بنجاح');
        closeModal('modalOrderReceipt');
        loadOrders();
        loadUsers();
        loadDashboardMetrics();
    } catch (err) {
        alert('فشل اعتماد الطلب: ' + err.message);
    }
}

async function rejectSelectedOrder() {
    if (!selectedOrder) return;
    const reason = document.getElementById('orderAdminNotes').value.trim() || prompt('أدخل سبب رفض الإيصال:', 'لم يتم العثور على الحوالة البنكية');
    if (!reason) return;

    try {
        await apiFetch('/api/admin/orders/reject', {
            method: 'POST',
            body: JSON.stringify({
                orderId: selectedOrder.orderId,
                reason
            })
        });
        showToast('تم رفض الطلب دون تفعيل الاشتراك');
        closeModal('modalOrderReceipt');
        loadOrders();
        loadDashboardMetrics();
    } catch (err) {
        alert('فشل رفض الطلب: ' + err.message);
    }
}

function openCreateManualOrderModal() {
    document.getElementById('formCreateManualOrder').reset();
    openModal('modalCreateManualOrder');
}

async function submitCreateManualOrder(e) {
    e.preventDefault();
    const email = document.getElementById('manualOrderEmail').value.trim();
    const source = document.getElementById('manualOrderSource').value;
    const plan = document.getElementById('manualOrderPlan').value;
    const transferReference = document.getElementById('manualOrderRef').value.trim();
    const amount = document.getElementById('manualOrderAmount').value;
    const approveImmediately = document.getElementById('manualOrderApproveNow').checked;

    try {
        await apiFetch('/api/admin/orders/create-manual', {
            method: 'POST',
            body: JSON.stringify({ email, source, plan, transferReference, amount, approveImmediately })
        });
        showToast(approveImmediately ? 'تم تسجيل الطلب واعتماده وتفعيل الاشتراك' : 'تم تسجيل الطلب بانتظار المراجعة');
        closeModal('modalCreateManualOrder');
        loadOrders();
        loadUsers();
        loadDashboardMetrics();
    } catch (err) {
        alert('فشل حفظ الطلب: ' + err.message);
    }
}

// 11. Audit Logs
async function loadAuditLogs() {
    const tbody = document.getElementById('auditTableBody');
    tbody.innerHTML = `<tr><td colspan="5" class="text-center py-6 text-muted">جارٍ تحميل السجلات...</td></tr>`;

    try {
        const data = await apiFetch('/api/admin/audit-logs?limit=100');
        const logs = data.logs || [];

        if (logs.length === 0) {
            tbody.innerHTML = `<tr><td colspan="5" class="text-center py-6 text-muted">لا توجد سجلات بعد</td></tr>`;
            return;
        }

        tbody.innerHTML = logs.map(l => {
            const timeStr = l.timestamp ? new Date(l.timestamp).toLocaleString('ar-SA') : '---';
            let actionBadge = `<span class="badge badge-admin">${l.action || l.eventType}</span>`;
            let detailStr = JSON.stringify(l.details || {});

            if (l.action === 'CREATE_USER') actionBadge = '<span class="status-pill status-active">إنشاء مستخدم</span>';
            if (l.action === 'EXTEND_SUBSCRIPTION') actionBadge = '<span class="status-pill status-expiring">تمديد اشتراك</span>';
            if (l.action === 'SUSPEND_SUBSCRIPTION') actionBadge = '<span class="status-pill status-suspended">إيقاف اشتراك</span>';
            if (l.action === 'CANCEL_SUBSCRIPTION') actionBadge = '<span class="status-pill status-expired">إلغاء اشتراك</span>';
            if (l.action === 'APPROVE_ORDER') actionBadge = '<span class="status-pill status-active">اعتماد طلب وتفعيل</span>';
            if (l.action === 'REJECT_ORDER') actionBadge = '<span class="status-pill status-expired">رفض طلب</span>';
            if (l.action === 'SET_USER_ROLE') actionBadge = '<span class="status-pill status-expiring">تعديل صلاحية</span>';
            if (l.action === 'BLOCK_DEVICE') actionBadge = '<span class="status-pill status-expired">حظر جهاز</span>';
            if (l.action === 'UNBLOCK_DEVICE') actionBadge = '<span class="status-pill status-active">رفع حظر جهاز</span>';
            if (l.action === 'DELETE_USER') actionBadge = '<span class="status-pill status-expired">حذف حساب</span>';
            if (l.eventType === 'ADMIN_DEVICE_RESET') actionBadge = '<span class="status-pill status-suspended">فك ربط جهاز</span>';
            if (l.eventType === 'SALLA_WEBHOOK_ACTIVATED') actionBadge = '<span class="status-pill status-active">تفعيل تلقائي (سلة)</span>';
            if (l.eventType === 'BANK_TRANSFER_SUBMITTED') actionBadge = '<span class="status-pill status-expiring">طلب تحويل بنكي</span>';

            return `
                <tr>
                    <td class="text-muted" style="white-space:nowrap;">${timeStr}</td>
                    <td>${actionBadge}</td>
                    <td style="font-family:var(--font-en); font-size:12px;">${l.adminEmail || l.adminUid || l.email || 'نظام'}</td>
                    <td style="font-family:var(--font-en); font-size:12px;">${l.targetUid || l.uid || l.orderId || '---'}</td>
                    <td style="font-size:12px; color:var(--text-secondary);">${l.reason ? 'السبب: ' + l.reason : detailStr}</td>
                </tr>
            `;
        }).join('');
    } catch (err) {
        tbody.innerHTML = `<tr><td colspan="5" class="text-center py-6 text-coral">فشل جلب السجلات: ${err.message}</td></tr>`;
    }
}
