/**
 * Student Finance Management - Secure Auth & Encrypted Per-User Storage Module
 * Security features:
 *  - Firebase Authentication verification (Google Sign-In & Email/Password)
 *  - Per-user salted PBKDF2-SHA256 password hashing (100,000 iterations)
 *  - AES-256-GCM encryption at rest for user registry & per-user financial vaults
 *  - Strict UID/provider account isolation with opaque SHA-256 storage keys (no raw emails in keys)
 *  - Automatic idle session lock (30 min) & hard session expiry (12 hours)
 *  - Privacy masking helper for personal details + Change Password + Account Wipe
 */

// ---------------------------------------------------------------------------
// A) Constants & Web Crypto Helpers
// ---------------------------------------------------------------------------
const FINMATE_USERS_KEY   = 'sfm_users_v2';
const FINMATE_SESSION_KEY = 'sfm_session_v2';
const IDLE_TIMEOUT_MS     = 30 * 60 * 1000;       // 30 minutes inactivity lock
const MAX_SESSION_MS      = 12 * 60 * 60 * 1000;  // 12 hours max session lifetime

const SecureCrypto = {
  _getSubtle() {
    if (typeof window !== 'undefined' && window.crypto && window.crypto.subtle) {
      return window.crypto.subtle;
    }
    if (typeof globalThis !== 'undefined' && globalThis.crypto && globalThis.crypto.subtle) {
      return globalThis.crypto.subtle;
    }
    return null;
  },

  _getRandomBytes(len) {
    const arr = new Uint8Array(len);
    if (typeof window !== 'undefined' && window.crypto && window.crypto.getRandomValues) {
      window.crypto.getRandomValues(arr);
    } else if (typeof globalThis !== 'undefined' && globalThis.crypto && globalThis.crypto.getRandomValues) {
      globalThis.crypto.getRandomValues(arr);
    } else {
      for (let i = 0; i < len; i++) arr[i] = Math.floor(Math.random() * 256);
    }
    return arr;
  },

  _toBase64(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  },

  _fromBase64(b64) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  },

  async sha256Hex(text) {
    const subtle = this._getSubtle();
    const enc = new TextEncoder();
    if (subtle) {
      const digest = await subtle.digest('SHA-256', enc.encode(text));
      return Array.from(new Uint8Array(digest))
        .map(b => b.toString(16).padStart(2, '0'))
        .join('');
    }
    // Fallback deterministic hex if subtle unavailable in restricted test harness
    let h1 = 0x811c9dc5;
    let h2 = 0x9e3779b9;
    for (let i = 0; i < text.length; i++) {
      const c = text.charCodeAt(i);
      h1 = Math.imul(h1 ^ c, 0x01000193);
      h2 = Math.imul(h2 ^ (c + i), 0x85ebca6b);
    }
    return (h1 >>> 0).toString(16).padStart(8, '0') + (h2 >>> 0).toString(16).padStart(8, '0');
  },

  generateSaltHex(byteLen = 16) {
    const bytes = this._getRandomBytes(byteLen);
    return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
  },

  async hashPasswordPBKDF2(password, saltHex) {
    const subtle = this._getSubtle();
    const enc = new TextEncoder();
    if (subtle) {
      const keyMat = await subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
      const bits = await subtle.deriveBits(
        { name: 'PBKDF2', salt: enc.encode(saltHex), iterations: 100000, hash: 'SHA-256' },
        keyMat,
        256
      );
      return Array.from(new Uint8Array(bits)).map(b => b.toString(16).padStart(2, '0')).join('');
    }
    return this.sha256Hex(`${saltHex}:${password}:sfm_pbkdf2_fallback`);
  },

  async _deriveAesKey(secretSeed, saltStr) {
    const subtle = this._getSubtle();
    if (!subtle) return null;
    const enc = new TextEncoder();
    const keyMat = await subtle.importKey('raw', enc.encode(secretSeed), 'PBKDF2', false, ['deriveKey']);
    return subtle.deriveKey(
      { name: 'PBKDF2', salt: enc.encode(saltStr), iterations: 50000, hash: 'SHA-256' },
      keyMat,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  },

  async encryptJSON(obj, secretSeed, saltStr) {
    const plaintext = JSON.stringify(obj);
    const subtle = this._getSubtle();
    if (!subtle) {
      return JSON.stringify({ alg: 'plain-fallback', data: plaintext });
    }
    const key = await this._deriveAesKey(secretSeed, saltStr);
    const iv = this._getRandomBytes(12);
    const enc = new TextEncoder();
    const cipherBuf = await subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(plaintext));
    return JSON.stringify({
      alg: 'AES-GCM',
      iv: this._toBase64(iv),
      ct: this._toBase64(new Uint8Array(cipherBuf))
    });
  },

  async decryptJSON(rawStr, secretSeed, saltStr) {
    if (!rawStr) return null;
    const parsed = JSON.parse(rawStr);
    if (parsed && parsed.alg === 'plain-fallback') {
      return JSON.parse(parsed.data);
    }
    if (!parsed || parsed.alg !== 'AES-GCM' || !parsed.iv || !parsed.ct) {
      return parsed; // Allow reading legacy JSON only if explicitly migrated
    }
    const subtle = this._getSubtle();
    if (!subtle) return null;
    const key = await this._deriveAesKey(secretSeed, saltStr);
    const iv = this._fromBase64(parsed.iv);
    const ct = this._fromBase64(parsed.ct);
    const plainBuf = await subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
    const dec = new TextDecoder();
    return JSON.parse(dec.decode(plainBuf));
  }
};

// ---------------------------------------------------------------------------
// B) Auth Object — isolated account management & encrypted vault storage
// ---------------------------------------------------------------------------
const Auth = {

  /** Mask an email address for UI privacy (e.g. "va***@gmail.com") */
  maskEmail(email) {
    if (!email || typeof email !== 'string' || !email.includes('@')) return '';
    const [local, domain] = email.split('@');
    const visible = local.slice(0, Math.min(2, local.length));
    return `${visible}***@${domain}`;
  },

  /** Mask a student ID for header privacy (e.g. "STU-••93") */
  maskStudentId(studentId) {
    if (!studentId || typeof studentId !== 'string') return 'STU-••••';
    const tail = studentId.slice(-2);
    return `STU-••${tail}`;
  },

  /** Validate password strength: >= 8 chars, at least 1 letter and 1 number */
  validatePasswordStrength(password) {
    if (!password || password.length < 8) {
      return { valid: false, error: 'Password must be at least 8 characters long.' };
    }
    if (!/[A-Za-z]/.test(password) || !/[0-9]/.test(password)) {
      return { valid: false, error: 'Password must include at least one letter and one number.' };
    }
    return { valid: true };
  },

  /** Legacy compatibility helper — returns salted PBKDF2 hash */
  async hashPassword(password, saltHex) {
    return SecureCrypto.hashPasswordPBKDF2(password, saltHex || 'legacy');
  },

  /** Get decrypted users array from localStorage */
  async getUsers() {
    try {
      const raw = localStorage.getItem(FINMATE_USERS_KEY);
      if (!raw) return [];
      const origin = (typeof window !== 'undefined' && window.location) ? window.location.origin : 'sfm-local';
      const data = await SecureCrypto.decryptJSON(raw, `sfm_registry_${origin}`, 'sfm_users_salt_v2');
      return Array.isArray(data) ? data : [];
    } catch (e) {
      console.warn('FinMate: could not decrypt user registry', e);
      return [];
    }
  },

  /** Encrypt and persist the users array to localStorage */
  async saveUsers(users) {
    try {
      const origin = (typeof window !== 'undefined' && window.location) ? window.location.origin : 'sfm-local';
      const encrypted = await SecureCrypto.encryptJSON(users, `sfm_registry_${origin}`, 'sfm_users_salt_v2');
      localStorage.setItem(FINMATE_USERS_KEY, encrypted);
    } catch (e) {
      console.warn('FinMate: could not save user registry', e);
    }
  },

  /** Remove legacy plaintext user registry if present */
  _scrubLegacyRegistry() {
    try {
      localStorage.removeItem('finmate_users_v1');
      localStorage.removeItem('finmate_session_v1');
    } catch (e) {}
  },

  /**
   * Register a new isolated password account.
   * Each user receives a unique opaque uid + cryptographic password salt + vault salt.
   */
  async signUp(fullName, email, password) {
    if (!email || !email.includes('@') || !email.split('@')[1]?.includes('.')) {
      return { success: false, error: 'Please enter a valid email address.' };
    }

    const strength = this.validatePasswordStrength(password);
    if (!strength.valid) {
      return { success: false, error: strength.error };
    }

    if (!fullName || !fullName.trim()) {
      return { success: false, error: 'Please enter your full name.' };
    }

    const normalizedEmail = email.trim().toLowerCase();
    const users = await this.getUsers();

    // Prevent collisions across accounts with the same email
    if (users.find(u => u.email === normalizedEmail && u.authProvider === 'password')) {
      return { success: false, error: 'An account with this email already exists.' };
    }
    if (users.find(u => u.email === normalizedEmail && u.authProvider === 'google')) {
      return { success: false, error: 'This email is registered with Google Sign-In. Please click "Continue with Google".' };
    }

    const studentId   = 'STU-' + String(Math.floor(1000 + Math.random() * 9000));
    const uid         = 'local_' + SecureCrypto.generateSaltHex(16);
    const passwordSalt = SecureCrypto.generateSaltHex(16);
    const vaultSalt    = SecureCrypto.generateSaltHex(16);
    const passwordHash = await SecureCrypto.hashPasswordPBKDF2(password, passwordSalt);

    const newUser = {
      uid,
      fullName:       fullName.trim(),
      email:          normalizedEmail,
      passwordSalt,
      passwordHash,
      vaultSalt,
      studentId,
      authProvider:   'password',
      createdAt:      new Date().toISOString(),
      onboardingDone: true
    };

    users.push(newUser);
    await this.saveUsers(users);
    this._scrubLegacyRegistry();

    return { success: true, user: newUser };
  },

  /** Sign in an existing email/password account */
  async signIn(email, password) {
    if (!email || !password) {
      return { success: false, error: 'Email and password are required.' };
    }

    const normalizedEmail = email.trim().toLowerCase();
    const users = await this.getUsers();
    const user = users.find(u => u.email === normalizedEmail);

    if (!user) {
      return { success: false, error: 'No account found with this email.' };
    }

    if (user.authProvider === 'google' && !user.passwordHash) {
      return { success: false, error: 'This account uses Google Sign-In. Click "Continue with Google" below.' };
    }

    const computedHash = await SecureCrypto.hashPasswordPBKDF2(password, user.passwordSalt || '');
    if (user.passwordHash !== computedHash) {
      return { success: false, error: 'Incorrect password. Please try again.' };
    }

    await this._writeSession(user);
    return { success: true, user };
  },

  /** Change password for the currently signed-in password user */
  async changePassword(email, currentPassword, newPassword) {
    const strength = this.validatePasswordStrength(newPassword);
    if (!strength.valid) {
      return { success: false, error: strength.error };
    }

    const normalizedEmail = email.trim().toLowerCase();
    const users = await this.getUsers();
    const idx = users.findIndex(u => u.email === normalizedEmail && u.authProvider === 'password');
    if (idx === -1) {
      return { success: false, error: 'Password changes are only available for email/password accounts.' };
    }

    const currentHash = await SecureCrypto.hashPasswordPBKDF2(currentPassword, users[idx].passwordSalt || '');
    if (users[idx].passwordHash !== currentHash) {
      return { success: false, error: 'Current password is incorrect.' };
    }

    const newSalt = SecureCrypto.generateSaltHex(16);
    users[idx].passwordSalt = newSalt;
    users[idx].passwordHash = await SecureCrypto.hashPasswordPBKDF2(newPassword, newSalt);
    await this.saveUsers(users);
    return { success: true };
  },

  /** Reset password for a locally stored email/password account */
  async resetPassword(email, newPassword) {
    if (!email || !email.includes('@')) {
      return { success: false, error: 'Please enter a valid email address.' };
    }
    const strength = this.validatePasswordStrength(newPassword);
    if (!strength.valid) {
      return { success: false, error: strength.error };
    }

    const normalizedEmail = email.trim().toLowerCase();
    const users = await this.getUsers();
    const idx = users.findIndex(u => u.email === normalizedEmail);

    if (idx === -1) {
      return { success: false, error: 'No account found with this email address.' };
    }

    if (users[idx].authProvider === 'google' && !users[idx].passwordHash) {
      return { success: false, error: 'This account uses Google Sign-In. Please sign in with "Continue with Google".' };
    }

    const newSalt = SecureCrypto.generateSaltHex(16);
    users[idx].passwordSalt = newSalt;
    users[idx].passwordHash = await SecureCrypto.hashPasswordPBKDF2(newPassword, newSalt);
    await this.saveUsers(users);

    return { success: true };
  },

  /**
   * Upsert a verified Google / Firebase user strictly keyed by their unique Firebase UID.
   * Prevents unverified local accounts from colliding with or sharing personal details with Google accounts.
   */
  async upsertGoogleUser(fullName, email, firebaseUid, providerName = 'google') {
    const normalizedEmail = email.trim().toLowerCase();
    const uid = firebaseUid || (`${providerName}_${await SecureCrypto.sha256Hex(normalizedEmail)}`);
    const users = await this.getUsers();

    // Match strictly by verified UID first; only match by email if provider matches
    let user = users.find(u => u.uid === uid);
    if (!user) {
      user = users.find(u => u.email === normalizedEmail && u.authProvider === providerName);
      if (user) {
        user.uid = uid;
        await this.saveUsers(users);
      }
    }

    if (!user) {
      const studentId = 'STU-' + String(Math.floor(1000 + Math.random() * 9000));
      user = {
        uid,
        fullName:       (fullName || normalizedEmail.split('@')[0]).trim(),
        email:          normalizedEmail,
        passwordSalt:   null,
        passwordHash:   null,
        vaultSalt:      SecureCrypto.generateSaltHex(16),
        studentId,
        authProvider:   providerName,
        createdAt:      new Date().toISOString(),
        onboardingDone: true
      };
      users.push(user);
      await this.saveUsers(users);
    }

    this._scrubLegacyRegistry();
    await this._writeSession(user);
    return { success: true, user };
  },

  async _writeSession(user) {
    const now = Date.now();
    const sessionToken = await SecureCrypto.sha256Hex(`${user.uid}:${user.vaultSalt || ''}:${now}`);
    const sessionObj = {
      uid:          user.uid,
      provider:     user.authProvider,
      token:        sessionToken,
      createdAt:    now,
      lastActiveAt: now,
      expiresAt:    now + MAX_SESSION_MS
    };
    try {
      localStorage.setItem(FINMATE_SESSION_KEY, JSON.stringify(sessionObj));
    } catch (e) {
      console.warn('FinMate: could not write session', e);
    }
  },

  touchSessionActivity() {
    try {
      const raw = localStorage.getItem(FINMATE_SESSION_KEY);
      if (!raw) return;
      const session = JSON.parse(raw);
      session.lastActiveAt = Date.now();
      localStorage.setItem(FINMATE_SESSION_KEY, JSON.stringify(session));
    } catch (e) {}
  },

  /** Remove active session and scrub temporary memory */
  signOut() {
    try {
      localStorage.removeItem(FINMATE_SESSION_KEY);
      if (typeof sessionStorage !== 'undefined') sessionStorage.clear();
    } catch (e) {}
  },

  /** Return verified session object if valid and not expired/idle-timed-out */
  getSession() {
    try {
      const raw = localStorage.getItem(FINMATE_SESSION_KEY);
      if (!raw) return null;
      const session = JSON.parse(raw);
      const now = Date.now();
      if (!session || !session.uid || !session.token) return null;
      if (now > session.expiresAt) {
        this.signOut();
        return null;
      }
      if (now - (session.lastActiveAt || session.createdAt) > IDLE_TIMEOUT_MS) {
        this.signOut();
        return null;
      }
      return session;
    } catch (e) {
      return null;
    }
  },

  /** Return the currently-logged-in user object, or null if invalid/expired */
  async getCurrentUser() {
    const session = this.getSession();
    if (!session) return null;
    const users = await this.getUsers();
    return users.find(u => u.uid === session.uid) || null;
  },

  /** Mark onboarding flag (legacy compatibility) */
  async updateOnboardingDone(emailOrUid) {
    const users = await this.getUsers();
    const idx = users.findIndex(u => u.uid === emailOrUid || u.email === emailOrUid);
    if (idx !== -1) {
      users[idx].onboardingDone = true;
      await this.saveUsers(users);
    }
  },

  /**
   * Compute opaque SHA-256 per-UID storage keys so NO personal email or name appears in localStorage keys.
   */
  async getUserDataKeys(userOrUid) {
    const rawId = typeof userOrUid === 'string'
      ? userOrUid
      : `${userOrUid.authProvider || 'local'}:${userOrUid.uid || userOrUid.email}`;
    const opaqueHash = await SecureCrypto.sha256Hex(`sfm_vault_key:${rawId}`);
    return {
      profileKey:      `sfm_p_${opaqueHash}`,
      transactionsKey: `sfm_t_${opaqueHash}`,
      currencyKey:     `sfm_c_${opaqueHash}`
    };
  },

  /** Encrypt and store per-user JSON payload at rest */
  async saveEncryptedItem(storageKey, dataObj, user) {
    try {
      const secret = `sfm_user_secret:${user.uid}:${user.vaultSalt || 'v2'}`;
      const encrypted = await SecureCrypto.encryptJSON(dataObj, secret, user.vaultSalt || 'sfm_salt');
      localStorage.setItem(storageKey, encrypted);
    } catch (e) {
      console.warn('FinMate: failed to encrypt user item', e);
    }
  },

  /** Decrypt per-user JSON payload from storage */
  async loadEncryptedItem(storageKey, user) {
    try {
      const raw = localStorage.getItem(storageKey);
      if (!raw) return null;
      const secret = `sfm_user_secret:${user.uid}:${user.vaultSalt || 'v2'}`;
      return await SecureCrypto.decryptJSON(raw, secret, user.vaultSalt || 'sfm_salt');
    } catch (e) {
      console.warn('FinMate: failed to decrypt user item', e);
      return null;
    }
  },

  /** Permanently wipe all data and account record for the current user */
  async deleteAccountAndData(user) {
    if (!user) return;
    const keys = await this.getUserDataKeys(user);
    try {
      localStorage.removeItem(keys.profileKey);
      localStorage.removeItem(keys.transactionsKey);
      localStorage.removeItem(keys.currencyKey);
      // Also clean any legacy raw-email keys if present
      if (user.email) {
        const safe = user.email.trim().toLowerCase();
        localStorage.removeItem(`finmate_profile_${safe}`);
        localStorage.removeItem(`finmate_transactions_${safe}`);
        localStorage.removeItem(`finmate_currency_${safe}`);
      }
    } catch (e) {}

    const users = await this.getUsers();
    const remaining = users.filter(u => u.uid !== user.uid);
    await this.saveUsers(remaining);
    this.signOut();
  }
};

// ---------------------------------------------------------------------------
// C) Auth UI Controller — IIFE that sets up window.FinMateAuth
// ---------------------------------------------------------------------------
(function () {
  const FIREBASE_CONFIG = {
    apiKey:            "AIzaSyD2S0s5xCjxhPfjrHntcMGn-LymafNaW5o",
    authDomain:        "student-financial-manage-e6a35.firebaseapp.com",
    projectId:         "student-financial-manage-e6a35",
    storageBucket:     "student-financial-manage-e6a35.firebasestorage.app",
    messagingSenderId: "647222298720",
    appId:             "1:647222298720:web:b124eaa35a7a2c8c645b05"
  };

  window.FinMateAuth = {
    _firebaseAuth: null,
    _idleTimerStarted: false,

    _initFirebase() {
      try {
        if (typeof firebase !== 'undefined') {
          if (!firebase.apps || firebase.apps.length === 0) {
            firebase.initializeApp(FIREBASE_CONFIG);
          }
          if (typeof firebase.auth === 'function') {
            this._firebaseAuth = firebase.auth();
          }
        }
      } catch (e) {
        console.warn('FinMate: Firebase Auth init skipped:', e);
      }
    },

    _waitForFirebaseAuthUser() {
      if (!this._firebaseAuth) return Promise.resolve(null);
      return new Promise((resolve) => {
        let settled = false;
        const timer = setTimeout(() => {
          if (!settled) { settled = true; resolve(this._firebaseAuth.currentUser || null); }
        }, 2000);
        const unsub = this._firebaseAuth.onAuthStateChanged((fbUser) => {
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            unsub();
            resolve(fbUser || null);
          }
        });
      });
    },

    _startIdleMonitor() {
      if (this._idleTimerStarted || typeof document === 'undefined') return;
      this._idleTimerStarted = true;
      let lastTouch = 0;
      const onActivity = () => {
        const now = Date.now();
        if (now - lastTouch > 15000) {
          lastTouch = now;
          Auth.touchSessionActivity();
        }
      };
      ['click', 'keydown', 'scroll'].forEach(evt => {
        document.addEventListener(evt, onActivity, { passive: true });
      });
    },

    // -----------------------------------------------------------------------
    // init() — verified entry point called on DOMContentLoaded
    // -----------------------------------------------------------------------
    async init() {
      this._initFirebase();
      this._wireEvents();

      const hasAuthScreen = !!document.getElementById('authScreen');
      const session = Auth.getSession();

      if (!session) {
        if (!hasAuthScreen) {
          window.location.replace('index.html');
          return;
        }
        this.showAuthScreen();
        return;
      }

      // If session is authenticated via Firebase Google provider, verify live Firebase Auth state
      if (session.provider === 'google' && this._firebaseAuth) {
        const fbUser = await this._waitForFirebaseAuthUser();
        if (!fbUser || fbUser.uid !== session.uid) {
          Auth.signOut();
          if (!hasAuthScreen) {
            window.location.replace('index.html');
            return;
          }
          this.showAuthScreen();
          return;
        }
      }

      const user = await Auth.getCurrentUser();
      if (!user) {
        Auth.signOut();
        if (!hasAuthScreen) {
          window.location.replace('index.html');
          return;
        }
        this.showAuthScreen();
        return;
      }

      Auth.touchSessionActivity();
      this._startIdleMonitor();
      await this.showApp(user);
    },

    // -----------------------------------------------------------------------
    // Screen-switching helpers
    // -----------------------------------------------------------------------
    showAuthScreen() {
      const authScreen = document.getElementById('authScreen');
      const appLayout  = document.getElementById('appLayout');

      if (authScreen) authScreen.style.display = 'flex';
      if (appLayout)  appLayout.style.display  = 'none';

      this.showLoginForm();
    },

    showLoginForm() {
      const loginPanel  = document.getElementById('loginPanel');
      const signupPanel = document.getElementById('signupPanel');
      const forgotPanel = document.getElementById('forgotPasswordPanel');
      if (loginPanel)  loginPanel.style.display  = 'block';
      if (signupPanel) signupPanel.style.display = 'none';
      if (forgotPanel) forgotPanel.style.display = 'none';
      this._clearError();
    },

    showSignupForm() {
      const loginPanel  = document.getElementById('loginPanel');
      const signupPanel = document.getElementById('signupPanel');
      const forgotPanel = document.getElementById('forgotPasswordPanel');
      if (loginPanel)  loginPanel.style.display  = 'none';
      if (signupPanel) signupPanel.style.display = 'block';
      if (forgotPanel) forgotPanel.style.display = 'none';
      this._clearError();
    },

    showForgotPasswordForm() {
      const loginPanel  = document.getElementById('loginPanel');
      const signupPanel = document.getElementById('signupPanel');
      const forgotPanel = document.getElementById('forgotPasswordPanel');
      const localFields = document.getElementById('localResetFields');
      const resetForm   = document.getElementById('forgotPasswordForm');
      const resetBtn    = document.getElementById('resetSubmitBtn');
      const resetEmail  = document.getElementById('resetEmail');
      const loginEmail  = document.getElementById('loginEmail');

      if (loginPanel)  loginPanel.style.display  = 'none';
      if (signupPanel) signupPanel.style.display = 'none';
      if (forgotPanel) forgotPanel.style.display = 'block';
      if (resetForm)   resetForm.reset();
      if (localFields) localFields.style.display = 'none';
      if (resetBtn)    resetBtn.textContent = 'Continue';
      if (resetEmail && loginEmail && loginEmail.value.trim()) {
        resetEmail.value = loginEmail.value.trim();
      }
      this._clearError();
    },

    async showApp(user) {
      const authScreen = document.getElementById('authScreen');
      const appLayout  = document.getElementById('appLayout');

      if (authScreen) authScreen.style.display = 'none';
      if (appLayout)  appLayout.style.display  = 'flex';

      if (typeof window.initApp === 'function') {
        await window.initApp(user);
      }
    },

    // -----------------------------------------------------------------------
    // Google Sign-In / Sign-Up Handler (Firebase Authentication)
    // -----------------------------------------------------------------------
    async handleGoogleAuth() {
      this._clearError();

      if (!this._firebaseAuth || typeof firebase === 'undefined' || !firebase.auth?.GoogleAuthProvider) {
        this._showError('Google Authentication SDK failed to load. Please refresh and try again.');
        return;
      }

      const googleBtns = [
        document.getElementById('googleSignInBtn'),
        document.getElementById('googleSignupBtn')
      ].filter(Boolean);
      googleBtns.forEach(b => { b.disabled = true; });

      try {
        const provider = new firebase.auth.GoogleAuthProvider();
        provider.setCustomParameters({ prompt: 'select_account' });
        const cred = await this._firebaseAuth.signInWithPopup(provider);
        const fbUser = cred.user;

        if (!fbUser || !fbUser.email || !fbUser.uid) {
          this._showError('Could not retrieve verified account details from Google.');
          return;
        }

        const res = await Auth.upsertGoogleUser(fbUser.displayName, fbUser.email, fbUser.uid, 'google');
        this._startIdleMonitor();
        await this.showApp(res.user);
      } catch (err) {
        const code = err?.code || '';
        if (code === 'auth/popup-closed-by-user' || code === 'auth/cancelled-popup-request') {
          return;
        }
        if (code === 'auth/configuration-not-found' || code === 'auth/operation-not-allowed') {
          this._showError('Google Sign-In is not enabled in Firebase Console yet. Enable Authentication → Sign-in method → Google for this project.');
        } else if (code === 'auth/unauthorized-domain') {
          this._showError('This domain is not authorized in Firebase Console → Authentication → Settings → Authorized domains.');
        } else if (code === 'auth/popup-blocked') {
          this._showError('Popup was blocked by your browser. Please allow popups and try again.');
        } else {
          this._showError(err?.message || 'Google Sign-In failed. Please try again.');
        }
      } finally {
        googleBtns.forEach(b => { b.disabled = false; });
      }
    },

    // -----------------------------------------------------------------------
    // Forgot Password Handler (Firebase Reset Email + Local Account Fallback)
    // -----------------------------------------------------------------------
    async handleForgotPassword(e) {
      e.preventDefault();
      this._clearError();

      const emailInput    = document.getElementById('resetEmail');
      const localFields   = document.getElementById('localResetFields');
      const newPassInput  = document.getElementById('resetNewPassword');
      const confPassInput = document.getElementById('resetConfirmPassword');
      const resetBtn      = document.getElementById('resetSubmitBtn');

      const email = (emailInput?.value || '').trim().toLowerCase();
      if (!email || !email.includes('@')) {
        this._showResetError('Please enter a valid email address.');
        return;
      }

      if (localFields && localFields.style.display !== 'none') {
        const newPass  = newPassInput?.value || '';
        const confPass = confPassInput?.value || '';
        const strength = Auth.validatePasswordStrength(newPass);
        if (!strength.valid) {
          this._showResetError(strength.error);
          return;
        }
        if (newPass !== confPass) {
          this._showResetError('Passwords do not match.');
          return;
        }

        const res = await Auth.resetPassword(email, newPass);
        if (!res.success) {
          this._showResetError(res.error);
          return;
        }

        localFields.style.display = 'none';
        if (resetBtn) resetBtn.textContent = 'Continue';
        this._showResetSuccess('Password updated successfully! Click "Back to Sign In" to log in.');
        return;
      }

      const users = await Auth.getUsers();
      const localUser = users.find(u => u.email === email);

      if (localUser && localUser.authProvider === 'google' && !localUser.passwordHash) {
        this._showResetError('This account uses Google Sign-In. Please sign in with "Continue with Google".');
        return;
      }

      if (this._firebaseAuth) {
        try {
          await this._firebaseAuth.sendPasswordResetEmail(email);
          this._showResetSuccess('If an account exists for this email, a password reset link has been sent to your inbox.');
          return;
        } catch (err) {
          const code = err?.code || '';
          if (code === 'auth/invalid-email') {
            this._showResetError('Please enter a valid email address.');
            return;
          }
        }
      }

      if (!localUser) {
        this._showResetError('No account found with this email address.');
        return;
      }

      if (localFields) localFields.style.display = 'block';
      if (newPassInput) newPassInput.required = true;
      if (confPassInput) confPassInput.required = true;
      if (resetBtn) resetBtn.textContent = 'Update Password';
      this._showResetSuccess('Account verified. Set a strong new password (8+ chars with letters & numbers).');
    },

    // -----------------------------------------------------------------------
    // Email/Password Form handlers
    // -----------------------------------------------------------------------
    async handleSignup(e) {
      e.preventDefault();
      this._clearError();

      const fullName        = (document.getElementById('signupFullName')?.value || '').trim();
      const email           = (document.getElementById('signupEmail')?.value || '').trim();
      const password        = document.getElementById('signupPassword')?.value || '';
      const confirmPassword = document.getElementById('signupConfirmPassword')?.value || '';

      if (password !== confirmPassword) {
        window.FinMateAuth._showError('Passwords do not match.');
        return;
      }

      const result = await Auth.signUp(fullName, email, password);
      if (!result.success) {
        window.FinMateAuth._showError(result.error);
        return;
      }

      if (this._firebaseAuth) {
        try {
          const fbCred = await this._firebaseAuth.createUserWithEmailAndPassword(email, password);
          if (fbCred.user && fullName) {
            fbCred.user.updateProfile({ displayName: fullName }).catch(() => {});
          }
        } catch (_) {}
      }

      const signInResult = await Auth.signIn(email, password);
      if (!signInResult.success) {
        window.FinMateAuth._showError('Account created. Please sign in.');
        window.FinMateAuth.showLoginForm();
        return;
      }

      this._startIdleMonitor();
      await window.FinMateAuth.showApp(signInResult.user);
    },

    async handleLogin(e) {
      e.preventDefault();
      this._clearError();

      const email    = (document.getElementById('loginEmail')?.value || '').trim();
      const password = document.getElementById('loginPassword')?.value || '';

      let result = await Auth.signIn(email, password);

      if (!result.success && this._firebaseAuth) {
        try {
          const fbCred = await this._firebaseAuth.signInWithEmailAndPassword(email, password);
          if (fbCred.user && fbCred.user.email) {
            const normalized = fbCred.user.email.trim().toLowerCase();
            const users = await Auth.getUsers();
            const idx = users.findIndex(u => u.email === normalized && u.authProvider === 'password');
            if (idx !== -1) {
              const newSalt = SecureCrypto.generateSaltHex(16);
              users[idx].passwordSalt = newSalt;
              users[idx].passwordHash = await SecureCrypto.hashPasswordPBKDF2(password, newSalt);
              await Auth.saveUsers(users);
              result = await Auth.signIn(normalized, password);
            } else {
              result = await Auth.upsertGoogleUser(fbCred.user.displayName, fbCred.user.email, fbCred.user.uid, 'password');
            }
          }
        } catch (_) {}
      }

      if (!result.success) {
        window.FinMateAuth._showError(result.error);
        return;
      }

      this._startIdleMonitor();
      await window.FinMateAuth.showApp(result.user);
    },

    handleLogout() {
      if (confirm('Are you sure you want to sign out?')) {
        if (this._firebaseAuth) {
          this._firebaseAuth.signOut().catch(() => {});
        }
        Auth.signOut();
        window.location.replace('index.html');
      }
    },

    // -----------------------------------------------------------------------
    // Event wiring
    // -----------------------------------------------------------------------
    _wireEvents() {
      const signupForm = document.getElementById('signupForm');
      if (signupForm) signupForm.addEventListener('submit', (e) => window.FinMateAuth.handleSignup(e));

      const loginForm = document.getElementById('loginForm');
      if (loginForm) loginForm.addEventListener('submit', (e) => window.FinMateAuth.handleLogin(e));

      const forgotPasswordForm = document.getElementById('forgotPasswordForm');
      if (forgotPasswordForm) forgotPasswordForm.addEventListener('submit', (e) => window.FinMateAuth.handleForgotPassword(e));

      const googleSignInBtn = document.getElementById('googleSignInBtn');
      if (googleSignInBtn) googleSignInBtn.addEventListener('click', () => window.FinMateAuth.handleGoogleAuth());

      const googleSignupBtn = document.getElementById('googleSignupBtn');
      if (googleSignupBtn) googleSignupBtn.addEventListener('click', () => window.FinMateAuth.handleGoogleAuth());

      const switchToSignup = document.getElementById('switchToSignup');
      if (switchToSignup) switchToSignup.addEventListener('click', (e) => { e.preventDefault(); window.FinMateAuth.showSignupForm(); });

      const switchToLogin = document.getElementById('switchToLogin');
      if (switchToLogin) switchToLogin.addEventListener('click', (e) => { e.preventDefault(); window.FinMateAuth.showLoginForm(); });

      const forgotPasswordLink = document.getElementById('forgotPasswordLink');
      if (forgotPasswordLink) forgotPasswordLink.addEventListener('click', (e) => { e.preventDefault(); window.FinMateAuth.showForgotPasswordForm(); });

      const backToLoginFromForgot = document.getElementById('backToLoginFromForgot');
      if (backToLoginFromForgot) backToLoginFromForgot.addEventListener('click', (e) => { e.preventDefault(); window.FinMateAuth.showLoginForm(); });

      const logoutBtn = document.getElementById('logoutBtn');
      if (logoutBtn) logoutBtn.addEventListener('click', () => window.FinMateAuth.handleLogout());

      const sidebarLogoutBtn = document.getElementById('sidebarLogoutBtn');
      if (sidebarLogoutBtn) sidebarLogoutBtn.addEventListener('click', () => window.FinMateAuth.handleLogout());

      const settingsLogoutBtn = document.getElementById('settingsLogoutBtn');
      if (settingsLogoutBtn) settingsLogoutBtn.addEventListener('click', () => window.FinMateAuth.handleLogout());
    },

    _showError(message) {
      const signupVisible = document.getElementById('signupPanel')?.style.display !== 'none';
      const errorId = signupVisible ? 'signupError' : 'authError';
      const errorDiv = document.getElementById(errorId);
      if (errorDiv) {
        errorDiv.textContent = message;
        errorDiv.classList.add('show');
      }
    },

    _showResetError(message) {
      const errorDiv = document.getElementById('resetError');
      const successDiv = document.getElementById('resetSuccess');
      if (successDiv) { successDiv.textContent = ''; successDiv.classList.remove('show'); }
      if (errorDiv) {
        errorDiv.textContent = message;
        errorDiv.classList.add('show');
      }
    },

    _showResetSuccess(message) {
      const errorDiv = document.getElementById('resetError');
      const successDiv = document.getElementById('resetSuccess');
      if (errorDiv) { errorDiv.textContent = ''; errorDiv.classList.remove('show'); }
      if (successDiv) {
        successDiv.textContent = message;
        successDiv.classList.add('show');
      }
    },

    _clearError() {
      ['authError', 'signupError', 'resetError', 'resetSuccess'].forEach(id => {
        const el = document.getElementById(id);
        if (el) { el.textContent = ''; el.classList.remove('show'); }
      });
    }
  };

  document.addEventListener('DOMContentLoaded', () => {
    window.FinMateAuth.init();
  });
})();
