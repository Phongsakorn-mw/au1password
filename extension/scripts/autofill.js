// Au1Password Content Script - Inline Field Badge & Form Autofill
(function() {
  // Safety: Never inject inline badges into Au1Password's own vault pages, popups, or search boxes
  if (
    window.location.hostname === "au1password.onrender.com" ||
    (window.location.hostname === "127.0.0.1" && window.location.port === "8765") ||
    (window.location.hostname === "localhost" && window.location.port === "8765") ||
    window.location.protocol === "chrome-extension:" ||
    document.querySelector(".popup-container") ||
    document.querySelector(".vault-container") ||
    document.querySelector("#unlockModal #masterPasswordInput")
  ) {
    return;
  }

  // Safety: Prevent execution inside cross-origin or untrusted iframes (CVE-2023-28121 / Chromium Sandboxed Iframe mitigation)
  if (window.self !== window.top) {
    let isSameOrigin = false;
    try {
      isSameOrigin = window.top.location.origin === window.location.origin;
    } catch (e) {
      isSameOrigin = false;
    }
    if (!isSameOrigin) {
      return;
    }
  }

  const BADGE_ATTR = "data-au1-injected";
  const PW_ATTR = "data-au1-pw";
  const PASSWORD_INPUT_SELECTOR = `input[type="password"], input[${PW_ATTR}="true"]`;
  const AUTH_CONTAINER_SELECTOR = ".login-card, .login-box, .signin-box, .auth-container, .auth-card, [role='form']";
  const SEARCH_CONTAINER_SELECTOR = "[role='search'], .search-box, .search-bar, .search-container, .search-input-box, .list-header-search, .header-search, .nav-search";
  const OTP_INPUT_SELECTOR = 'input[autocomplete="one-time-code"], input[name*="otp" i], input[name*="2fa" i], input[id*="otp" i], input[id*="2fa" i], input[placeholder*="code" i], input[placeholder*="otp" i]';
  const OTP_STRICT_SELECTOR = 'input[autocomplete="one-time-code"], input[name*="otp" i], input[name*="2fa" i], input[name*="totp" i], input[id*="otp" i], input[id*="2fa" i], input[id*="totp" i]';
  const AUTH_ERROR_SELECTOR = '[role="alert"], .error, .error-message, .alert-danger, .alert-error, .invalid-feedback, .text-danger, .text-error, [data-error], [aria-invalid="true"]';

  const NON_LOGIN_TYPES = new Set([
    "search", "hidden", "checkbox", "radio", "submit", "button",
    "file", "image", "reset", "date", "datetime-local", "month",
    "week", "time", "number", "range", "color"
  ]);

  const SEARCH_PATTERN = /(^|\b|_|-)(search|query|filter|find|lookup|keyword|q)($|\b|_|-)|(ค้นหา|ตัวกรอง|กรองข้อมูล|ค้น)/i;
  const NON_LOGIN_PATTERN = /(^|\b|_|-)(comment|message|chat|reply|post|feedback|review|prompt|caption|coupon|promo|voucher|discount|captcha|recaptcha|turnstile|amount|qty|quantity|price)($|\b|_|-)/i;
  const USERNAME_PATTERN = /(^|\b|_|-)(username|uname|usr|userid|user_id|user_name|login_id|loginid|login_name|citizen|citizen_id|id_card|idcard)($|\b|_|-)|(เลขประจำตัว|เลขประชาชน|บัตรประชาชน|เลขบัตร|ประชาชน|ชื่อผู้ใช้|รหัสผู้ใช้)/i;
  const DETECT_USERNAME_PATTERN = /(^|\b|_|-)(username|uname|user|email|login|account|userid|user_id)($|\b|_|-)/i;
  const EXCLUDED_CONTROL_PATTERN = /(show|hide|reveal|mask|eye|toggle|forgot|reset|cancel|back|clear|close|แสดง|ซ่อน|ลืมรหัส|ยกเลิก|ย้อนกลับ)/i;
  const VAULT_LOCKED_ERR_PATTERN = /vault is locked|session expired/i;
  const BASE32_STRIP_PATTERN = /[^A-Z2-7]/g;
  const HTML_ESCAPE_PATTERN = /[&<>"]/g;
  const HTML_ESCAPE_MAP = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" };

  const DEFAULT_EXT_SETTINGS = {
    showAutofillIcon: true,
    showAutofillDropdown: true,
    showSaveBanner: true,
    showInlineToast: true,
    enablePasskeys: true
  };

  let activeDropdown = null;
  let lastDropdownTrigger = null;
  let dropdownSeq = 0;
  let afLang = "en";
  let extSettings = { ...DEFAULT_EXT_SETTINGS };

  const AU1_AF_I18N = {
    en: {
      autofilled_2fa: "Autofilled 2FA code: {code}",
      autofilled_captcha: "Credentials filled! Please complete the human verification prompt.",
      autofilled_item: "Autofilled {title}!",
      requested_account: "Requested Account",
      default_credentials: "credentials",
      err_site_changed: "Active website changed before autofill",
      err_no_fields: "No login fields found on page",
      err_autofill_failed: "Autofill failed on page",
      err_ext_conn: "Extension Connection Error",
      vault_locked_offline: "Vault Locked or Offline",
      unlock_dropdown_hint: "Open Au1Password extension icon to unlock with Master Password.",
      locked_cta_title: "Au1Password is Locked",
      locked_cta_sub: "Sign in to unlock saved logins for {host}",
      locked_cta_btn: "Sign in / Unlock Au1Password",
      no_logins_for_host: "No logins for {host}",
      add_item_domain_hint: "Add an item in Au1Password with URL containing this domain.",
      dropdown_logins_header: "Au1Password Logins ({count})",
      untitled: "Untitled",
      update_pw_title: "Update Password in Au1Password?",
      save_pw_title: "Save Password to Au1Password?",
      update_btn: "Update",
      save_btn: "Save",
      never_btn: "Never",
      no_username: "No username",
      save_locked_hint: "Vault is locked — unlock to save",
      unlock_btn_short: "Unlock",
      save_expired: "Save prompt expired. Please log in again.",
      save_failed_prefix: "Save failed: {err}",
      save_failed_default: "Failed to save password",
      pw_saved: "Password Saved to Au1Password!",
      pk_save_title: "Save Passkey in Au1Password?",
      pk_signin_title: "Sign in with Au1Password Passkey",
      pk_locked_hint: "Vault is locked — unlock Au1Password to use passkeys",
      pk_save_btn: "Save Passkey",
      pk_saving_btn: "Saving…",
      pk_signing_in: "Signing in…",
      pk_fallback_btn: "Use browser / USB key",
      pk_cancel_btn: "Cancel",
      pk_saved_toast: "Passkey saved to Au1Password!",
      pk_signed_in_toast: "Signed in with Au1Password Passkey!"
    },
    th: {
      autofilled_2fa: "กรอกรหัส 2FA แล้ว: {code}",
      autofilled_captcha: "กรอกข้อมูลแล้ว! กรุณายืนยันตัวตน (CAPTCHA)",
      autofilled_item: "กรอกข้อมูลสำหรับ {title} แล้ว!",
      requested_account: "บัญชีที่เลือก",
      default_credentials: "ข้อมูลเข้าสู่ระบบ",
      err_site_changed: "เว็บไซต์เปลี่ยนแปลงก่อนทำการกรอกอัตโนมัติ",
      err_no_fields: "ไม่พบช่องเข้าสู่ระบบบนหน้าเว็บนี้",
      err_autofill_failed: "ไม่สามารถกรอกข้อมูลบนหน้านี้ได้",
      err_ext_conn: "การเชื่อมต่อส่วนขยายขัดข้อง",
      vault_locked_offline: "คลังถูกล็อกหรือออฟไลน์",
      unlock_dropdown_hint: "เปิดไอคอนส่วนขยาย Au1Password เพื่อปลดล็อกด้วยรหัสผ่านหลัก",
      locked_cta_title: "Au1Password ถูกล็อกอยู่",
      locked_cta_sub: "เข้าสู่ระบบเพื่อใช้รหัสผ่านสำหรับ {host}",
      locked_cta_btn: "เข้าสู่ระบบ / ปลดล็อก Au1Password",
      no_logins_for_host: "ไม่พบข้อมูลเข้าสู่ระบบสำหรับ {host}",
      add_item_domain_hint: "เพิ่มรายการใน Au1Password ที่มี URL ของเว็บไซต์นี้",
      dropdown_logins_header: "บัญชี Au1Password ({count})",
      untitled: "ไม่มีชื่อรายการ",
      update_pw_title: "อัปเดตรหัสผ่านใน Au1Password?",
      save_pw_title: "บันทึกรหัสผ่านใน Au1Password?",
      update_btn: "อัปเดต",
      save_btn: "บันทึก",
      never_btn: "ไม่ใช่ตอนนี้",
      no_username: "ไม่มีชื่อผู้ใช้",
      save_locked_hint: "คลังถูกล็อกอยู่ — ปลดล็อกเพื่อบันทึก",
      unlock_btn_short: "ปลดล็อก",
      save_expired: "คำขอบันทึกหมดอายุ กรุณาเข้าสู่ระบบใหม่อีกครั้ง",
      save_failed_prefix: "บันทึกไม่สำเร็จ: {err}",
      save_failed_default: "ไม่สามารถบันทึกรหัสผ่านได้",
      pw_saved: "บันทึกรหัสผ่านใน Au1Password แล้ว!",
      pk_save_title: "บันทึกพาสคีย์ใน Au1Password?",
      pk_signin_title: "เข้าสู่ระบบด้วยพาสคีย์ Au1Password",
      pk_locked_hint: "คลังถูกล็อกอยู่ — ปลดล็อก Au1Password เพื่อใช้พาสคีย์",
      pk_save_btn: "บันทึกพาสคีย์",
      pk_saving_btn: "กำลังบันทึก…",
      pk_signing_in: "กำลังยืนยันตัวตน…",
      pk_fallback_btn: "ใช้เบราว์เซอร์ / USB key แทน",
      pk_cancel_btn: "ยกเลิก",
      pk_saved_toast: "บันทึกพาสคีย์ใน Au1Password แล้ว!",
      pk_signed_in_toast: "เข้าสู่ระบบด้วยพาสคีย์ Au1Password แล้ว!"
    }
  };

  function afT(key, vars = {}) {
    const dict = AU1_AF_I18N[afLang] || AU1_AF_I18N.en;
    let s = dict[key] || AU1_AF_I18N.en[key] || key;
    for (const [k, v] of Object.entries(vars)) {
      s = s.replaceAll(`{${k}}`, String(v));
    }
    return s;
  }

  function setAutofillLanguage(lang) {
    if (lang === "th" || lang === "en") {
      afLang = lang;
    }
  }

  function normalizeExtSettings(raw) {
    const src = raw && typeof raw === "object" ? raw : {};
    const out = {};
    for (const [k, defVal] of Object.entries(DEFAULT_EXT_SETTINGS)) {
      out[k] = src[k] !== undefined && src[k] !== null ? Boolean(src[k]) : defVal;
    }
    return out;
  }

  function applyExtSettings(raw) {
    const prevIcon = extSettings.showAutofillIcon;
    extSettings = normalizeExtSettings(raw);
    if (!extSettings.showAutofillIcon) {
      badgeManager.clearAll();
    } else if (!prevIcon) {
      scanAndInject();
    }
    if (!extSettings.showAutofillDropdown) {
      closeDropdown();
    }
    if (!extSettings.showSaveBanner) {
      removeOpenSaveBanner();
    }
  }

  function syncAutofillPreferences() {
    if (window.chrome?.storage?.local?.get) {
      try {
        chrome.storage.local.get(["extLang", "extSettings"], (data) => {
          void chrome.runtime?.lastError;
          if (!data || typeof data !== "object") return;
          if (data.extLang) {
            setAutofillLanguage(data.extLang);
          }
          if ("extSettings" in data) {
            applyExtSettings(data.extSettings);
          }
        });
      } catch (_) {}
    }
    if (window.chrome?.storage?.onChanged?.addListener) {
      try {
        chrome.storage.onChanged.addListener((changes, areaName) => {
          if (areaName !== "local" || !changes) return;
          if (changes.extLang) {
            setAutofillLanguage(changes.extLang.newValue);
          }
          if ("extSettings" in changes) {
            applyExtSettings(changes.extSettings.newValue);
          }
        });
      } catch (_) {}
    }
  }

  function shieldSvg(size = 15) {
    return `<svg width="${size}" height="${size}" viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg"><path d="M7.5 24.5L15 7.5" stroke="#3B82F6" stroke-width="2.6" stroke-linecap="round"/><path d="M15 7.5V24.5" stroke="#FFFFFF" stroke-width="2.6" stroke-linecap="round"/><path d="M15 7.5H19.5C22 7.5 24 9.5 24 12C24 14.5 22 16.5 19.5 16.5H15" stroke="#3B82F6" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/><path d="M11 17.5H15" stroke="#FFFFFF" stroke-width="2.2" stroke-linecap="round"/></svg>`;
  }

  const SHIELD_SVG = shieldSvg(15);
  const SHIELD_SVG_LG = shieldSvg(18);

  function isAu1UiNode(node) {
    if (!node || node.nodeType !== 1) return false;
    if (
      node.id === "au1-save-banner" ||
      node.classList?.contains("au1-field-badge") ||
      node.classList?.contains("au1-autofill-dropdown") ||
      node.classList?.contains("au1-inline-toast")
    ) {
      return true;
    }
    return Boolean(node.closest?.(".au1-field-badge, .au1-autofill-dropdown, #au1-save-banner, .au1-inline-toast"));
  }

  function getViewportSize() {
    const width = typeof window.innerWidth === "number" && window.innerWidth > 0
      ? window.innerWidth
      : (document.documentElement?.clientWidth || 0);
    const height = typeof window.innerHeight === "number" && window.innerHeight > 0
      ? window.innerHeight
      : (document.documentElement?.clientHeight || 0);
    return { width, height };
  }

  // DEF CON 33 / DOM Clickjacking & UI Redressing Defense (Marek Tóth 2025/2026 Disclosure)
  function getVisibleInputRect(el) {
    if (!el || !el.isConnected) return null;
    if (el.disabled || el.readOnly || el.hidden) return null;
    if (el.tagName === "INPUT" && (el.type || "").toLowerCase() === "hidden") return null;
    if (el.offsetWidth <= 0 || el.offsetHeight <= 0) return null;

    const style = window.getComputedStyle ? window.getComputedStyle(el) : null;
    if (style) {
      if (style.display === "none") return null;
      if (style.visibility === "hidden" || style.visibility === "collapse") return null;
      if (style.pointerEvents === "none") return null;
      const opacity = parseFloat(style.opacity === "" || style.opacity == null ? "1" : style.opacity);
      if (!Number.isFinite(opacity) || opacity < 0.1) return null;
    }

    const rect = el.getBoundingClientRect ? el.getBoundingClientRect() : null;
    if (!rect || rect.width < 10 || rect.height < 10) return null;

    const vp = getViewportSize();
    if (rect.bottom <= 0 || rect.right <= 0) return null;
    if (vp.height > 0 && rect.top >= vp.height) return null;
    if (vp.width > 0 && rect.left >= vp.width) return null;

    let parent = el.parentElement;
    while (parent && parent !== document.documentElement) {
      const pStyle = window.getComputedStyle ? window.getComputedStyle(parent) : null;
      if (pStyle) {
        if (pStyle.display === "none") return null;
        if (pStyle.visibility === "hidden" || pStyle.visibility === "collapse") return null;
        const pOpacity = parseFloat(pStyle.opacity === "" || pStyle.opacity == null ? "1" : pStyle.opacity);
        if (!Number.isFinite(pOpacity) || pOpacity <= 0) return null;
        if (parent !== document.body && pStyle.display !== "contents") {
          const ox = pStyle.overflowX || pStyle.overflow || "";
          const oy = pStyle.overflowY || pStyle.overflow || "";
          const clipsX = ox === "hidden" || ox === "clip" || ox === "auto" || ox === "scroll";
          const clipsY = oy === "hidden" || oy === "clip" || oy === "auto" || oy === "scroll";
          if ((clipsX || clipsY) && parent.getBoundingClientRect) {
            const pRect = parent.getBoundingClientRect();
            const badgeLeft = rect.right - 26;
            const badgeRight = rect.right - 4;
            const badgeTop = rect.top + (rect.height - 22) / 2;
            const badgeBottom = badgeTop + 22;
            if (clipsX && (pRect.width <= 0 || rect.right <= pRect.left || rect.left >= pRect.right || badgeRight > pRect.right + 1 || badgeLeft < pRect.left - 1)) {
              return null;
            }
            if (clipsY && (pRect.height <= 0 || rect.bottom <= pRect.top || rect.top >= pRect.bottom || badgeBottom > pRect.bottom + 1 || badgeTop < pRect.top - 1)) {
              return null;
            }
          }
        }
      }
      if (parent === document.body) break;
      parent = parent.parentElement;
    }

    return rect;
  }

  function isElementVisiblyRendered(el) {
    return Boolean(getVisibleInputRect(el));
  }

  function isSearchOrNonLoginInput(el) {
    if (!el) return true;

    if (el.hasAttribute && (
      el.hasAttribute("data-au1-ignore") ||
      el.hasAttribute("data-1p-ignore") ||
      el.hasAttribute("data-bwignore")
    )) {
      return true;
    }

    const type = (el.type || "").toLowerCase();
    if (NON_LOGIN_TYPES.has(type)) return true;

    const role = (el.getAttribute ? el.getAttribute("role") || "" : "").toLowerCase();
    if (role === "search" || role === "searchbox" || role === "combobox") return true;

    const id = (el.id || "").toLowerCase();
    const name = (el.name || "").toLowerCase();
    const placeholder = (el.placeholder || "").toLowerCase();
    const className = (typeof el.className === "string" ? el.className : "").toLowerCase();
    const ariaLabel = (el.getAttribute ? el.getAttribute("aria-label") || "" : "").toLowerCase();
    const title = (el.getAttribute ? el.getAttribute("title") || "" : "").toLowerCase();
    const combined = `${id} ${name} ${placeholder} ${className} ${ariaLabel} ${title}`;

    if (SEARCH_PATTERN.test(combined) || NON_LOGIN_PATTERN.test(combined)) {
      return true;
    }

    if (el.closest?.(SEARCH_CONTAINER_SELECTOR)) {
      return true;
    }

    return false;
  }

  function findAuthContainer(el) {
    return el?.closest?.("form") || el?.closest?.(AUTH_CONTAINER_SELECTOR) || null;
  }

  function isLoginOrCredentialField(el) {
    if (!el || el.readOnly || el.disabled) return false;
    if (isSearchOrNonLoginInput(el)) return false;

    const type = (el.type || "").toLowerCase();
    let isCandidate = type === "password" || type === "email" || (el.getAttribute && el.getAttribute(PW_ATTR) === "true");

    if (!isCandidate) {
      const container = findAuthContainer(el);
      if (container?.querySelector?.(PASSWORD_INPUT_SELECTOR)) {
        isCandidate = true;
      }
    }

    if (!isCandidate) {
      const autocomplete = (el.autocomplete || "").toLowerCase();
      if (autocomplete === "username" || autocomplete === "email" || autocomplete === "webauthn") {
        isCandidate = true;
      }
    }

    if (!isCandidate) {
      const id = (el.id || "").toLowerCase();
      const name = (el.name || "").toLowerCase();
      const placeholder = (el.placeholder || "").toLowerCase();
      if (USERNAME_PATTERN.test(`${id} ${name} ${placeholder}`)) {
        isCandidate = true;
      }
    }

    if (!isCandidate) return false;
    return isElementVisiblyRendered(el);
  }

  function findTargetInputs() {
    const list = new Set();
    const allInputs = document.querySelectorAll(`input:not([${BADGE_ATTR}])`);
    for (const input of allInputs) {
      if (isLoginOrCredentialField(input)) {
        list.add(input);
      }
    }
    return Array.from(list);
  }

  class BadgeManager {
    constructor() {
      this.entries = new Map();
      this.rafId = null;
    }

    get size() {
      return this.entries.size;
    }

    has(input) {
      return this.entries.has(input);
    }

    add(input, badge) {
      if (!input || !badge) return;
      let resizeObserver = null;
      if (typeof ResizeObserver === "function") {
        try {
          resizeObserver = new ResizeObserver(() => {
            this.scheduleReposition();
          });
          resizeObserver.observe(input);
        } catch (_) {
          resizeObserver = null;
        }
      }
      this.entries.set(input, {
        badge,
        input,
        resizeObserver,
        lastDisplay: "none",
        lastTop: "",
        lastLeft: ""
      });
    }

    remove(input) {
      const entry = this.entries.get(input);
      if (!entry) return;
      this.entries.delete(input);
      try { entry.resizeObserver?.disconnect?.(); } catch (_) {}
      try { entry.badge?.remove?.(); } catch (_) {}
      try { input?.removeAttribute?.(BADGE_ATTR); } catch (_) {}
      if (lastDropdownTrigger && (lastDropdownTrigger.input === input || lastDropdownTrigger.badge === entry.badge)) {
        closeDropdown();
      }
    }

    clearAll() {
      if (this.rafId && typeof cancelAnimationFrame === "function") {
        cancelAnimationFrame(this.rafId);
      }
      this.rafId = null;
      for (const input of Array.from(this.entries.keys())) {
        this.remove(input);
      }
    }

    pruneDisconnected() {
      for (const [input, entry] of Array.from(this.entries.entries())) {
        if (!input?.isConnected || !entry.badge?.isConnected) {
          this.remove(input);
        }
      }
    }

    scheduleReposition() {
      if (this.rafId || this.entries.size === 0) return;
      this.rafId = requestAnimationFrame(() => {
        this.rafId = null;
        this.repositionNow();
      });
    }

    repositionNow() {
      if (this.entries.size === 0) return;
      // Phase 1: DOM reads only
      const snapshots = [];
      for (const entry of this.entries.values()) {
        const { input, badge } = entry;
        if (!extSettings.showAutofillIcon || !input?.isConnected || !badge?.isConnected) {
          snapshots.push({ entry, remove: true, rect: null });
          continue;
        }
        snapshots.push({ entry, remove: false, rect: getVisibleInputRect(input) });
      }

      // Phase 2: DOM writes only
      for (const snap of snapshots) {
        const { entry, remove, rect } = snap;
        if (remove) {
          this.remove(entry.input);
          continue;
        }
        if (!rect) {
          if (entry.lastDisplay !== "none") {
            entry.badge.style.display = "none";
            entry.lastDisplay = "none";
          }
          if (activeDropdown && lastDropdownTrigger?.input === entry.input) {
            closeDropdown();
          }
          continue;
        }
        const top = `${rect.top + (rect.height - 24) / 2}px`;
        const left = `${rect.right - 28}px`;
        if (entry.lastDisplay !== "flex") {
          entry.badge.style.display = "flex";
          entry.lastDisplay = "flex";
        }
        if (entry.lastTop !== top) {
          entry.badge.style.top = top;
          entry.lastTop = top;
        }
        if (entry.lastLeft !== left) {
          entry.badge.style.left = left;
          entry.lastLeft = left;
        }
      }
    }
  }

  const badgeManager = new BadgeManager();

  function scheduleBadgeReposition() {
    badgeManager.scheduleReposition();
  }

  window.addEventListener("scroll", (e) => {
    if (activeDropdown && e?.target !== activeDropdown && !activeDropdown.contains?.(e?.target)) {
      closeDropdown();
    }
    scheduleBadgeReposition();
    if (extSettings.showAutofillIcon) {
      debouncedScan();
    }
  }, { capture: true, passive: true });

  window.addEventListener("resize", () => {
    closeDropdown();
    scheduleBadgeReposition();
  }, { passive: true });

  const handleRouteChange = () => {
    closeDropdown();
    badgeManager.pruneDisconnected();
    scheduleBadgeReposition();
    debouncedScan();
  };

  window.addEventListener("popstate", handleRouteChange, { passive: true });
  window.addEventListener("hashchange", handleRouteChange, { passive: true });

  const handleVisibilityChange = () => {
    if (!document.hidden) {
      badgeManager.pruneDisconnected();
      scheduleBadgeReposition();
    }
  };
  document.addEventListener("visibilitychange", handleVisibilityChange);
  window.addEventListener("visibilitychange", handleVisibilityChange);

  function markPasswordInput(input) {
    if (!input || input.tagName !== "INPUT") return false;
    if ((input.type || "").toLowerCase() === "password") {
      input.setAttribute?.(PW_ATTR, "true");
      return true;
    }
    return Boolean(input.hasAttribute?.(PW_ATTR));
  }

  function injectBadge(input) {
    if (!extSettings.showAutofillIcon || !document.body) return;
    if (!input || !input.isConnected || input.hasAttribute?.(BADGE_ATTR) || badgeManager.has(input)) return;
    input.setAttribute(BADGE_ATTR, "true");
    markPasswordInput(input);

    const badge = document.createElement("div");
    badge.className = "au1-field-badge";
    badge.title = "Au1Password Autofill";
    badge.innerHTML = SHIELD_SVG;

    Object.assign(badge.style, {
      position: "fixed",
      zIndex: "2147483640",
      cursor: "pointer",
      display: "none",
      alignItems: "center",
      justifyContent: "center",
      width: "24px",
      height: "24px",
      borderRadius: "6px",
      background: "rgba(59, 130, 246, 0.12)",
      border: "1px solid rgba(59, 130, 246, 0.35)",
      boxShadow: "0 1px 3px rgba(0, 0, 0, 0.1)",
      transition: "background 0.15s ease, border-color 0.15s ease, box-shadow 0.15s ease, transform 0.15s ease",
      userSelect: "none"
    });

    badge.addEventListener("mouseenter", () => {
      badge.style.background = "rgba(59, 130, 246, 0.25)";
      badge.style.borderColor = "#3B82F6";
      badge.style.boxShadow = "0 0 8px rgba(59, 130, 246, 0.4)";
      badge.style.transform = "scale(1.08)";
    });
    badge.addEventListener("mouseleave", () => {
      badge.style.background = "rgba(59, 130, 246, 0.12)";
      badge.style.borderColor = "rgba(59, 130, 246, 0.35)";
      badge.style.boxShadow = "0 1px 3px rgba(0, 0, 0, 0.1)";
      badge.style.transform = "scale(1)";
    });
    badge.addEventListener("click", (e) => {
      if (!e || !e.isTrusted) return;
      e.stopPropagation();
      e.preventDefault();
      toggleDropdown(input, badge);
    });

    document.body.appendChild(badge);
    badgeManager.add(input, badge);
  }

  function closeDropdown() {
    dropdownSeq += 1;
    if (activeDropdown) {
      activeDropdown.remove();
      activeDropdown = null;
    }
    lastDropdownTrigger = null;
  }

  document.addEventListener("click", () => closeDropdown());
  document.addEventListener("keydown", (e) => {
    if (e?.key === "Escape" && activeDropdown) {
      closeDropdown();
    }
  });

  function refreshOpenDropdown() {
    if (!extSettings.showAutofillDropdown) {
      closeDropdown();
      return;
    }
    if (activeDropdown && lastDropdownTrigger && lastDropdownTrigger.input?.isConnected) {
      const { input, badge } = lastDropdownTrigger;
      closeDropdown();
      toggleDropdown(input, badge);
    }
  }

  function toggleDropdown(input, badge) {
    if (activeDropdown || !extSettings.showAutofillDropdown) {
      closeDropdown();
      return;
    }

    if (!window.chrome?.runtime?.id || !input?.isConnected || !document.body) return;
    const seq = ++dropdownSeq;
    lastDropdownTrigger = { input, badge };
    const host = window.location.hostname;
    chrome.runtime.sendMessage({ action: "getLoginsForHost", host }, (res) => {
      const runtimeErr = chrome.runtime.lastError;
      if (
        seq !== dropdownSeq ||
        !input.isConnected ||
        !isElementVisiblyRendered(input) ||
        !extSettings.showAutofillDropdown ||
        !document.body
      ) {
        return;
      }
      if (activeDropdown) {
        activeDropdown.remove();
      }

      const dd = document.createElement("div");
      dd.className = "au1-autofill-dropdown";
      activeDropdown = dd;

      const rect = input.getBoundingClientRect();
      const vp = getViewportSize();
      const margin = 8;
      const rawWidth = Math.max(260, rect.width || 260);
      const ddWidth = vp.width > 0
        ? Math.min(rawWidth, Math.max(160, vp.width - margin * 2))
        : rawWidth;
      let left = rect.left;
      if (vp.width > 0) {
        left = Math.max(margin, Math.min(left, vp.width - ddWidth - margin));
      }

      Object.assign(dd.style, {
        position: "fixed",
        top: `${rect.bottom + 4}px`,
        left: `${left}px`,
        width: `${ddWidth}px`,
        maxHeight: "280px",
        overflowY: "auto",
        background: "#0f172a",
        color: "#f8fafc",
        border: "1px solid #334155",
        borderRadius: "8px",
        boxShadow: "0 10px 25px -5px rgba(0, 0, 0, 0.5), 0 8px 10px -6px rgba(0, 0, 0, 0.4)",
        zIndex: "2147483647",
        fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif",
        fontSize: "13px",
        padding: "6px"
      });

      dd.addEventListener("click", (e) => e.stopPropagation());

      const mountDropdown = () => {
        document.body.appendChild(dd);
        if (vp.height > 0) {
          let ddHeight = dd.offsetHeight || dd.getBoundingClientRect?.().height || 280;
          const spaceBelow = vp.height - rect.bottom - margin;
          const spaceAbove = rect.top - margin;
          let top = rect.bottom + 4;
          if (top + ddHeight > vp.height - margin) {
            if (spaceAbove > spaceBelow) {
              if (spaceAbove < ddHeight + 4) {
                const maxH = Math.max(80, Math.floor(spaceAbove - 4));
                dd.style.maxHeight = `${maxH}px`;
                ddHeight = dd.offsetHeight || Math.min(ddHeight, maxH);
              }
              top = rect.top - ddHeight - 4;
            } else if (spaceBelow < ddHeight + 4) {
              const maxH = Math.max(80, Math.floor(spaceBelow - 4));
              dd.style.maxHeight = `${maxH}px`;
              ddHeight = dd.offsetHeight || Math.min(ddHeight, maxH);
            }
          }
          top = Math.max(margin, Math.min(top, Math.max(margin, vp.height - ddHeight - margin)));
          dd.style.top = `${top}px`;
        }
      };

      if (runtimeErr || !res || !res.success) {
        const isRuntimeErr = Boolean(runtimeErr);
        const isLocked = !isRuntimeErr && Boolean(res?.locked === true || VAULT_LOCKED_ERR_PATTERN.test(res?.error || ""));
        if (isLocked) {
          const lockedBox = document.createElement("div");
          lockedBox.style.padding = "12px";
          lockedBox.style.textAlign = "center";
          lockedBox.style.color = "#94a3b8";
          lockedBox.innerHTML = `
            <div style="font-weight: 600; color: #f43f5e; margin-bottom: 4px;">${escapeHtml(afT("locked_cta_title"))}</div>
            <div style="font-size: 11px; margin-bottom: 8px;">${escapeHtml(afT("locked_cta_sub", { host }))}</div>
          `;
          const unlockBtn = document.createElement("button");
          unlockBtn.type = "button";
          unlockBtn.className = "au1-dd-unlock-btn";
          unlockBtn.textContent = afT("locked_cta_btn");
          Object.assign(unlockBtn.style, {
            width: "100%",
            padding: "7px 10px",
            background: "#3b82f6",
            border: "none",
            color: "#ffffff",
            borderRadius: "6px",
            fontSize: "12px",
            fontWeight: "700",
            cursor: "pointer"
          });
          unlockBtn.addEventListener("click", (e) => {
            if (!e || !e.isTrusted) return;
            e.preventDefault();
            e.stopPropagation();
            chrome.runtime.sendMessage({ action: "openUnlockPopup", host: window.location.hostname }, (openRes) => {
              if (chrome.runtime.lastError || !openRes?.success) {
                showInlineToast(chrome.runtime.lastError?.message || openRes?.error || afT("unlock_dropdown_hint"), true);
              }
            });
          });
          lockedBox.appendChild(unlockBtn);
          dd.appendChild(lockedBox);
          mountDropdown();
          return;
        }
        const errTitle = isRuntimeErr ? afT("err_ext_conn") : afT("vault_locked_offline");
        const errDetail = runtimeErr?.message
          ? runtimeErr.message
          : (res?.error ? res.error : afT("unlock_dropdown_hint"));
        dd.innerHTML = `
          <div style="padding: 12px; text-align: center; color: #94a3b8;">
            <div style="font-weight: 600; color: #f43f5e; margin-bottom: 4px;">${escapeHtml(errTitle)}</div>
            <div style="font-size: 11px;">${escapeHtml(errDetail)}</div>
          </div>
        `;
        mountDropdown();
        return;
      }

      const items = res.matched || [];
      if (items.length === 0) {
        dd.innerHTML = `
          <div style="padding: 12px; text-align: center; color: #94a3b8;">
            <div style="font-weight: 500; margin-bottom: 4px;">${escapeHtml(afT("no_logins_for_host", { host }))}</div>
            <div style="font-size: 11px;">${escapeHtml(afT("add_item_domain_hint"))}</div>
          </div>
        `;
        mountDropdown();
        return;
      }

      dd.innerHTML = `
        <div style="padding: 4px 8px 6px; font-size: 11px; font-weight: 600; color: #64748b; text-transform: uppercase; border-bottom: 1px solid #1e293b;">
          ${escapeHtml(afT("dropdown_logins_header", { count: Number(items.length) || 0 }))}
        </div>
      `;

      items.forEach(it => {
        const itemRow = document.createElement("div");
        Object.assign(itemRow.style, {
          display: "flex",
          alignItems: "center",
          gap: "10px",
          padding: "8px 10px",
          borderRadius: "6px",
          cursor: "pointer",
          transition: "background 0.12s ease"
        });

        itemRow.addEventListener("mouseenter", () => {
          itemRow.style.background = "#1e293b";
        });
        itemRow.addEventListener("mouseleave", () => {
          itemRow.style.background = "transparent";
        });

        const sub = it.username || it.user || afT("no_username");
        const hasTotp = !!it.totp;

        itemRow.innerHTML = `
          <div style="width: 28px; height: 28px; border-radius: 6px; background: rgba(59,130,246,0.12); border: 1px solid rgba(59,130,246,0.3); display: flex; align-items: center; justify-content: center; flex-shrink: 0;">
            ${SHIELD_SVG}
          </div>
          <div style="flex: 1; min-width: 0;">
            <div style="font-weight: 600; color: #f1f5f9; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">${escapeHtml(it.title || afT("untitled"))}</div>
            <div style="font-size: 11.5px; color: #94a3b8; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">${escapeHtml(sub)}</div>
          </div>
          ${hasTotp ? `<span style="font-size: 9px; padding: 2px 5px; background: rgba(59,130,246,0.18); color: #60a5fa; border-radius: 4px; font-weight: 700;">2FA</span>` : ""}
        `;

        itemRow.addEventListener("click", (e) => {
          if (e && !e.isTrusted) return;
          fillAccount(it, input);
          closeDropdown();
        });

        dd.appendChild(itemRow);
      });

      mountDropdown();
    });
  }

  function escapeHtml(str) {
    return String(str).replace(HTML_ESCAPE_PATTERN, (ch) => HTML_ESCAPE_MAP[ch]);
  }

  async function getTotp(secret) {
    try {
      if (!secret) return null;
      const b32chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
      const clean = secret.toUpperCase().replace(BASE32_STRIP_PATTERN, "");
      if (!clean) return null;
      let bits = "";
      for (let i = 0; i < clean.length; i++) {
        const val = b32chars.indexOf(clean.charAt(i));
        if (val === -1) return null;
        bits += val.toString(2).padStart(5, "0");
      }
      const bytes = [];
      for (let i = 0; i + 8 <= bits.length; i += 8) {
        bytes.push(parseInt(bits.substring(i, i + 8), 2));
      }
      const keyBytes = new Uint8Array(bytes);
      const epoch = Math.floor(Date.now() / 1000);
      const timeStep = Math.floor(epoch / 30);
      const timeBuf = new ArrayBuffer(8);
      const timeView = new DataView(timeBuf);
      timeView.setUint32(4, timeStep, false);

      const cryptoKey = await crypto.subtle.importKey(
        "raw",
        keyBytes,
        { name: "HMAC", hash: "SHA-1" },
        false,
        ["sign"]
      );
      const signature = await crypto.subtle.sign("HMAC", cryptoKey, timeBuf);
      const hmac = new Uint8Array(signature);
      const offset = hmac[19] & 0x0f;
      const code =
        ((hmac[offset] & 0x7f) << 24) |
        ((hmac[offset + 1] & 0xff) << 16) |
        ((hmac[offset + 2] & 0xff) << 8) |
        (hmac[offset + 3] & 0xff);
      const otp = (code % 1000000).toString().padStart(6, "0");
      const secondsLeft = 30 - (epoch % 30);
      return { otp, secondsLeft };
    } catch (e) {
      return null;
    }
  }

  const autofilledInputs = new WeakMap();

  async function fillAccount(item, originInput) {
    const username = item.username || item.user || "";
    const password = item.password || "";
    const totpSecret = item.totp || "";

    let container = document;
    if (originInput) {
      container = findAuthContainer(originInput) ||
                  originInput.parentElement?.parentElement ||
                  document;
    }

    let targetUserInput = null;
    if (originInput && originInput.type !== "password" && !isSearchOrNonLoginInput(originInput) && isElementVisiblyRendered(originInput)) {
      targetUserInput = originInput;
    } else {
      const candidates = container.querySelectorAll('input[type="text"], input[type="email"], input:not([type])');
      for (const el of candidates) {
        if (el.type !== "password" && isLoginOrCredentialField(el)) {
          targetUserInput = el;
          break;
        }
      }
    }

    let targetPassInput = null;
    if (originInput && originInput.type === "password" && isElementVisiblyRendered(originInput)) {
      targetPassInput = originInput;
    } else {
      const pwdCandidates = container.querySelectorAll('input[type="password"]');
      for (const el of pwdCandidates) {
        if (!isSearchOrNonLoginInput(el) && isElementVisiblyRendered(el)) {
          targetPassInput = el;
          break;
        }
      }
    }

    let filledAny = false;
    if (username && targetUserInput) {
      targetUserInput.focus();
      targetUserInput.value = username;
      targetUserInput.dispatchEvent(new Event("input", { bubbles: true }));
      targetUserInput.dispatchEvent(new Event("change", { bubbles: true }));
      filledAny = true;
    }

    if (password && targetPassInput) {
      targetPassInput.value = password;
      targetPassInput.dispatchEvent(new Event("input", { bubbles: true }));
      targetPassInput.dispatchEvent(new Event("change", { bubbles: true }));
      const fillRec = {
        host: (window.location.hostname || "").toLowerCase(),
        username: String(username || "").trim().toLowerCase(),
        password: String(password),
        userEdited: false
      };
      autofilledInputs.set(targetPassInput, fillRec);
      if (targetUserInput) autofilledInputs.set(targetUserInput, fillRec);
      filledAny = true;
    }

    let filledOtpToast = false;
    if (totpSecret) {
      const td = await getTotp(totpSecret);
      if (td && td.otp) {
        const otpCandidates = Array.from(document.querySelectorAll(OTP_INPUT_SELECTOR));
        const visibleOtp = otpCandidates.find(isElementVisiblyRendered);
        if (visibleOtp) {
          visibleOtp.value = td.otp;
          visibleOtp.dispatchEvent(new Event("input", { bubbles: true }));
          visibleOtp.dispatchEvent(new Event("change", { bubbles: true }));
          filledAny = true;
          showInlineToast(afT("autofilled_2fa", { code: `${td.otp.slice(0, 3)} ${td.otp.slice(3)}` }));
          filledOtpToast = true;
        }
      }
    }

    if (!filledAny) {
      return false;
    }

    const captchaFrame = document.querySelector('iframe[src*="recaptcha"], iframe[src*="turnstile"], iframe[src*="hcaptcha"], .g-recaptcha, .cf-turnstile');
    if (captchaFrame) {
      showInlineToast(afT("autofilled_captcha"));
      captchaFrame.scrollIntoView({ behavior: "smooth", block: "center" });
    } else if (!filledOtpToast) {
      showInlineToast(afT("autofilled_item", { title: item.title || afT("default_credentials") }));
    }
    return true;
  }

  let scanDebounceTimer = null;
  function debouncedScan() {
    if (!extSettings.showAutofillIcon) return;
    if (scanDebounceTimer) clearTimeout(scanDebounceTimer);
    scanDebounceTimer = setTimeout(() => {
      scanDebounceTimer = null;
      scanAndInject();
    }, 200);
  }

  function scanAndInject() {
    if (!extSettings.showAutofillIcon || !document.body) return;
    const inputs = findTargetInputs();
    inputs.forEach(injectBadge);
    scheduleBadgeReposition();
  }

  const MUTATION_OBSERVER_OPTS = {
    childList: true,
    subtree: true,
    attributes: true,
    attributeFilter: ["style", "class", "hidden", "disabled", "readonly", "type"]
  };

  const observer = new MutationObserver((mutations) => {
    let shouldScan = false;
    let hasRemovedNodes = false;
    let shouldReposition = false;

    for (const m of mutations) {
      if (m.type === "childList") {
        if (m.removedNodes && m.removedNodes.length > 0) {
          for (const n of m.removedNodes) {
            if (n.nodeType === 1 && (!isAu1UiNode(n) || n.classList?.contains("au1-field-badge"))) {
              hasRemovedNodes = true;
              if (badgeManager.size > 0) shouldReposition = true;
              break;
            }
          }
        }
        if (m.addedNodes && m.addedNodes.length > 0) {
          for (const n of m.addedNodes) {
            if (n.nodeType === 1 && !isAu1UiNode(n)) {
              if (badgeManager.size > 0) shouldReposition = true;
              if (!shouldScan && (n.tagName === "INPUT" || (n.querySelector && n.querySelector("input")))) {
                shouldScan = true;
              }
            }
          }
        }
      } else if (m.type === "attributes") {
        const t = m.target;
        if (!t || t.nodeType !== 1 || isAu1UiNode(t)) continue;
        if (badgeManager.size > 0) shouldReposition = true;
        if (!shouldScan) {
          if (t.tagName === "INPUT") {
            if (!t.hasAttribute(BADGE_ATTR) && !isSearchOrNonLoginInput(t)) shouldScan = true;
          } else if (t.firstElementChild && t.querySelector?.(`input:not([${BADGE_ATTR}])`)) {
            shouldScan = true;
          }
        }
      }
    }

    if (hasRemovedNodes && badgeManager.size > 0) {
      badgeManager.pruneDisconnected();
    }
    if (shouldReposition && badgeManager.size > 0) {
      scheduleBadgeReposition();
    }
    if (shouldScan && extSettings.showAutofillIcon) {
      debouncedScan();
    }
  });

  // Listen for background messages
  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (msg.action === "setLanguage") {
      setAutofillLanguage(msg.lang);
      sendResponse({ success: true, lang: afLang });
      return;
    }
    if (msg.action === "vaultUnlocked") {
      refreshOpenDropdown();
      const lockedRow = document.getElementById("au1SaveLockedRow");
      if (lockedRow) lockedRow.style.display = "none";
      if (typeof refreshOpenPasskeyModal === "function") {
        refreshOpenPasskeyModal();
      }
      sendResponse({ success: true });
      return;
    }
    if (msg.action === "checkPendingLoginSave") {
      checkAndShowPendingSave();
      sendResponse({ success: true });
      return;
    }
    if (msg.action === "fillCredentials") {
      if (msg.lang === "th" || msg.lang === "en") setAutofillLanguage(msg.lang);
      const requestedHost = typeof msg.host === "string" ? msg.host.toLowerCase() : "";
      const currentHost = (window.location.hostname || "").toLowerCase();
      if (!requestedHost || requestedHost !== currentHost) {
        sendResponse({ filled: false, error: afT("err_site_changed") });
        return;
      }

      Promise.resolve(fillAccount({ username: msg.username, password: msg.password, totp: msg.totp, title: afT("requested_account") }))
        .then((didFill) => {
          if (!didFill) {
            sendResponse({ filled: false, error: afT("err_no_fields") });
          } else {
            sendResponse({ filled: true });
          }
        })
        .catch(() => {
          sendResponse({ filled: false, error: afT("err_autofill_failed") });
        });
      return true;
    }
  });

  // Retained for rejection-sampled CSPRNG test coverage in tests/test_extension_runtime.mjs
  function nativeCryptoRand(min, max) {
    const range = max - min + 1;
    const maxUint32 = 0x100000000;
    const limit = maxUint32 - (maxUint32 % range);
    const buf = new Uint32Array(1);
    let rand;
    do {
      window.crypto.getRandomValues(buf);
      rand = buf[0];
    } while (rand >= limit);
    return min + (rand % range);
  }

  function showInlineToast(msg, isError = false) {
    if (!extSettings.showInlineToast || !document.body) return;
    const t = document.createElement("div");
    t.className = "au1-inline-toast";
    const accent = isError ? "#ef4444" : "#3b82f6";
    Object.assign(t.style, {
      position: "fixed",
      bottom: "24px",
      right: "24px",
      background: "#090a0f",
      border: `1px solid ${accent}`,
      color: isError ? "#fecaca" : "#f1f5f9",
      padding: "10px 16px",
      borderRadius: "8px",
      fontSize: "12px",
      fontWeight: "600",
      zIndex: "2147483647",
      boxShadow: "0 10px 25px rgba(0,0,0,0.5)",
      display: "flex",
      alignItems: "center",
      gap: "8px",
      transition: "opacity 0.2s ease"
    });
    const icon = isError
      ? `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="#ef4444" stroke-width="2.5"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>`
      : `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="#3b82f6" stroke-width="2.5"><polyline points="20 6 9 17 4 12"/></svg>`;
    t.innerHTML = `${icon}<span>${escapeHtml(msg)}</span>`;
    document.body.appendChild(t);
    setTimeout(() => {
      t.style.opacity = "0";
      setTimeout(() => t.remove(), 250);
    }, 2800);
  }

  // ==============================================================================
  // SMART SAVE / UPDATE FLOATING BANNER & POST-LOGIN DETECTOR
  // ==============================================================================
  let lastCredentialState = { container: null, username: "", password: "", updatedAt: 0 };
  let lastCaptureSignature = "";
  let lastCaptureAt = 0;
  let lastCaptureUrl = "";
  let lastCaptureSettled = false;
  let activeSpaObserver = null;
  let activeSpaPoll = null;
  let activeSpaTimeout = null;
  let activeSpaMutationTimer = null;
  let activeSpaRouteListener = null;
  let activeSpaToken = 0;
  let initialPendingSaveTimer = null;
  let pendingSaveQueryInFlight = false;
  let pendingSaveBannerSeq = 0;
  let pendingSaveBannerState = {
    active: false,
    status: "idle",
    candidateKey: "",
    bannerEl: null
  };

  function buildPendingSaveCandidateKey(suggestion) {
    if (!suggestion) return "";
    return `${suggestion.host || ""}|${suggestion.username || ""}|${suggestion.actionType || ""}|${afLang}`;
  }

  function clearPendingSaveBannerState(bannerEl = null) {
    if (!bannerEl || pendingSaveBannerState.bannerEl === bannerEl) {
      pendingSaveBannerState = { active: false, status: "idle", candidateKey: "", bannerEl: null };
    }
  }

  function removeOpenSaveBanner() {
    pendingSaveBannerSeq += 1;
    const existing = document.getElementById("au1-save-banner");
    if (existing) existing.remove();
    clearPendingSaveBannerState();
  }

  function showSmartSaveBanner(suggestion) {
    if (!extSettings.showSaveBanner || !document.body) return;
    const existing = document.getElementById("au1-save-banner");
    const candidateKey = buildPendingSaveCandidateKey(suggestion);
    const isSameActiveBanner = Boolean(
      existing &&
      pendingSaveBannerState.active &&
      pendingSaveBannerState.bannerEl === existing &&
      pendingSaveBannerState.candidateKey === candidateKey
    );

    if (existing && pendingSaveBannerState.active && pendingSaveBannerState.bannerEl === existing) {
      const st = pendingSaveBannerState.status;
      if (st === "committing" || st === "dismissing") {
        return;
      }
      if (isSameActiveBanner) {
        if (st === "saved") return;
        const existingLockedRow = document.getElementById("au1SaveLockedRow");
        if (existingLockedRow) {
          existingLockedRow.style.display = suggestion.locked ? "flex" : "none";
        }
        return;
      }
    }

    if (existing) existing.remove();

    const banner = document.createElement("div");
    banner.id = "au1-save-banner";
    pendingSaveBannerState = {
      active: true,
      status: "showing",
      candidateKey,
      bannerEl: banner
    };
    Object.assign(banner.style, {
      position: "fixed",
      top: "16px",
      right: "16px",
      width: "320px",
      background: "#090a0f",
      border: "1px solid #1e2638",
      borderLeft: "3px solid #3b82f6",
      borderRadius: "10px",
      padding: "14px",
      color: "#f4f4f5",
      zIndex: "2147483647",
      boxShadow: "0 12px 30px rgba(0,0,0,0.6)",
      fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif'
    });

    const isUpdate = suggestion.actionType === "update";
    const titleText = afT(isUpdate ? "update_pw_title" : "save_pw_title");
    const actionBtnText = afT(isUpdate ? "update_btn" : "save_btn");
    const isLegacyDirectSave = typeof suggestion.password === "string" && suggestion.password.length > 0;

    banner.innerHTML = `
      <div style="display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 8px;">
        <div style="display: flex; align-items: center; gap: 8px;">
          ${SHIELD_SVG_LG}
          <span style="font-size: 13px; font-weight: 700; color: #f4f4f5;">${escapeHtml(titleText)}</span>
        </div>
        <button id="btnDismissAu1Save" type="button" style="background: transparent; border: none; color: #64748b; font-size: 16px; cursor: pointer; padding: 0 4px;">&times;</button>
      </div>

      <div style="font-size: 12px; color: #94a3b8; margin-bottom: 10px; line-height: 1.4;">
        <div style="color: #cbd5e1; font-weight: 600;">${escapeHtml(suggestion.username || afT("no_username"))}</div>
        <div style="font-size: 11px; color: #64748b;">${escapeHtml(suggestion.host)}</div>
      </div>

      <div id="au1SaveLockedRow" style="display: ${suggestion.locked ? "flex" : "none"}; align-items: center; justify-content: space-between; gap: 8px; padding: 6px 8px; margin-bottom: 10px; border-radius: 6px; background: rgba(245,158,11,0.12); border: 1px solid rgba(245,158,11,0.35); color: #fde68a; font-size: 11px;">
        <span>${escapeHtml(afT("save_locked_hint"))}</span>
        <button id="btnUnlockAu1Save" type="button" style="padding: 3px 8px; background: #3b82f6; border: none; color: #ffffff; border-radius: 4px; font-size: 11px; font-weight: 700; cursor: pointer; white-space: nowrap;">
          ${escapeHtml(afT("unlock_btn_short"))}
        </button>
      </div>

      <div style="display: flex; gap: 8px;">
        <button id="btnConfirmAu1Save" type="button" style="flex: 1; padding: 7px 12px; background: #3b82f6; border: none; color: #ffffff; border-radius: 6px; font-size: 12px; font-weight: 700; cursor: pointer;">
          ${escapeHtml(actionBtnText)}
        </button>
        <button id="btnIgnoreAu1Save" type="button" style="padding: 7px 12px; background: #131622; border: 1px solid #1e2638; color: #94a3b8; border-radius: 6px; font-size: 12px; cursor: pointer;">
          ${escapeHtml(afT("never_btn"))}
        </button>
      </div>
    `;

    document.body.appendChild(banner);

    const lockedRowEl = document.getElementById("au1SaveLockedRow");
    const unlockBtnEl = document.getElementById("btnUnlockAu1Save");
    const dismissBtnEl = document.getElementById("btnDismissAu1Save");
    const ignoreBtnEl = document.getElementById("btnIgnoreAu1Save");
    const confirmBtnEl = document.getElementById("btnConfirmAu1Save");

    const setBannerBusy = (isBusy) => {
      [dismissBtnEl, ignoreBtnEl, confirmBtnEl].forEach((b) => {
        if (!b) return;
        b.disabled = Boolean(isBusy);
        if (b.style) b.style.opacity = isBusy ? "0.6" : "1";
      });
    };

    const closeBanner = () => {
      pendingSaveBannerSeq += 1;
      banner.remove();
      clearPendingSaveBannerState(banner);
    };

    dismissBtnEl?.addEventListener("click", (e) => {
      if (!e || !e.isTrusted) return;
      if (pendingSaveBannerState.status !== "showing") return;
      pendingSaveBannerState.status = "dismissing";
      setBannerBusy(true);
      if (!isLegacyDirectSave && window.chrome?.runtime?.id) {
        chrome.runtime.sendMessage({ action: "dismissPendingLoginSave", neverForSite: false }, () => {});
      }
      closeBanner();
    });

    ignoreBtnEl?.addEventListener("click", (e) => {
      if (!e || !e.isTrusted) return;
      if (pendingSaveBannerState.status !== "showing") return;
      pendingSaveBannerState.status = "dismissing";
      setBannerBusy(true);
      if (!isLegacyDirectSave && window.chrome?.runtime?.id) {
        chrome.runtime.sendMessage({ action: "dismissPendingLoginSave", neverForSite: true }, () => {});
      }
      closeBanner();
    });

    unlockBtnEl?.addEventListener("click", (e) => {
      if (!e || !e.isTrusted) return;
      e.preventDefault();
      e.stopPropagation();
      chrome.runtime.sendMessage({ action: "openUnlockPopup", host: window.location.hostname }, () => {});
    });

    const showSavedBannerConfirmation = () => {
      pendingSaveBannerState.status = "saved";
      const savedText = afT("pw_saved");
      banner.innerHTML = `
        <div style="display: flex; align-items: center; gap: 8px; color: #3b82f6; font-weight: 700; font-size: 12.5px; padding: 4px 0;">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#3b82f6" stroke-width="2.5"><polyline points="20 6 9 17 4 12"/></svg>
          <span>${escapeHtml(savedText)}</span>
        </div>
      `;
      showInlineToast(savedText);
      setTimeout(closeBanner, 2200);
    };

    confirmBtnEl?.addEventListener("click", (e) => {
      if (!e || !e.isTrusted) return;
      if (pendingSaveBannerState.status !== "showing") return;
      pendingSaveBannerState.status = "committing";
      setBannerBusy(true);
      if (!isLegacyDirectSave) {
        chrome.runtime.sendMessage({ action: "commitPendingLoginSave" }, (resp) => {
          if (chrome.runtime.lastError) {
            pendingSaveBannerState.status = "showing";
            setBannerBusy(false);
            showInlineToast(afT("save_failed_prefix", { err: chrome.runtime.lastError.message }), true);
            return;
          }
          if (resp && resp.locked) {
            pendingSaveBannerState.status = "showing";
            setBannerBusy(false);
            if (lockedRowEl) lockedRowEl.style.display = "flex";
            showInlineToast(afT("save_locked_hint"), true);
            return;
          }
          if (resp && resp.expired) {
            showInlineToast(afT("save_expired"), true);
            closeBanner();
            return;
          }
          if (!resp || !resp.success) {
            pendingSaveBannerState.status = "showing";
            setBannerBusy(false);
            showInlineToast(afT("save_failed_prefix", { err: resp?.error || afT("save_failed_default") }), true);
            return;
          }
          showSavedBannerConfirmation();
        });
        return;
      }

      const pageUrl = (window.location.origin && window.location.origin !== "null")
        ? window.location.origin
        : window.location.href;
      const itemToSave = {
        title: suggestion.title,
        url: pageUrl,
        username: suggestion.username,
        password: suggestion.password,
        type: "login",
        category: "General",
        folder: "Personal",
        updated_at: Math.floor(Date.now() / 1000)
      };
      if (suggestion.id) itemToSave.id = suggestion.id;

      chrome.runtime.sendMessage({ action: "saveItem", item: itemToSave }, (resp) => {
        if (chrome.runtime.lastError || !resp || !resp.success) {
          pendingSaveBannerState.status = "showing";
          setBannerBusy(false);
          const errMsg = chrome.runtime.lastError?.message || resp?.error || afT("save_failed_default");
          showInlineToast(afT("save_failed_prefix", { err: errMsg }), true);
          return;
        }
        showSavedBannerConfirmation();
      });
    });
  }

  // Detect username field with intelligent priority
  function detectUsernameInput(form) {
    const inputs = Array.from(form.querySelectorAll('input:not([type="hidden"]):not([type="password"])'))
      .filter(i => {
        const t = (i.type || "").toLowerCase();
        return t !== "password" && t !== "hidden" && !i.hasAttribute?.(PW_ATTR);
      });
    if (inputs.length === 0) return null;

    // 1. High confidence: explicit autocomplete or type email
    const high = inputs.find(i => {
      const ac = (i.autocomplete || "").toLowerCase();
      const t = (i.type || "").toLowerCase();
      return ac === "username" || ac === "email" || t === "email";
    });
    if (high) return high;

    // 2. Name / ID / Placeholder matches username pattern
    const named = inputs.find(i => {
      const n = (i.name || "").toLowerCase();
      const id = (i.id || "").toLowerCase();
      const ph = (i.placeholder || "").toLowerCase();
      return DETECT_USERNAME_PATTERN.test(n) || DETECT_USERNAME_PATTERN.test(id) || DETECT_USERNAME_PATTERN.test(ph);
    });
    if (named) return named;

    // 3. Fallback to first non-search visible input
    return inputs.find(i => !isSearchOrNonLoginInput(i) && isElementVisiblyRendered(i)) || inputs[0];
  }

  function findCredentialContainer(el) {
    if (!el || !el.closest) return document;
    const explicit = findAuthContainer(el);
    if (explicit) return explicit;
    let cur = el.parentElement;
    while (cur && cur !== document.body && cur !== document.documentElement) {
      if (cur.querySelector && cur.querySelector(PASSWORD_INPUT_SELECTOR)) {
        const hasUsernameField = Array.from(
          cur.querySelectorAll('input:not([type="hidden"]):not([type="password"])')
        ).some(i => !isSearchOrNonLoginInput(i) && !i.hasAttribute?.(PW_ATTR));
        const hasSubmitControl = Array.from(
          cur.querySelectorAll('button, input[type="submit"], input[type="button"], [role="button"], a[role="button"]')
        ).some(b => !isExcludedFormControl(b));
        if (hasUsernameField || hasSubmitControl) {
          return cur;
        }
      }
      cur = cur.parentElement;
    }
    return el.closest("div, section, main") || document;
  }

  function isExcludedFormControl(btn) {
    if (!btn) return true;
    if (btn.closest && (btn.closest(".au1-autofill-dropdown") || btn.closest("#au1-save-banner"))) return true;
    if (btn.classList?.contains("au1-field-badge")) return true;
    const signal = [
      btn.getAttribute?.("aria-label") || "",
      btn.getAttribute?.("title") || "",
      btn.innerText || btn.textContent || btn.value || ""
    ].join(" ");
    return EXCLUDED_CONTROL_PATTERN.test(signal);
  }

  function hasVisiblePasswordField() {
    const els = Array.from(document.querySelectorAll(PASSWORD_INPUT_SELECTOR));
    return els.some(isElementVisiblyRendered);
  }

  function hasVisibleOtpField() {
    const els = Array.from(document.querySelectorAll(OTP_STRICT_SELECTOR));
    return els.some(isElementVisiblyRendered);
  }

  function hasVisibleAuthError() {
    const els = Array.from(document.querySelectorAll(AUTH_ERROR_SELECTOR));
    return els.some((el) => {
      if (!el || (el.closest && el.closest("#au1-save-banner, .au1-autofill-dropdown"))) return false;
      if (!isElementVisiblyRendered(el)) return false;
      if (el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.tagName === "SELECT") {
        return el.getAttribute?.("aria-invalid") === "true";
      }
      return ((el.innerText || el.textContent || "").trim().length > 0);
    });
  }

  function evaluateLoginOutcome({ isPostNavigation = false, sourceUrl = "", capturedPassInput = null } = {}) {
    const visiblePw = hasVisiblePasswordField();
    const visibleOtp = hasVisibleOtpField();
    const visibleErr = hasVisibleAuthError();

    if (visiblePw && visibleErr) return "failed";
    if (isPostNavigation && visiblePw) return "failed";
    if (!visiblePw && visibleOtp) return "pending_2fa";
    if (!visiblePw && !visibleOtp && !visibleErr) {
      if (isPostNavigation) return "succeeded";
      const urlChanged = Boolean(sourceUrl && window.location.href !== sourceUrl);
      const passGone = !capturedPassInput || !capturedPassInput.isConnected || !isElementVisiblyRendered(capturedPassInput);
      if (urlChanged || passGone) return "succeeded";
    }
    return "still_pending";
  }

  function stopSpaSettleObserver() {
    activeSpaToken += 1;
    lastCaptureSettled = true;
    if (activeSpaMutationTimer) {
      clearTimeout(activeSpaMutationTimer);
      activeSpaMutationTimer = null;
    }
    if (activeSpaObserver) {
      try { activeSpaObserver.disconnect(); } catch (_) {}
      activeSpaObserver = null;
    }
    if (activeSpaPoll) {
      clearInterval(activeSpaPoll);
      activeSpaPoll = null;
    }
    if (activeSpaTimeout) {
      clearTimeout(activeSpaTimeout);
      activeSpaTimeout = null;
    }
    if (activeSpaRouteListener) {
      window.removeEventListener("popstate", activeSpaRouteListener);
      window.removeEventListener("hashchange", activeSpaRouteListener);
      activeSpaRouteListener = null;
    }
  }

  function checkAndShowPendingSave(explicitOutcome = null) {
    if (!extSettings.showSaveBanner || !window.chrome?.runtime?.id) return;
    const inActiveSpaSettle =
      !explicitOutcome &&
      lastCaptureAt > 0 &&
      !lastCaptureSettled &&
      (activeSpaPoll !== null || (lastCaptureUrl === window.location.href && (Date.now() - lastCaptureAt) < 7000));
    if (inActiveSpaSettle) return;
    if (pendingSaveQueryInFlight) return;
    const existing = document.getElementById("au1-save-banner");
    if (
      existing &&
      pendingSaveBannerState.active &&
      pendingSaveBannerState.bannerEl === existing &&
      (pendingSaveBannerState.status === "committing" ||
        pendingSaveBannerState.status === "dismissing" ||
        pendingSaveBannerState.status === "saved")
    ) {
      return;
    }
    const outcome = explicitOutcome || evaluateLoginOutcome({ isPostNavigation: true });
    pendingSaveQueryInFlight = true;
    const querySeq = pendingSaveBannerSeq;
    chrome.runtime.sendMessage({ action: "getPendingLoginSave", outcome }, (res) => {
      pendingSaveQueryInFlight = false;
      if (chrome.runtime.lastError || querySeq !== pendingSaveBannerSeq) return;
      if (res && res.success && res.eligible) {
        showSmartSaveBanner(res);
      }
    });
  }

  function startSpaSettleObserver(context) {
    stopSpaSettleObserver();
    lastCaptureSettled = false;
    const myToken = activeSpaToken;
    const evaluateNow = () => {
      if (myToken !== activeSpaToken) return;
      const outcome = evaluateLoginOutcome({
        isPostNavigation: false,
        sourceUrl: context.sourceUrl,
        capturedPassInput: context.capturedPassInput
      });
      if (outcome === "failed") {
        // If an auth error was already visible from an earlier attempt, wait briefly for in-flight fetch/DOM swap before cancelling
        if (context.hadErrAtSubmit && Date.now() - context.startedAt < 450) {
          return;
        }
        stopSpaSettleObserver();
        chrome.runtime.sendMessage({ action: "dismissPendingLoginSave", neverForSite: false }, () => {});
        return;
      }
      if (outcome === "succeeded") {
        stopSpaSettleObserver();
        checkAndShowPendingSave("succeeded");
      }
    };

    const scheduleEvaluate = (delayMs) => {
      if (myToken !== activeSpaToken) return;
      if (activeSpaMutationTimer) clearTimeout(activeSpaMutationTimer);
      activeSpaMutationTimer = setTimeout(() => {
        activeSpaMutationTimer = null;
        evaluateNow();
      }, delayMs);
    };

    if (typeof MutationObserver === "function" && document.body) {
      activeSpaObserver = new MutationObserver(() => {
        scheduleEvaluate(80);
      });
      try {
        activeSpaObserver.observe(document.body, {
          childList: true,
          subtree: true,
          attributes: true,
          attributeFilter: ["style", "class", "hidden", "aria-invalid"]
        });
      } catch (_) {}
    }

    activeSpaRouteListener = () => scheduleEvaluate(80);
    window.addEventListener("popstate", activeSpaRouteListener);
    window.addEventListener("hashchange", activeSpaRouteListener);
    activeSpaPoll = setInterval(evaluateNow, 250);
    activeSpaTimeout = setTimeout(stopSpaSettleObserver, 6500);
    scheduleEvaluate(20);
  }

  function captureCandidateCreds(creds, passInput = null) {
    if (!creds || !creds.password || !window.chrome?.runtime?.id) return;
    const now = Date.now();
    const sig = `${creds.host}|${creds.username}|${creds.password}`;
    if (sig === lastCaptureSignature && now - lastCaptureAt < 400) return;
    lastCaptureSignature = sig;
    lastCaptureAt = now;
    lastCaptureUrl = window.location.href;
    lastCaptureSettled = false;
    if (initialPendingSaveTimer) {
      clearTimeout(initialPendingSaveTimer);
      initialPendingSaveTimer = null;
    }

    const sourceUrl = window.location.href;
    const hadErrAtSubmit = hasVisibleAuthError();
    chrome.runtime.sendMessage({ action: "captureLoginCandidate", creds }, (res) => {
      if (chrome.runtime.lastError) return;
      if (res && res.success && res.captured) {
        startSpaSettleObserver({ sourceUrl, capturedPassInput: passInput, hadErrAtSubmit, startedAt: now });
      }
    });
  }

  // Intercept form submissions
  function handleFormSubmit(form) {
    if (!form || !form.querySelector) return;
    const passInputs = Array.from(form.querySelectorAll(PASSWORD_INPUT_SELECTOR));
    const passInput = passInputs.find(p => p.value && isElementVisiblyRendered(p)) || passInputs.find(p => p.value);
    if (!passInput || !passInput.value) return;

    const autoRec = autofilledInputs.get(passInput);
    if (autoRec && !autoRec.userEdited && autoRec.host === (window.location.hostname || "").toLowerCase()) {
      return;
    }

    const userInput = detectUsernameInput(form);
    const username = userInput ? userInput.value.trim() : "";
    const password = passInput.value;

    const creds = {
      host: window.location.hostname,
      username,
      password
    };
    captureCandidateCreds(creds, passInput);
  }

  // Track active user credential form edits for best-effort pagehide fallback (ignore synthetic autofill events)
  document.addEventListener("input", (e) => {
    if (!e || !e.isTrusted) return;
    const t = e.target;
    if (t && autofilledInputs.has(t)) {
      autofilledInputs.get(t).userEdited = true;
    }
    if (markPasswordInput(t)) {
      const container = findCredentialContainer(t);
      const userInput = detectUsernameInput(container);
      lastCredentialState = {
        container,
        username: userInput ? userInput.value.trim() : "",
        password: t.value || "",
        updatedAt: Date.now()
      };
    }
  }, true);

  document.addEventListener("submit", (e) => {
    handleFormSubmit(e.target);
  }, true);

  // Capture non-toggle submit/continue button clicks in credential containers
  document.addEventListener("click", (e) => {
    if (!e || !e.isTrusted) return;
    const btn = e.target?.closest?.("button, input[type='button'], input[type='submit'], [role='button'], a[role='button']");
    if (!btn || isExcludedFormControl(btn)) return;
    const container = findCredentialContainer(btn);
    handleFormSubmit(container);
  }, true);

  // Capture Enter key on any input inside a credential container
  document.addEventListener("keydown", (e) => {
    if (!e || !e.isTrusted || e.key !== "Enter") return;
    const target = e.target;
    if (!target || target.tagName !== "INPUT") return;
    const container = findCredentialContainer(target);
    handleFormSubmit(container);
  }, true);

  // Best-effort fallback if a page navigates directly via JS before submit/click fired
  window.addEventListener("pagehide", () => {
    if (lastCredentialState.password && Date.now() - lastCredentialState.updatedAt < 30_000) {
      if (Date.now() - lastCaptureAt > 1500) {
        captureCandidateCreds({
          host: window.location.hostname,
          username: lastCredentialState.username,
          password: lastCredentialState.password
        }, null);
      }
    }
    lastCredentialState.password = "";
  });

  // -------------------------------------------------------------------------
  // FIDO2 / WebAuthn Passkey Bridge & In-Page Modal (Priority #1 Provider)
  // -------------------------------------------------------------------------
  const WEBAUTHN_REQ_TYPE = "AU1_WEBAUTHN_REQUEST";
  const WEBAUTHN_RES_TYPE = "AU1_WEBAUTHN_RESPONSE";
  const WEBAUTHN_PING_TYPE = "AU1_WEBAUTHN_BRIDGE_PING";
  const WEBAUTHN_READY_TYPE = "AU1_WEBAUTHN_BRIDGE_READY";
  let activePasskeyModal = null;

  function announceWebAuthnBridgeReady() {
    try {
      window.postMessage({ type: WEBAUTHN_READY_TYPE }, window.location.origin);
    } catch (_) {}
  }

  function closePasskeyModal() {
    if (activePasskeyModal) {
      try { activePasskeyModal.overlay?.remove(); } catch (_) {}
      activePasskeyModal = null;
    }
  }

  function postWebAuthnResponse(requestId, responsePayload) {
    try {
      window.postMessage({
        type: WEBAUTHN_RES_TYPE,
        requestId,
        ...responsePayload
      }, window.location.origin);
    } catch (_) {}
  }

  function renderPasskeyModalShell({ title, subtitle, bodyEl, primaryBtn, onFallback, onCancel }) {
    closePasskeyModal();
    if (!document.body) return null;

    const overlay = document.createElement("div");
    overlay.id = "au1-passkey-modal-overlay";
    overlay.style.cssText = `
      position: fixed; inset: 0; z-index: 2147483647;
      background: rgba(2, 6, 23, 0.65); backdrop-filter: blur(4px);
      display: flex; align-items: center; justify-content: center;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    `;

    const card = document.createElement("div");
    card.className = "au1-passkey-modal";
    card.style.cssText = `
      width: 360px; max-width: calc(100vw - 24px);
      background: #0f172a; color: #f8fafc;
      border: 1px solid rgba(59, 130, 246, 0.45);
      border-radius: 14px; padding: 18px;
      box-shadow: 0 24px 60px rgba(0, 0, 0, 0.72);
      box-sizing: border-box;
    `;

    const header = document.createElement("div");
    header.style.cssText = "display:flex; align-items:center; justify-content:space-between; gap:8px; margin-bottom:10px;";
    const titleRow = document.createElement("div");
    titleRow.style.cssText = "display:flex; align-items:center; gap:8px; font-weight:700; font-size:14px; color:#fff;";
    titleRow.innerHTML = `${SHIELD_SVG}<span>${escapeHtml(title)}</span>`;
    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.textContent = "✕";
    closeBtn.style.cssText = "background:none; border:none; color:#94a3b8; cursor:pointer; font-size:14px; padding:2px 6px;";
    closeBtn.addEventListener("click", (e) => {
      if (!e.isTrusted) return;
      onCancel();
    });
    header.appendChild(titleRow);
    header.appendChild(closeBtn);
    card.appendChild(header);

    if (subtitle) {
      const sub = document.createElement("div");
      sub.style.cssText = "font-size:12px; color:#94a3b8; margin-bottom:12px; word-break:break-word;";
      sub.textContent = subtitle;
      card.appendChild(sub);
    }

    if (bodyEl) card.appendChild(bodyEl);

    const errBox = document.createElement("div");
    errBox.id = "au1PasskeyModalErr";
    errBox.style.cssText = "display:none; font-size:11.5px; color:#fda4af; background:rgba(244,63,94,0.12); border:1px solid rgba(244,63,94,0.35); border-radius:6px; padding:6px 8px; margin-top:8px;";
    card.appendChild(errBox);

    const footer = document.createElement("div");
    footer.style.cssText = "display:flex; flex-direction:column; gap:8px; margin-top:14px;";
    if (primaryBtn) footer.appendChild(primaryBtn);

    const secondaryRow = document.createElement("div");
    secondaryRow.style.cssText = "display:flex; gap:8px;";

    const fallbackBtn = document.createElement("button");
    fallbackBtn.type = "button";
    fallbackBtn.id = "au1PasskeyFallbackBtn";
    fallbackBtn.textContent = afT("pk_fallback_btn");
    fallbackBtn.style.cssText = "flex:1; background:rgba(255,255,255,0.06); color:#cbd5e1; border:1px solid rgba(255,255,255,0.14); border-radius:8px; padding:8px 10px; font-size:12px; cursor:pointer;";
    fallbackBtn.addEventListener("click", (e) => {
      if (!e.isTrusted) return;
      onFallback();
    });

    const cancelBtn = document.createElement("button");
    cancelBtn.type = "button";
    cancelBtn.id = "au1PasskeyCancelBtn";
    cancelBtn.textContent = afT("pk_cancel_btn");
    cancelBtn.style.cssText = "background:rgba(255,255,255,0.04); color:#94a3b8; border:1px solid rgba(255,255,255,0.12); border-radius:8px; padding:8px 12px; font-size:12px; cursor:pointer;";
    cancelBtn.addEventListener("click", (e) => {
      if (!e.isTrusted) return;
      onCancel();
    });

    secondaryRow.appendChild(fallbackBtn);
    secondaryRow.appendChild(cancelBtn);
    footer.appendChild(secondaryRow);
    card.appendChild(footer);

    overlay.appendChild(card);
    document.body.appendChild(overlay);
    return { overlay, errBox };
  }

  function handlePasskeyCreateBridge(requestId, payload) {
    const rpId = String(payload?.rp?.id || window.location.hostname || "");
    const userLabel = payload?.user?.name || payload?.user?.displayName || rpId;

    const finish = (resp) => {
      closePasskeyModal();
      postWebAuthnResponse(requestId, resp);
    };

    const openModal = (isLocked) => {
      const bodyEl = document.createElement("div");
      bodyEl.style.cssText = "background:rgba(255,255,255,0.04); border:1px solid rgba(255,255,255,0.1); border-radius:8px; padding:10px 12px; font-size:12.5px;";
      const userLine = document.createElement("div");
      userLine.style.cssText = "font-weight:600; color:#fff; margin-bottom:2px;";
      userLine.textContent = userLabel;
      const rpLine = document.createElement("div");
      rpLine.style.cssText = "font-size:11.5px; color:#60a5fa;";
      rpLine.textContent = rpId;
      bodyEl.appendChild(userLine);
      bodyEl.appendChild(rpLine);

      let primaryBtn = document.createElement("button");
      primaryBtn.type = "button";
      primaryBtn.style.cssText = "width:100%; background:#2563eb; color:#fff; border:none; border-radius:8px; padding:9px 12px; font-size:13px; font-weight:600; cursor:pointer;";

      if (isLocked) {
        const hint = document.createElement("div");
        hint.style.cssText = "font-size:11.5px; color:#fbbf24; margin-top:8px;";
        hint.textContent = afT("pk_locked_hint");
        bodyEl.appendChild(hint);

        primaryBtn.id = "au1PasskeyUnlockBtn";
        primaryBtn.textContent = afT("locked_cta_btn");
        primaryBtn.addEventListener("click", (e) => {
          if (!e.isTrusted) return;
          chrome.runtime.sendMessage({ action: "openUnlockPopup", host: window.location.hostname }, () => {});
        });
      } else {
        primaryBtn.id = "au1PasskeySaveBtn";
        primaryBtn.textContent = afT("pk_save_btn");
        primaryBtn.addEventListener("click", (e) => {
          if (!e.isTrusted) return;
          primaryBtn.disabled = true;
          primaryBtn.textContent = afT("pk_saving_btn");
          chrome.runtime.sendMessage({ action: "webauthnCreate", options: payload }, (res) => {
            const rtErr = chrome.runtime.lastError;
            if (rtErr || !res) {
              finish({ fallback: true });
              return;
            }
            if (res.locked) {
              openModal(true);
              return;
            }
            if (res.fallback) {
              finish({ fallback: true });
              return;
            }
            if (!res.success || !res.credential) {
              if (res.errorName === "InvalidStateError") {
                finish({ error: res.error || "Passkey already registered", errorName: "InvalidStateError" });
                return;
              }
              primaryBtn.disabled = false;
              primaryBtn.textContent = afT("pk_save_btn");
              if (activePasskeyModal?.errBox) {
                activePasskeyModal.errBox.textContent = res.error || "Failed to save passkey";
                activePasskeyModal.errBox.style.display = "block";
              }
              return;
            }
            showInlineToast(afT("pk_saved_toast"));
            finish({ credential: res.credential });
          });
        });
      }

      const shell = renderPasskeyModalShell({
        title: afT("pk_save_title"),
        subtitle: rpId,
        bodyEl,
        primaryBtn,
        onFallback: () => finish({ fallback: true }),
        onCancel: () => finish({ cancelled: true })
      });
      if (shell) {
        activePasskeyModal = {
          overlay: shell.overlay,
          errBox: shell.errBox,
          refresh: () => openModal(false)
        };
      }
    };

    chrome.runtime.sendMessage({ action: "webauthnListForRp", rpId }, (res) => {
      if (chrome.runtime.lastError || !res) {
        postWebAuthnResponse(requestId, { fallback: true });
        return;
      }
      openModal(Boolean(res.locked));
    });
  }

  function handlePasskeyGetBridge(requestId, payload) {
    const rpId = String(payload?.rpId || window.location.hostname || "");
    const finish = (resp) => {
      closePasskeyModal();
      postWebAuthnResponse(requestId, resp);
    };

    const queryAndShow = () => {
      chrome.runtime.sendMessage({
        action: "webauthnListForRp",
        rpId,
        allowCredentials: payload?.allowCredentials || []
      }, (res) => {
        if (chrome.runtime.lastError || !res) {
          finish({ fallback: true });
          return;
        }
        if (res.locked) {
          const bodyEl = document.createElement("div");
          bodyEl.style.cssText = "font-size:12px; color:#fbbf24; background:rgba(251,191,36,0.08); border:1px solid rgba(251,191,36,0.28); border-radius:8px; padding:10px;";
          bodyEl.textContent = afT("pk_locked_hint");
          const unlockBtn = document.createElement("button");
          unlockBtn.type = "button";
          unlockBtn.id = "au1PasskeyUnlockBtn";
          unlockBtn.textContent = afT("locked_cta_btn");
          unlockBtn.style.cssText = "width:100%; background:#2563eb; color:#fff; border:none; border-radius:8px; padding:9px 12px; font-size:13px; font-weight:600; cursor:pointer;";
          unlockBtn.addEventListener("click", (e) => {
            if (!e.isTrusted) return;
            chrome.runtime.sendMessage({ action: "openUnlockPopup", host: window.location.hostname }, () => {});
          });
          const shell = renderPasskeyModalShell({
            title: afT("pk_signin_title"),
            subtitle: rpId,
            bodyEl,
            primaryBtn: unlockBtn,
            onFallback: () => finish({ fallback: true }),
            onCancel: () => finish({ cancelled: true })
          });
          if (shell) {
            activePasskeyModal = { overlay: shell.overlay, errBox: shell.errBox, refresh: queryAndShow };
          }
          return;
        }

        const list = Array.isArray(res.passkeys) ? res.passkeys : [];
        if (list.length === 0) {
          finish({ fallback: true });
          return;
        }

        const listWrap = document.createElement("div");
        listWrap.style.cssText = "display:flex; flex-direction:column; gap:6px; max-height:220px; overflow-y:auto;";
        list.forEach((pk) => {
          const rowBtn = document.createElement("button");
          rowBtn.type = "button";
          rowBtn.className = "au1-passkey-item-btn";
          rowBtn.style.cssText = "width:100%; text-align:left; background:rgba(59,130,246,0.12); border:1px solid rgba(59,130,246,0.35); border-radius:8px; padding:9px 12px; cursor:pointer; color:#fff;";
          const u = document.createElement("div");
          u.style.cssText = "font-size:13px; font-weight:600;";
          u.textContent = pk.userName || pk.userDisplayName || pk.rpId;
          const r = document.createElement("div");
          r.style.cssText = "font-size:11px; color:#93c5fd;";
          r.textContent = pk.rpName || pk.rpId;
          rowBtn.appendChild(u);
          rowBtn.appendChild(r);
          rowBtn.addEventListener("click", (e) => {
            if (!e.isTrusted) return;
            rowBtn.disabled = true;
            u.textContent = afT("pk_signing_in");
            chrome.runtime.sendMessage({
              action: "webauthnGet",
              credentialId: pk.credentialId,
              options: payload
            }, (getRes) => {
              if (chrome.runtime.lastError || !getRes || !getRes.success || !getRes.credential) {
                if (activePasskeyModal?.errBox) {
                  activePasskeyModal.errBox.textContent = getRes?.error || "Passkey sign-in failed";
                  activePasskeyModal.errBox.style.display = "block";
                }
                rowBtn.disabled = false;
                u.textContent = pk.userName || pk.userDisplayName || pk.rpId;
                return;
              }
              showInlineToast(afT("pk_signed_in_toast"));
              finish({ credential: getRes.credential });
            });
          });
          listWrap.appendChild(rowBtn);
        });

        const shell = renderPasskeyModalShell({
          title: afT("pk_signin_title"),
          subtitle: rpId,
          bodyEl: listWrap,
          primaryBtn: null,
          onFallback: () => finish({ fallback: true }),
          onCancel: () => finish({ cancelled: true })
        });
        if (shell) {
          activePasskeyModal = { overlay: shell.overlay, errBox: shell.errBox, refresh: queryAndShow };
        }
      });
    };

    queryAndShow();
  }

  function refreshOpenPasskeyModal() {
    if (activePasskeyModal && typeof activePasskeyModal.refresh === "function") {
      activePasskeyModal.refresh();
    }
  }

  window.addEventListener("message", (event) => {
    if (event.source !== window) return;
    const msg = event.data;
    if (!msg) return;
    if (msg.type === WEBAUTHN_PING_TYPE) {
      announceWebAuthnBridgeReady();
      return;
    }
    if (msg.type !== WEBAUTHN_REQ_TYPE || typeof msg.requestId !== "string") return;
    if (!extSettings.enablePasskeys || !window.chrome?.runtime?.id) {
      postWebAuthnResponse(msg.requestId, { fallback: true });
      return;
    }
    if (msg.method === "create") {
      handlePasskeyCreateBridge(msg.requestId, msg.payload);
    } else if (msg.method === "get") {
      handlePasskeyGetBridge(msg.requestId, msg.payload);
    } else {
      postWebAuthnResponse(msg.requestId, { fallback: true });
    }
  });

  announceWebAuthnBridgeReady();
  syncAutofillPreferences();

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => {
      if (document.body) observer.observe(document.body, MUTATION_OBSERVER_OPTS);
      scanAndInject();
    });
  } else {
    if (document.body) observer.observe(document.body, MUTATION_OBSERVER_OPTS);
    scanAndInject();
  }
  window.addEventListener("load", scanAndInject);

  if (document.readyState === "complete") {
    initialPendingSaveTimer = setTimeout(() => {
      initialPendingSaveTimer = null;
      checkAndShowPendingSave();
    }, 150);
  } else {
    window.addEventListener("load", () => {
      initialPendingSaveTimer = setTimeout(() => {
        initialPendingSaveTimer = null;
        checkAndShowPendingSave();
      }, 150);
    });
  }

})();
