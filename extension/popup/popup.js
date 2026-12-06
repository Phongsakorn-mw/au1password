// Au1Password Extension - Popup Script
let allItems = [];
let itemsById = new Map();
let renderSeq = 0;
let vaultStateVersion = 0;
let popupVaultLocked = true;
let currentHost = "";
let currentFullUrl = "";
let targetAutofillTabId = null;
let activeCategory = "all";
let isPasswordVisible = false;
let isTotpSecretVisible = false;
let isDrawerTotpCodeVisible = false;
const revealedTotpIds = new Set();
const totpCodeCache = new Map();
let toastTimer = null;
let searchDebounceTimer = null;
let isSaving = false;
let isDeleting = false;
let currentPopupLang = "en";
let pending2faAccountId = null;
let popupUseBackup2fa = false;
let popupPendingRegRecoveryKey = "";
let popupSettingsRecMode = null;
let popupSettingsRecKeyString = "";
let popupStagedBackup = null;
let popupBackupRevealed = false;
let popupTwofaEnabled = false;
let popupRecoveryState = null;

const DEFAULT_EXT_SETTINGS = {
  showAutofillIcon: true,
  showAutofillDropdown: true,
  showSaveBanner: true,
  showInlineToast: true,
  enablePasskeys: true,
  autoLockEnabled: true,
  autoLockMins: 15,
  lockMode: "master"
};
const PRESET_AUTOLOCK_VALUES = new Set(["1", "5", "15", "30", "60", "0"]);
let extSettingsState = { ...DEFAULT_EXT_SETTINGS };
let extSettingsSupported = false;
let pinConfiguredState = false;
let pinUnlockAvailableState = false;
let userChoseMasterPassword = false;
let neverSaveOriginsState = [];
let pinActionInFlight = false;
let pinUnlockInFlight = false;

function getPopupSearchParams() {
  return new URLSearchParams(window.location.search || "");
}

function isPreviewMode() {
  return getPopupSearchParams().get("preview") === "1" || !window.chrome?.runtime?.sendMessage;
}

function rebuildItemsIndex() {
  itemsById = new Map();
  for (const it of allItems) {
    if (it && it.id) itemsById.set(it.id, it);
  }
}

function syncItemsIndexIfNeeded() {
  if (allItems.length === 0) {
    if (itemsById.size > 0) itemsById.clear();
    return;
  }
  if (itemsById.size !== allItems.length) {
    rebuildItemsIndex();
  }
}

function appendNodesWithFragment(container, nodes) {
  if (!container || !nodes || nodes.length === 0) return;
  if (typeof document.createDocumentFragment === "function") {
    const frag = document.createDocumentFragment();
    for (const node of nodes) frag.appendChild(node);
    container.appendChild(frag);
  } else {
    for (const node of nodes) container.appendChild(node);
  }
}

function generateRecoveryKeyWithFallback() {
  if (typeof Au1Crypto !== "undefined" && typeof Au1Crypto.generateRecoveryKeyPair === "function") {
    return Au1Crypto.generateRecoveryKeyPair().then((kp) => {
      if (kp.scalarBytes) kp.scalarBytes.fill(0);
      return kp.recoveryKeyString;
    });
  }
  if (window.chrome?.runtime?.sendMessage) {
    return new Promise((resolve, reject) => {
      chrome.runtime.sendMessage({ action: "generateRecoveryKeyPair" }, (kpRes) => {
        if (!kpRes?.success || !kpRes.recoveryKeyString) {
          reject(new Error(kpRes?.error || "Failed to generate recovery key"));
          return;
        }
        resolve(kpRes.recoveryKeyString);
      });
    });
  }
  return Promise.reject(new Error("Recovery key generator unavailable"));
}

const EXT_I18N = {
  en: {
    locked: "Locked",
    unlocked: "Unlocked",
    offline: "Offline",
    reveal: "Reveal",
    mask: "Mask",
    copy: "Copy",
    copy_all: "Copy All",
    copied: "Copied!",
    copy_otp: "Copy OTP",
    copy_note: "Copy Note",
    passkey: "Passkey",
    fill: "Fill",
    reused: "Reused",
    vault_tab: "Vault",
    gen_tab: "Generator",
    sync_tab: "Auto-Sync",
    health_tab: "Settings",
    unlock_title: "Unlock",
    create_zk_title: "Create",
    unlock_btn: "Unlock",
    unlocking_btn: "Unlocking…",
    verifying_btn: "Verifying…",
    create_btn: "Create Account",
    creating_btn: "Creating…",
    back_to_unlock: "Back to Unlock",
    unlock_sub_multi: "Enter your username and master password.",
    unlock_sub_remembered: "Enter your master password to unlock.",
    unlock_sub_single: "Local single-user vault — enter your master password.",
    unlock_sub_register: "Derived locally — your master password never leaves this device.",
    lock_auto: "Vault auto-locked due to inactivity",
    lock_rotated: "Vault locked: encryption key changed remotely",
    server_connecting: "Connecting to vault server…",
    server_unreachable: "Server unreachable ({url}). Check connection and retry.",
    retry: "Retry",
    signup_policy_title: "Master Password Policy & Warning",
    signup_policy_body: "Use at least 12 characters. Forgotten master passwords cannot be recovered without a Recovery Key.",
    pw_min12: "Master password must be at least 12 characters",
    pw_mismatch: "Master passwords do not match",
    setup_rec_signup: "Set up Recovery Key (Recommended)",
    rec_warn_short: "Anyone with this Recovery Key can decrypt your vault and reset your password.",
    rec_saved_confirm: "I saved this Recovery Key safely.",
    rec_confirm_err: "Please confirm saving your Recovery Key and paste it into the verification box.",
    forgot_pw_recovery: "Forgot password? Recover with Recovery Key",
    use_backup_code: "Use backup code",
    use_totp_code: "Use 6-digit TOTP",
    cancel_2fa: "Cancel 2FA",
    back_signin: "← Back to Sign In",
    new_item: "New Item",
    all_vault_items: "All Vault Items",
    other_vault_items: "Other Vault Items",
    search_ph: "Search logins, passkeys, 2FA…",
    empty_vault_title: "Your vault is empty",
    empty_vault_body: "Add your first credential for this site or import from browser.",
    empty_add_first: "+ Add First Item",
    empty_search_title: "No matching items found",
    empty_search_body: "Try another search keyword or clear active filters.",
    clear_filters: "Clear Search & Filters",
    empty_bucket_title: "No items in this category",
    new_vault_item: "New Vault Item",
    edit_vault_item: "Edit Vault Item",
    save: "Save",
    save_sync: "Save & Auto-Sync",
    saving: "Saving…",
    save_failed_retry: "Save failed ({err}). Your edits are preserved—please retry.",
    saved_synced: "Saved & Auto-Synced to Cloud!",
    delete_item: "Delete Item",
    confirm_delete_twice: "Click again to confirm delete",
    deleting: "Deleting…",
    deleted_synced: "Item deleted & Auto-Synced!",
    rec_section_title: "Recovery Key & Backup Codes",
    rec_key_label: "Account Recovery Key",
    enroll_key: "Enroll Key",
    rotate: "Rotate",
    revoke: "Revoke",
    rec_enrolled_badge: "Enrolled (Gen {gen})",
    rec_none_badge: "Not Set",
    bak_codes_label: "2FA Backup Codes (10)",
    bak_requires_2fa: "Enable 2FA in Web Settings first to generate backup codes.",
    gen_bak_codes: "Generate 10 Backup Codes",
    regen_bak_codes: "Regenerate 10 Backup Codes",
    bak_active_badge: "{count}/10 Left",
    bak_none_badge: "None",
    activate: "Activate",
    cancel: "Cancel",
    confirm: "Confirm",
    rec_heading: "Recover Account with Recovery Key",
    rec_verify_btn: "Verify Key & Decrypt Locally",
    rec_complete_btn: "Re-Encrypt & Restore",
    rec_decrypted_summary: "Vault decrypted locally ({count} item(s)). Set a new master password and save your new Recovery Key.",
    rec_success: "Account restored & vault unlocked!",
    suggested_site: "Suggested for this site",
    cat_all: "All",
    cat_login: "Logins",
    cat_passkey: "Passkeys",
    cat_totp: "2FA TOTP",
    cat_card: "Cards",
    cat_note: "Notes",
    cat_fav: "Starred",
    site_not_approved: "This item is not approved for the active website",
    reused_title: "Reused password across accounts",
    passkey_title: "Use Passkey",
    fill_title: "Fill credentials on page",
    copy_note_title: "Copy Note",
    copy_pw_title: "Copy Password",
    edit_item_title: "Edit item",
    no_value_copy: "No {label} to copy",
    copied_label: "Copied {label}!",
    autofill_failed: "Autofill failed",
    autofilled_creds: "Autofilled login credentials!",
    autofill_requires_bg: "Autofill requires the extension background service",
    field_pw_label: "Password",
    field_note_label: "Note",
    field_2fa_label: "2FA Code",
    field_bak_label: "Backup Codes",
    field_username_label: "Username",
    field_recovery_key_label: "Recovery Key",
    field_gen_pw_label: "Generated Password",
    err_session_expired: "Vault session expired. Please unlock again.",
    autolock_opt_5: "5 minutes",
    autolock_opt_15: "15 minutes (Default)",
    autolock_opt_30: "30 minutes",
    autolock_opt_60: "60 minutes",
    autolock_opt_0: "On browser restart (Never timeout)",
    autolock_update_failed: "Failed to update auto-lock timeout",
    autolock_restart_toast: "Auto-lock: on browser restart",
    autolock_set_toast: "Auto-lock set to {mins} min",
    invalid_server_url: "Invalid server URL",
    server_updated_toast: "Server updated: {url}",
    switched_cloud_toast: "Switched to Render Cloud Server",
    switched_local_toast: "Switched to Local Daemon (port 8765)",
    err_http_url_only: "Only http:// and https:// URLs can be opened",
    err_invalid_url: "Invalid URL",
    gen_thai_pw_toast: "Generated Thai Mnemonic Password!",
    sync_card_title: "Cloud Auto-Sync",
    sync_checking_sub: "Checking cloud status…",
    sync_checking_badge: "Checking",
    sync_target_label: "Cloud Target:",
    sync_last_label: "Last Synced:",
    sync_auto_push_label: "Auto-Push on Save:",
    sync_auto_pull_label: "Auto-Pull on Open:",
    sync_enabled_auto: "Enabled (Automatic)",
    sync_push_btn: "Push Local → Cloud",
    sync_pull_btn: "Pull Cloud → Local",
    sync_pushing: "Pushing…",
    sync_pulling: "Pulling…",
    sync_pushed_toast: "Vault pushed to cloud!",
    sync_pushed_detail: "Pushed successfully ({ts}).",
    sync_push_failed: "Push failed: {err}",
    sync_pulled_toast: "Vault pulled: {count} items updated!",
    sync_pulled_detail: "Pulled successfully ({count} items updated). Last sync: {ts}",
    sync_pull_failed: "Pull failed: {err}",
    sync_connected_badge: "Connected ({provider})",
    sync_active_provider: "Active Cloud Provider: {provider}",
    sync_just_now: "Just now",
    sync_offline_badge: "Offline / Local",
    sync_provider_offline: "Provider: {provider} (Configure in App)",
    sync_local_only: "Local only",
    sync_local: "Local",
    sync_ready: "Ready",
    sync_local_enc: "Local encryption active",
    sync_multi_cloud_badge: "Connected (Multi-Cloud)",
    sync_multi_cloud_sub: "Connected: Google Drive / GitHub / GitLab",
    vault_locked_toast: "Vault locked",
    err_pw_missing: "Master password missing. Please unlock again.",
    err_enter_backup: "Please enter an unused 2FA backup code",
    err_invalid_backup: "Invalid backup code",
    err_enter_totp: "Please enter the 6-digit 2FA code",
    err_invalid_totp: "Invalid 2FA code",
    err_username_invalid: "Username must be 3-32 characters (letters, numbers, _, -, .)",
    err_enter_pw: "Please enter a master password",
    err_enter_username: "Please enter your username",
    err_create_failed: "Account creation failed",
    err_username_taken: "Username '{username}' is already taken. Switch to Unlock if this is your account, use Migrate Legacy Vault if created before E2EE, or choose another username.",
    prompt_2fa_unlock: "2FA enabled: enter your 6-digit Authenticator code and press Unlock.",
    err_legacy_upgrade: "This account hasn't enabled Zero-Knowledge extension auth yet. Use Migrate Legacy Vault on the Web Vault to migrate offline, then unlock here.",
    migrate_legacy_link: "Migrate Legacy Vault",
    err_bad_creds: "Incorrect username or master password",
    err_bad_creds_legacy_hint: "Incorrect username or master password. Migrating from an older non-ZK account? Use Migrate Legacy Vault below.",
    err_unsupported_zk_server: "This server ({url}) does not support Zero-Knowledge E2EE auth yet. Update the server or switch servers below.",
    local_uninitialized_hint: "No local vault initialized yet. Click Create Account to create one, or switch servers.",
    locked_server_prefix: "Server:",
    locked_server_change: "Change",
    locked_server_hide: "Hide",
    switch_server_btn: "Switch Server",
    drawer_type: "Category / Type",
    type_login: "Login & Password",
    type_passkey: "Passkey (FIDO2 / WebAuthn)",
    type_totp: "Authenticator (2FA TOTP)",
    type_note: "Secure Note",
    type_card: "Payment Card",
    drawer_title: "Title *",
    drawer_user: "Username / Email",
    drawer_pass: "Password",
    drawer_generate: "Generate",
    drawer_url: "Website URL",
    drawer_open: "Open",
    drawer_totp: "2FA Authenticator Key (TOTP Secret)",
    drawer_folder: "Folder",
    drawer_starred: "Starred",
    drawer_notes: "Secure Notes",
    drawer_delete: "Delete",
    settings_health_title: "Vault Health & Security Audit",
    metric_total: "Total Items",
    metric_2fa: "2FA Enabled",
    metric_passkeys: "Passkeys",
    metric_weak: "Weak / Reused",
    settings_server_title: "Server Connection",
    settings_server_url: "Vault Server URL",
    settings_save: "Save",
    preset_cloud: "Cloud (Render)",
    preset_local: "Local (8765)",
    settings_autolock_title: "Security & Auto-Lock",
    settings_autolock_label: "Auto-Lock Timeout",
    rec_warn_settings: "Save this Recovery Key once; anyone holding it can reset your account.",
    rec_verify_ph: "Paste key to verify (au1rk1_...)",
    rec_enrolled_toast: "Recovery Key enrolled",
    rec_rotated_toast: "Recovery Key rotated",
    rec_revoked_toast: "Recovery Key revoked",
    bak_activated_toast: "Backup codes activated",
    autolock_enabled_label: "Enable Auto-Lock",
    autolock_opt_1: "1 minute",
    autolock_opt_custom: "Custom (1–1440 min)",
    autolock_custom_ph: "Minutes (1–1440)",
    autolock_custom_invalid: "Enter a timeout between 1 and 1440 minutes",
    autolock_disabled_toast: "Auto-lock disabled",
    autolock_enabled_toast: "Auto-lock enabled",
    lock_mode_label: "Lock Mode",
    lock_mode_master: "Master Password",
    lock_mode_pin: "Quick PIN",
    lock_mode_updated_toast: "Lock mode updated",
    pin_setup_title: "Quick PIN Lock",
    pin_status_configured: "Configured",
    pin_status_not_set: "Not Set",
    pin_setup_hint: "4–8 digits. Unlocks after initial Master Password sign-in in this browser session.",
    pin_new_ph: "New PIN (4–8 digits)",
    pin_confirm_ph: "Confirm PIN",
    pin_save_btn: "Save PIN",
    pin_disable_btn: "Disable PIN",
    pin_saving_btn: "Saving…",
    pin_invalid_format: "PIN must be 4 to 8 digits",
    pin_mismatch: "PINs do not match",
    pin_saved_toast: "Quick PIN saved",
    pin_cleared_toast: "Quick PIN disabled",
    pin_need_setup_hint: "Set a Quick PIN below to enable PIN unlock",
    pin_unlock_subtitle: "Enter your 4–8 digit Quick PIN to unlock.",
    pin_unlock_ph: "Enter Quick PIN",
    pin_use_master_btn: "Use Master Password",
    pin_invalid_attempts: "Incorrect PIN ({count} attempt(s) remaining)",
    pin_invalid_err: "Incorrect PIN",
    pin_locked_out_msg: "Too many incorrect PIN attempts. Enter your Master Password to unlock.",
    pin_not_available_msg: "Quick PIN unlock is unavailable for this session. Enter your Master Password.",
    settings_autofill_title: "Autofill & Display",
    setting_show_autofill_icon: "Show floating icon on login fields",
    setting_show_autofill_dropdown: "Show inline autofill dropdown",
    setting_show_save_banner: "Show post-login save/update banner",
    setting_show_inline_toast: "Show inline toast notifications",
    setting_enable_passkeys: "Intercept Passkeys (WebAuthn)",
    settings_updated_toast: "Settings updated",
    settings_update_failed: "Failed to update settings",
    pin_not_configured_toast: "Set a Quick PIN first before enabling PIN lock",
    settings_quick_actions: "Quick Actions",
    lock_vault_now_btn: "Lock Vault Immediately",
    open_webapp_settings_btn: "Open Web App & Settings",
    settings_security_footer: "Zero-Knowledge AES-256-GCM + PBKDF2 Client-Side Encryption",
    never_save_title: "Suppressed Sites (Never Save)",
    never_save_clear_all: "Clear all",
    never_save_empty: "No suppressed sites",
    never_save_remove: "Remove",
    never_save_removed_toast: "Removed suppressed site",
    never_save_cleared_toast: "Cleared all suppressed sites"
  },
  th: {
    locked: "ล็อกอยู่",
    unlocked: "ปลดล็อกแล้ว",
    offline: "ออฟไลน์",
    reveal: "แสดง",
    mask: "ซ่อน",
    copy: "คัดลอก",
    copy_all: "คัดลอกทั้งหมด",
    copied: "คัดลอกแล้ว!",
    copy_otp: "คัดลอก OTP",
    copy_note: "คัดลอกบันทึก",
    passkey: "พาสคีย์",
    fill: "กรอก",
    reused: "ซ้ำ",
    vault_tab: "คลังข้อมูล",
    gen_tab: "สุ่มรหัสผ่าน",
    sync_tab: "ซิงค์คลาวด์",
    health_tab: "ตั้งค่า",
    unlock_title: "ปลดล็อก",
    create_zk_title: "สร้างบัญชี",
    unlock_btn: "ปลดล็อก",
    unlocking_btn: "กำลังปลดล็อก…",
    verifying_btn: "กำลังตรวจสอบ…",
    create_btn: "สร้างบัญชี",
    creating_btn: "กำลังสร้าง…",
    back_to_unlock: "กลับไปปลดล็อก",
    unlock_sub_multi: "กรอกชื่อผู้ใช้และรหัสผ่านหลักของคุณ",
    unlock_sub_remembered: "กรอกรหัสผ่านหลักเพื่อปลดล็อก",
    unlock_sub_single: "คลังในเครื่อง — กรอกรหัสผ่านหลัก",
    unlock_sub_register: "เข้ารหัสในเครื่อง — รหัสผ่านหลักจะไม่ถูกส่งออกจากอุปกรณ์นี้",
    lock_auto: "คลังถูกล็อกอัตโนมัติเนื่องจากไม่มีการใช้งาน",
    lock_rotated: "คลังถูกล็อก: คีย์เข้ารหัสถูกเปลี่ยนจากภายนอก",
    server_connecting: "กำลังเชื่อมต่อเซิร์ฟเวอร์คลังข้อมูล…",
    server_unreachable: "ติดต่อเซิร์ฟเวอร์ไม่ได้ ({url}) กรุณาตรวจสอบและลองใหม่",
    retry: "ลองใหม่",
    signup_policy_title: "นโยบายรหัสผ่านหลักและคำเตือน",
    signup_policy_body: "ต้องใช้รหัสผ่านอย่างน้อย 12 ตัวอักษร หากลืมรหัสผ่านหลักจะไม่สามารถกู้คืนได้หากไม่มี Recovery Key",
    pw_min12: "รหัสผ่านหลักต้องมีความยาวอย่างน้อย 12 ตัวอักษร",
    pw_mismatch: "รหัสผ่านทั้งสองช่องไม่ตรงกัน",
    setup_rec_signup: "ตั้งค่า Recovery Key ตอนสมัคร (แนะนำ)",
    rec_warn_short: "ผู้ที่ถือ Recovery Key นี้สามารถถอดรหัสคลังและรีเซ็ตรหัสผ่านของคุณได้",
    rec_saved_confirm: "ฉันได้บันทึก Recovery Key นี้ไว้อย่างปลอดภัยแล้ว",
    rec_confirm_err: "กรุณายืนยันว่าได้บันทึก Recovery Key และวางคีย์ลงในช่องตรวจสอบ",
    forgot_pw_recovery: "ลืมรหัสผ่านหลัก? กู้คืนด้วย Recovery Key",
    use_backup_code: "ใช้รหัสสำรองแทน",
    use_totp_code: "ใช้รหัส Authenticator 6 หลัก",
    cancel_2fa: "ยกเลิก 2FA",
    back_signin: "← กลับไปหน้าเข้าสู่ระบบ",
    new_item: "เพิ่มรายการ",
    all_vault_items: "รายการในคลังทั้งหมด",
    other_vault_items: "รายการอื่นในคลัง",
    search_ph: "ค้นหาบัญชี, พาสคีย์, 2FA…",
    empty_vault_title: "คลังรหัสผ่านของคุณยังว่างอยู่",
    empty_vault_body: "เริ่มต้นเพิ่มบัญชีแรกสำหรับเว็บไซต์นี้หรือสร้างรายการใหม่",
    empty_add_first: "+ เพิ่มรายการแรก",
    empty_search_title: "ไม่พบรายการที่ตรงกับการค้นหา",
    empty_search_body: "ลองคำค้นหาอื่น หรือล้างตัวกรองการค้นหา",
    clear_filters: "ล้างการค้นหาและตัวกรอง",
    empty_bucket_title: "ยังไม่มีรายการในหมวดหมู่นี้",
    new_vault_item: "เพิ่มรายการในคลัง",
    edit_vault_item: "แก้ไขรายการในคลัง",
    save: "บันทึก",
    save_sync: "บันทึกและซิงค์",
    saving: "กำลังบันทึก…",
    save_failed_retry: "บันทึกไม่สำเร็จ ({err}) ข้อมูลที่แก้ไขยังคงอยู่ กรุณาลองใหม่",
    saved_synced: "บันทึกและซิงค์ขึ้นคลาวด์แล้ว!",
    delete_item: "ลบรายการ",
    confirm_delete_twice: "คลิกอีกครั้งเพื่อยืนยันการลบ",
    deleting: "กำลังลบ…",
    deleted_synced: "ลบรายการและซิงค์แล้ว!",
    rec_section_title: "กุญแจกู้คืนบัญชี & รหัสสำรอง 2FA",
    rec_key_label: "กุญแจกู้คืนบัญชี (Recovery Key)",
    enroll_key: "สร้าง Recovery Key",
    rotate: "เปลี่ยนคีย์",
    revoke: "เพิกถอน",
    rec_enrolled_badge: "เปิดใช้งาน (รุ่น {gen})",
    rec_none_badge: "ยังไม่ได้ตั้งค่า",
    bak_codes_label: "รหัสสำรอง 2FA (10 รหัส)",
    bak_requires_2fa: "เปิดใช้ 2FA ในหน้าเว็บตั้งค่าก่อนสร้างรหัสสำรอง",
    gen_bak_codes: "สร้างรหัสสำรอง 10 รหัส",
    regen_bak_codes: "สร้างรหัสสำรองใหม่ 10 รหัส",
    bak_active_badge: "เหลือ {count}/10",
    bak_none_badge: "ยังไม่มี",
    activate: "เปิดใช้งาน",
    cancel: "ยกเลิก",
    confirm: "ยืนยัน",
    rec_heading: "กู้คืนบัญชีด้วย Recovery Key",
    rec_verify_btn: "ตรวจสอบคีย์และถอดรหัสคลัง",
    rec_complete_btn: "เข้ารหัสใหม่และกู้คืนบัญชี",
    rec_decrypted_summary: "ถอดรหัสคลังสำเร็จ ({count} รายการ) ตั้งรหัสผ่านใหม่และบันทึก Recovery Key ชุดใหม่ด้านล่าง",
    rec_success: "กู้คืนบัญชีและปลดล็อกคลังเรียบร้อยแล้ว!",
    suggested_site: "แนะนำสำหรับเว็บไซต์นี้",
    cat_all: "ทั้งหมด",
    cat_login: "เข้าสู่ระบบ",
    cat_passkey: "พาสคีย์",
    cat_totp: "2FA TOTP",
    cat_card: "บัตร",
    cat_note: "บันทึก",
    cat_fav: "ติดดาว",
    site_not_approved: "รายการนี้ไม่ได้รับอนุญาตสำหรับเว็บไซต์ที่กำลังเปิดอยู่",
    reused_title: "รหัสผ่านซ้ำกับบัญชีอื่น",
    passkey_title: "ใช้พาสคีย์",
    fill_title: "กรอกข้อมูลลงในหน้าเว็บ",
    copy_note_title: "คัดลอกบันทึก",
    copy_pw_title: "คัดลอกรหัสผ่าน",
    edit_item_title: "แก้ไขรายการ",
    no_value_copy: "ไม่มี{label}ให้คัดลอก",
    copied_label: "คัดลอก{label}แล้ว!",
    autofill_failed: "กรอกข้อมูลอัตโนมัติไม่สำเร็จ",
    autofilled_creds: "กรอกข้อมูลเข้าสู่ระบบเรียบร้อยแล้ว!",
    autofill_requires_bg: "การกรอกอัตโนมัติต้องใช้งานผ่านส่วนขยาย Chrome",
    field_pw_label: "รหัสผ่าน",
    field_note_label: "บันทึก",
    field_2fa_label: "รหัส 2FA",
    field_bak_label: "รหัสสำรอง",
    field_username_label: "ชื่อผู้ใช้",
    field_recovery_key_label: "กุญแจกู้คืน",
    field_gen_pw_label: "รหัสผ่านที่สุ่ม",
    err_session_expired: "เซสชันคลังหมดอายุ กรุณาปลดล็อกใหม่อีกครั้ง",
    autolock_opt_5: "5 นาที",
    autolock_opt_15: "15 นาที (ค่าเริ่มต้น)",
    autolock_opt_30: "30 นาที",
    autolock_opt_60: "60 นาที",
    autolock_opt_0: "เมื่อรีสตาร์ทเบราว์เซอร์ (ไม่หมดเวลา)",
    autolock_update_failed: "อัปเดตระยะเวลาล็อกอัตโนมัติไม่สำเร็จ",
    autolock_restart_toast: "ล็อกอัตโนมัติ: เมื่อรีสตาร์ทเบราว์เซอร์",
    autolock_set_toast: "ตั้งค่าล็อกอัตโนมัติเป็น {mins} นาที",
    invalid_server_url: "URL เซิร์ฟเวอร์ไม่ถูกต้อง",
    server_updated_toast: "อัปเดตเซิร์ฟเวอร์แล้ว: {url}",
    switched_cloud_toast: "สลับไปยังเซิร์ฟเวอร์คลาวด์ Render แล้ว",
    switched_local_toast: "สลับไปยังเซิร์ฟเวอร์ในเครื่อง (พอร์ต 8765) แล้ว",
    err_http_url_only: "สามารถเปิดได้เฉพาะลิงก์ http:// และ https:// เท่านั้น",
    err_invalid_url: "URL ไม่ถูกต้อง",
    gen_thai_pw_toast: "สุ่มรหัสผ่านช่วยจำภาษาไทยแล้ว!",
    sync_card_title: "ซิงค์ข้อมูลขึ้นคลาวด์อัตโนมัติ",
    sync_checking_sub: "กำลังตรวจสอบสถานะคลาวด์…",
    sync_checking_badge: "กำลังตรวจสอบ",
    sync_target_label: "ปลายทางคลาวด์:",
    sync_last_label: "ซิงค์ล่าสุด:",
    sync_auto_push_label: "ส่งขึ้นอัตโนมัติเมื่อบันทึก:",
    sync_auto_pull_label: "ดึงอัตโนมัติเมื่อเปิด:",
    sync_enabled_auto: "เปิดใช้งาน (อัตโนมัติ)",
    sync_push_btn: "ส่งข้อมูลขึ้นคลาวด์",
    sync_pull_btn: "ดึงข้อมูลจากคลาวด์",
    sync_pushing: "กำลังส่งขึ้นคลาวด์…",
    sync_pulling: "กำลังดึงข้อมูล…",
    sync_pushed_toast: "ส่งคลังข้อมูลขึ้นคลาวด์แล้ว!",
    sync_pushed_detail: "ส่งขึ้นคลาวด์สำเร็จ ({ts})",
    sync_push_failed: "ส่งขึ้นคลาวด์ไม่สำเร็จ: {err}",
    sync_pulled_toast: "ดึงข้อมูลแล้ว: อัปเดต {count} รายการ!",
    sync_pulled_detail: "ดึงข้อมูลสำเร็จ (อัปเดต {count} รายการ) ซิงค์ล่าสุด: {ts}",
    sync_pull_failed: "ดึงข้อมูลไม่สำเร็จ: {err}",
    sync_connected_badge: "เชื่อมต่อแล้ว ({provider})",
    sync_active_provider: "ผู้ให้บริการคลาวด์: {provider}",
    sync_just_now: "เมื่อสักครู่",
    sync_offline_badge: "ออฟไลน์ / ในเครื่อง",
    sync_provider_offline: "ผู้ให้บริการ: {provider} (ตั้งค่าในเว็บแอป)",
    sync_local_only: "ในเครื่องเท่านั้น",
    sync_local: "ในเครื่อง",
    sync_ready: "พร้อมใช้งาน",
    sync_local_enc: "เปิดใช้งานการเข้ารหัสในเครื่อง",
    sync_multi_cloud_badge: "เชื่อมต่อแล้ว (Multi-Cloud)",
    sync_multi_cloud_sub: "เชื่อมต่อ: Google Drive / GitHub / GitLab",
    vault_locked_toast: "ล็อกคลังแล้ว",
    err_pw_missing: "ไม่พบรหัสผ่านหลัก กรุณาปลดล็อกใหม่อีกครั้ง",
    err_enter_backup: "กรุณากรอกรหัสสำรอง 2FA ที่ยังไม่เคยใช้งาน",
    err_invalid_backup: "รหัสสำรองไม่ถูกต้อง",
    err_enter_totp: "กรุณากรอกรหัส 2FA 6 หลัก",
    err_invalid_totp: "รหัส 2FA ไม่ถูกต้อง",
    err_username_invalid: "ชื่อผู้ใช้ต้องยาว 3-32 ตัวอักษร (ตัวอักษร ตัวเลข _ - .)",
    err_enter_pw: "กรุณากรอกรหัสผ่านหลัก",
    err_enter_username: "กรุณากรอกชื่อผู้ใช้",
    err_create_failed: "สร้างบัญชีไม่สำเร็จ",
    err_username_taken: "ชื่อผู้ใช้ '{username}' ถูกใช้งานแล้ว หากเป็นบัญชีของคุณให้สลับไปหน้าปลดล็อก หากเป็นบัญชีรุ่นเก่าให้ใช้เมนูย้ายข้อมูลคลังแบบออฟไลน์ หรือเลือกชื่อผู้ใช้ใหม่",
    prompt_2fa_unlock: "เปิดใช้ 2FA อยู่: กรอกรหัส Authenticator 6 หลักแล้วกดปลดล็อก",
    err_legacy_upgrade: "บัญชีนี้ยังไม่ได้เปิดใช้การยืนยันตัวตนแบบ Zero-Knowledge กรุณาใช้เมนู ย้ายข้อมูลคลังรุ่นเก่าแบบออฟไลน์ บนหน้าเว็บแอป",
    migrate_legacy_link: "ย้ายข้อมูลคลังรุ่นเก่าแบบออฟไลน์",
    err_bad_creds: "ชื่อผู้ใช้หรือรหัสผ่านหลักไม่ถูกต้อง",
    err_bad_creds_legacy_hint: "ชื่อผู้ใช้หรือรหัสผ่านหลักไม่ถูกต้อง หากย้ายจากบัญชีรุ่นเก่าที่ไม่ใช่ Zero-Knowledge ให้ใช้เมนู ย้ายข้อมูลคลังรุ่นเก่าแบบออฟไลน์ ด้านล่าง",
    err_unsupported_zk_server: "เซิร์ฟเวอร์นี้ ({url}) ยังไม่รองรับระบบ Zero-Knowledge E2EE กรุณาอัปเดตเซิร์ฟเวอร์หรือสลับเซิร์ฟเวอร์ด้านล่าง",
    local_uninitialized_hint: "ยังไม่มีคลังข้อมูลในเครื่อง กดสร้างบัญชีเพื่อเริ่มต้นใช้งาน หรือสลับเซิร์ฟเวอร์",
    locked_server_prefix: "เซิร์ฟเวอร์:",
    locked_server_change: "เปลี่ยน",
    locked_server_hide: "ซ่อน",
    switch_server_btn: "สลับเซิร์ฟเวอร์",
    drawer_type: "หมวดหมู่ / ประเภท",
    type_login: "เข้าสู่ระบบ & รหัสผ่าน",
    type_passkey: "พาสคีย์ (FIDO2 / WebAuthn)",
    type_totp: "ตัวสร้างรหัส 2FA (TOTP)",
    type_note: "บันทึกความปลอดภัย",
    type_card: "บัตรชำระเงิน",
    drawer_title: "ชื่อรายการ *",
    drawer_user: "ชื่อผู้ใช้ / อีเมล",
    drawer_pass: "รหัสผ่าน",
    drawer_generate: "สุ่มรหัส",
    drawer_url: "URL เว็บไซต์",
    drawer_open: "เปิดลิงก์",
    drawer_totp: "คีย์ 2FA (TOTP Secret)",
    drawer_folder: "โฟลเดอร์",
    drawer_starred: "ติดดาว",
    drawer_notes: "บันทึกข้อความปลอดภัย",
    drawer_delete: "ลบ",
    settings_health_title: "ตรวจสอบความปลอดภัยของคลัง",
    metric_total: "รายการทั้งหมด",
    metric_2fa: "เปิดใช้ 2FA",
    metric_passkeys: "พาสคีย์",
    metric_weak: "รหัสอ่อน / ซ้ำ",
    settings_server_title: "การเชื่อมต่อเซิร์ฟเวอร์",
    settings_server_url: "URL เซิร์ฟเวอร์คลัง",
    settings_save: "บันทึก",
    preset_cloud: "คลาวด์ (Render)",
    preset_local: "ในเครื่อง (8765)",
    settings_autolock_title: "ความปลอดภัยและการล็อกอัตโนมัติ",
    settings_autolock_label: "ระยะเวลาล็อกอัตโนมัติ",
    rec_warn_settings: "บันทึก Recovery Key นี้ไว้ทันที ผู้ที่ถือคีย์นี้สามารถรีเซ็ตบัญชีของคุณได้",
    rec_verify_ph: "วางคีย์เพื่อยืนยัน (au1rk1_...)",
    rec_enrolled_toast: "บันทึก Recovery Key แล้ว",
    rec_rotated_toast: "เปลี่ยน Recovery Key แล้ว",
    rec_revoked_toast: "เพิกถอน Recovery Key แล้ว",
    bak_activated_toast: "เปิดใช้งานรหัสสำรองแล้ว",
    autolock_enabled_label: "เปิดใช้การล็อกอัตโนมัติ",
    autolock_opt_1: "1 นาที",
    autolock_opt_custom: "กำหนดเอง (1–1440 นาที)",
    autolock_custom_ph: "จำนวนนาที (1–1440)",
    autolock_custom_invalid: "กรุณาระบุเวลาระหว่าง 1 ถึง 1440 นาที",
    autolock_disabled_toast: "ปิดการล็อกอัตโนมัติแล้ว",
    autolock_enabled_toast: "เปิดการล็อกอัตโนมัติแล้ว",
    lock_mode_label: "โหมดการล็อก",
    lock_mode_master: "รหัสผ่านหลัก (Master Password)",
    lock_mode_pin: "รหัส PIN ด่วน",
    lock_mode_updated_toast: "อัปเดตโหมดการล็อกแล้ว",
    pin_setup_title: "ล็อกด้วยรหัส PIN ด่วน",
    pin_status_configured: "ตั้งค่าแล้ว",
    pin_status_not_set: "ยังไม่ได้ตั้งค่า",
    pin_setup_hint: "ตัวเลข 4–8 หลัก ใช้ปลดล็อกหลังจากเข้าสู่ระบบด้วยรหัสผ่านหลักในเซสชันนี้แล้ว",
    pin_new_ph: "PIN ใหม่ (ตัวเลข 4–8 หลัก)",
    pin_confirm_ph: "ยืนยัน PIN",
    pin_save_btn: "บันทึก PIN",
    pin_disable_btn: "ปิดใช้ PIN",
    pin_saving_btn: "กำลังบันทึก…",
    pin_invalid_format: "รหัส PIN ต้องเป็นตัวเลข 4 ถึง 8 หลัก",
    pin_mismatch: "รหัส PIN ทั้งสองช่องไม่ตรงกัน",
    pin_saved_toast: "บันทึกรหัส PIN แล้ว",
    pin_cleared_toast: "ปิดการใช้รหัส PIN แล้ว",
    pin_need_setup_hint: "ตั้งค่ารหัส PIN ด้านล่างเพื่อเปิดใช้การปลดล็อกด้วย PIN",
    pin_unlock_subtitle: "กรอกรหัส PIN 4–8 หลักเพื่อปลดล็อก",
    pin_unlock_ph: "กรอกรหัส PIN",
    pin_use_master_btn: "ใช้รหัสผ่านหลักแทน",
    pin_invalid_attempts: "รหัส PIN ไม่ถูกต้อง (เหลือโอกาสอีก {count} ครั้ง)",
    pin_invalid_err: "รหัส PIN ไม่ถูกต้อง",
    pin_locked_out_msg: "กรอกรหัส PIN ผิดเกินจำนวนที่กำหนด กรุณาปลดล็อกด้วยรหัสผ่านหลัก",
    pin_not_available_msg: "ไม่สามารถใช้ PIN ปลดล็อกในเซสชันนี้ได้ กรุณากรอกรหัสผ่านหลัก",
    settings_autofill_title: "การกรอกอัตโนมัติและการแสดงผล",
    setting_show_autofill_icon: "แสดงไอคอนลอยบนช่องกรอกเข้าสู่ระบบ",
    setting_show_autofill_dropdown: "แสดงรายการดรอปดาวน์กรอกอัตโนมัติ",
    setting_show_save_banner: "แสดงแถบแจ้งเตือนบันทึก/อัปเดตรหัสหลังเข้าสู่ระบบ",
    setting_show_inline_toast: "แสดงการแจ้งเตือนบนหน้าเว็บ",
    setting_enable_passkeys: "จับและจัดการ Passkeys (WebAuthn) เป็นค่าเริ่มต้น",
    settings_updated_toast: "อัปเดตการตั้งค่าแล้ว",
    settings_update_failed: "อัปเดตการตั้งค่าไม่สำเร็จ",
    pin_not_configured_toast: "กรุณาตั้งรหัส Quick PIN ก่อนเปิดใช้งานโหมดล็อกด้วย PIN",
    settings_quick_actions: "การดำเนินการด่วน",
    lock_vault_now_btn: "ล็อกคลังรหัสผ่านทันที",
    open_webapp_settings_btn: "เปิดเว็บแอปและการตั้งค่า",
    settings_security_footer: "การเข้ารหัสฝั่งไคลเอนต์แบบ Zero-Knowledge AES-256-GCM + PBKDF2",
    never_save_title: "เว็บไซต์ที่ละเว้น (ไม่บันทึกรหัส)",
    never_save_clear_all: "ล้างทั้งหมด",
    never_save_empty: "ไม่มีเว็บไซต์ที่ถูกละเว้น",
    never_save_remove: "ลบ",
    never_save_removed_toast: "ลบเว็บไซต์ที่ละเว้นแล้ว",
    never_save_cleared_toast: "ล้างรายการเว็บไซต์ที่ละเว้นทั้งหมดแล้ว"
  }
};

function extT(key, vars = {}) {
  const dict = EXT_I18N[currentPopupLang] || EXT_I18N.en;
  let s = dict[key] || EXT_I18N.en[key] || key;
  for (const [k, v] of Object.entries(vars)) {
    s = s.replaceAll(`{${k}}`, String(v));
  }
  return s;
}

function applyPopupI18n() {
  if (document.documentElement) document.documentElement.lang = currentPopupLang;
  const setTxt = (id, key) => { const el = document.getElementById(id); if (el) el.textContent = extT(key); };
  const langBtn = document.getElementById("btnPopupLangToggle");
  if (langBtn) langBtn.textContent = currentPopupLang.toUpperCase();
  const lockedLangBtn = document.getElementById("btnLockedLangToggle");
  if (lockedLangBtn) lockedLangBtn.textContent = currentPopupLang === "th" ? "EN / ไทย" : "TH / EN";
  const langSel = document.getElementById("settingLangSelect");
  if (langSel) langSel.value = currentPopupLang;
  const searchEl = document.getElementById("searchInput");
  if (searchEl) searchEl.placeholder = extT("search_ph");

  const tabMap = { vault: "vault_tab", gen: "gen_tab", sync: "sync_tab", settings: "health_tab" };
  document.querySelectorAll(".tab-btn").forEach(btn => {
    const k = tabMap[btn.dataset.tab];
    const sp = btn.querySelector("span");
    if (k && sp) sp.textContent = extT(k);
  });

  setTxt("popupSignupPolicyTitle", "signup_policy_title");
  setTxt("popupSignupPolicyBody", "signup_policy_body");
  setTxt("popupRegWithRecoveryLabel", "setup_rec_signup");
  setTxt("popupRegRecoveryWarn", "rec_warn_short");
  setTxt("popupRegRecoverySavedText", "rec_saved_confirm");
  setTxt("btnPopupForgotRecovery", "forgot_pw_recovery");
  setTxt("btnTogglePopup2faMode", popupUseBackup2fa ? "use_totp_code" : "use_backup_code");
  setTxt("btnCancel2fa", "cancel_2fa");
  setTxt("btnCancelPopupRecovery", "back_signin");
  setTxt("popupRecHeading", "rec_heading");
  setTxt("btnPopupRecVerify", "rec_verify_btn");
  setTxt("btnPopupRecComplete", "rec_complete_btn");
  setTxt("popupRecSectionTitle", "rec_section_title");
  setTxt("popupSettingsRecTitle", "rec_key_label");
  setTxt("btnPopupEnrollRec", "enroll_key");
  setTxt("btnPopupRotateRec", "rotate");
  setTxt("btnPopupRevokeRec", "revoke");
  setTxt("popupSettingsBakTitle", "bak_codes_label");
  setTxt("popupSettingsBak2faHint", "bak_requires_2fa");
  setTxt("btnActivatePopupBakStage", "activate");
  setTxt("btnCancelPopupBakStage", "cancel");
  setTxt("btnConfirmPopupSettingsRec", "confirm");
  setTxt("btnCancelPopupSettingsRec", "cancel");

  const newItemSpan = document.querySelector("#btnNewItem span");
  if (newItemSpan) newItemSpan.textContent = extT("new_item");
  const drawerTopSave = document.getElementById("btnDrawerSaveTop");
  if (drawerTopSave && !isSaving) drawerTopSave.textContent = extT("save");

  setTxt("matchedSiteTitle", "suggested_site");
  const catMap = { all: "cat_all", login: "cat_login", passkey: "cat_passkey", totp: "cat_totp", card: "cat_card", note: "cat_note" };
  document.querySelectorAll("#categoryPills .pill-btn").forEach(btn => {
    const cat = btn.dataset.category;
    if (catMap[cat]) {
      btn.textContent = extT(catMap[cat]);
    } else if (cat === "fav") {
      btn.innerHTML = `<svg width="11" height="11" viewBox="0 0 24 24" fill="#eab308" stroke="#eab308" style="vertical-align:-1px; margin-right:4px;"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>${escapeHtml(extT("cat_fav"))}`;
    }
  });

  setTxt("syncCardTitle", "sync_card_title");
  setTxt("syncMetaTargetLabel", "sync_target_label");
  setTxt("syncMetaLastLabel", "sync_last_label");
  setTxt("syncMetaPushLabel", "sync_auto_push_label");
  setTxt("syncMetaPullLabel", "sync_auto_pull_label");
  setTxt("syncAutoPushVal", "sync_enabled_auto");
  setTxt("syncAutoPullVal", "sync_enabled_auto");
  const syncPushSpan = document.querySelector("#btnSyncPush span");
  if (syncPushSpan) syncPushSpan.textContent = extT("sync_push_btn");
  const syncPullSpan = document.querySelector("#btnSyncPull span");
  if (syncPullSpan) syncPullSpan.textContent = extT("sync_pull_btn");

  setTxt("settingsHealthTitle", "settings_health_title");
  setTxt("metricTotalLabel", "metric_total");
  setTxt("metricTotpLabel", "metric_2fa");
  setTxt("metricPasskeysLabel", "metric_passkeys");
  setTxt("metricWeakLabel", "metric_weak");
  setTxt("settingsServerTitle", "settings_server_title");
  setTxt("settingsServerUrlLabel", "settings_server_url");
  setTxt("btnSaveServerUrl", "settings_save");
  setTxt("btnPresetCloud", "preset_cloud");
  setTxt("btnPresetLocal", "preset_local");
  setTxt("btnLockedPresetCloud", "preset_cloud");
  setTxt("btnLockedPresetLocal", "preset_local");
  setTxt("btnLockedSaveServerUrl", "settings_save");
  setTxt("lockedServerPrefix", "locked_server_prefix");
  setTxt("btnBootSwitchServer", "switch_server_btn");
  setTxt("linkLegacyUpgrade", "migrate_legacy_link");
  setTxt("linkLockedMigrateLegacy", "migrate_legacy_link");
  const switchBox = document.getElementById("lockedServerSwitchBox");
  const isSwitchOpen = Boolean(switchBox && switchBox.style.display === "block");
  setTxt("btnToggleLockedServerSwitch", isSwitchOpen ? "locked_server_hide" : "locked_server_change");
  setTxt("settingsAutoLockTitle", "settings_autolock_title");
  setTxt("settingAutoLockEnabledLabel", "autolock_enabled_label");
  setTxt("settingsAutoLockLabel", "settings_autolock_label");
  const autoLockSel = document.getElementById("settingAutoLockMins");
  if (autoLockSel) {
    const autoLockOptMap = {
      "1": "autolock_opt_1",
      "5": "autolock_opt_5",
      "15": "autolock_opt_15",
      "30": "autolock_opt_30",
      "60": "autolock_opt_60",
      "custom": "autolock_opt_custom",
      "0": "autolock_opt_0"
    };
    Array.from(autoLockSel.options || []).forEach(opt => {
      if (autoLockOptMap[opt.value]) opt.textContent = extT(autoLockOptMap[opt.value]);
    });
  }
  const customAutoLockInp = document.getElementById("settingAutoLockCustomMins");
  if (customAutoLockInp) customAutoLockInp.placeholder = extT("autolock_custom_ph");
  setTxt("btnSaveCustomAutoLock", "settings_save");

  setTxt("settingLockModeLabel", "lock_mode_label");
  const lockModeSel = document.getElementById("settingLockMode");
  if (lockModeSel) {
    const lockModeOptMap = { master: "lock_mode_master", pin: "lock_mode_pin" };
    Array.from(lockModeSel.options || []).forEach(opt => {
      if (lockModeOptMap[opt.value]) opt.textContent = extT(lockModeOptMap[opt.value]);
    });
  }

  setTxt("pinSetupTitle", "pin_setup_title");
  setTxt("pinSetupHint", "pin_setup_hint");
  const pinNewInp = document.getElementById("inputPinNew");
  if (pinNewInp) pinNewInp.placeholder = extT("pin_new_ph");
  const pinConfirmInp = document.getElementById("inputPinConfirm");
  if (pinConfirmInp) pinConfirmInp.placeholder = extT("pin_confirm_ph");
  if (!pinActionInFlight) setTxt("btnSavePin", "pin_save_btn");
  setTxt("btnClearPin", "pin_disable_btn");
  if (typeof syncPinStatusBadgeUI === "function") syncPinStatusBadgeUI();

  setTxt("settingsAutofillTitle", "settings_autofill_title");
  setTxt("settingShowAutofillIconLabel", "setting_show_autofill_icon");
  setTxt("settingShowAutofillDropdownLabel", "setting_show_autofill_dropdown");
  setTxt("settingShowSaveBannerLabel", "setting_show_save_banner");
  setTxt("settingShowInlineToastLabel", "setting_show_inline_toast");
  setTxt("settingEnablePasskeysLabel", "setting_enable_passkeys");
  setTxt("neverSaveOriginsTitle", "never_save_title");
  setTxt("btnClearNeverSaveOrigins", "never_save_clear_all");
  setTxt("settingsQuickActionsTitle", "settings_quick_actions");
  setTxt("btnLockVaultNowText", "lock_vault_now_btn");
  setTxt("linkOpenAppSettingsText", "open_webapp_settings_btn");
  setTxt("settingsSecurityFooterText", "settings_security_footer");
  if (!popupVaultLocked && typeof renderNeverSaveOriginsList === "function") renderNeverSaveOriginsList();

  const pinUnlockInp = document.getElementById("pinUnlockInput");
  if (pinUnlockInp) pinUnlockInp.placeholder = extT("pin_unlock_ph");
  if (!pinUnlockInFlight) setTxt("btnUnlockWithPin", "unlock_btn");
  setTxt("btnSwitchToMasterPassword", "pin_use_master_btn");
  setTxt("popupSettingsRecWarn", "rec_warn_settings");
  setTxt("popupSettingsRecSavedText", "rec_saved_confirm");
  setTxt("btnCopyPopupSettingsRec", "copy");
  setTxt("btnCopyPopupRegRecKey", "copy");
  setTxt("btnCopyPopupRecNewKey", "copy");
  setTxt("btnGenCopy", "copy");
  const recVerifyEl = document.getElementById("popupSettingsRecVerifyInput");
  if (recVerifyEl) recVerifyEl.placeholder = extT("rec_verify_ph");

  const editItemIdEl = document.getElementById("editItemId");
  setTxt("drawerTitle", editItemIdEl && editItemIdEl.value ? "edit_vault_item" : "new_vault_item");
  setTxt("editTypeLabel", "drawer_type");
  const editTypeSel = document.getElementById("editType");
  if (editTypeSel) {
    const typeOptMap = { login: "type_login", passkey: "type_passkey", totp: "type_totp", note: "type_note", card: "type_card" };
    Array.from(editTypeSel.options || []).forEach(opt => {
      if (typeOptMap[opt.value]) opt.textContent = extT(typeOptMap[opt.value]);
    });
  }
  setTxt("editTitleLabel", "drawer_title");
  setTxt("editUserLabel", "drawer_user");
  setTxt("btnCopyEditUser", "copy");
  setTxt("editPassLabel", "drawer_pass");
  setTxt("btnGenInlinePass", "drawer_generate");
  setTxt("btnCopyEditPass", "copy");
  setTxt("editUrlLabel", "drawer_url");
  setTxt("btnOpenEditUrl", "drawer_open");
  setTxt("editTotpLabel", "drawer_totp");
  setTxt("btnCopyEditTotp", "copy_otp");
  setTxt("btnToggleEditTotpEye", typeof isTotpSecretVisible !== "undefined" && isTotpSecretVisible ? "mask" : "reveal");
  setTxt("btnToggleDrawerTotpCode", typeof isDrawerTotpCodeVisible !== "undefined" && isDrawerTotpCodeVisible ? "mask" : "reveal");
  setTxt("editFolderLabel", "drawer_folder");
  setTxt("editStarredText", "drawer_starred");
  setTxt("editNotesLabel", "drawer_notes");
  const drawerSaveSpan = document.querySelector("#btnDrawerSave span");
  if (drawerSaveSpan && !isSaving) drawerSaveSpan.textContent = extT("save_sync");
  const drawerDelSpan = document.querySelector("#btnDrawerDelete span");
  if (drawerDelSpan) drawerDelSpan.textContent = extT("drawer_delete");

  const badge = document.getElementById("vaultStatusBadge");
  if (badge) badge.textContent = popupVaultLocked ? extT("locked") : extT("unlocked");

  const btnUnlock = document.getElementById("btnPopupUnlock");
  const btnToggle = document.getElementById("btnToggleAuthMode");
  if (btnUnlock && !popupAuthInFlight) {
    btnUnlock.textContent = authMode === "register" ? extT("create_btn") : extT("unlock_btn");
  }
  if (btnToggle) {
    btnToggle.textContent = authMode === "register" ? extT("back_to_unlock") : extT("create_btn");
  }
  const subTitle = document.getElementById("unlockSubtitle");
  if (subTitle) {
    if (authMode === "register") subTitle.textContent = extT("unlock_sub_register");
    else if (typeof isPinUnlockVisible === "function" && isPinUnlockVisible()) subTitle.textContent = extT("pin_unlock_subtitle");
    else if (isLocalVaultUninitialized) subTitle.textContent = extT("local_uninitialized_hint");
    else if (isSingleUserServer) subTitle.textContent = extT("unlock_sub_single");
    else {
      const hasRemembered = Boolean(document.getElementById("displayUsername")?.textContent?.trim());
      subTitle.textContent = extT(hasRemembered ? "unlock_sub_remembered" : "unlock_sub_multi");
    }
  }

  if (typeof renderPopupRecoveryBadges === "function") renderPopupRecoveryBadges();
}

function setPopupLanguage(lang) {
  currentPopupLang = lang === "th" ? "th" : "en";
  if (typeof localStorage !== "undefined") {
    try { localStorage.setItem("au1_ext_lang", currentPopupLang); } catch (_) {}
  }
  if (window.chrome?.storage?.local) {
    chrome.storage.local.set({ extLang: currentPopupLang });
  }
  applyPopupI18n();
  if (!popupVaultLocked && typeof renderAllItems === "function") {
    renderAllItems(document.getElementById("searchInput")?.value || "");
  }
  if (!popupVaultLocked && typeof loadSyncStatus === "function") {
    loadSyncStatus(false);
  }
}

function initPopupLanguage() {
  let saved = "";
  if (typeof localStorage !== "undefined") {
    try { saved = localStorage.getItem("au1_ext_lang") || ""; } catch (_) {}
  }
  if (saved === "th" || saved === "en") {
    currentPopupLang = saved;
  } else if (typeof navigator !== "undefined" && typeof navigator.language === "string" && navigator.language.toLowerCase().startsWith("th")) {
    currentPopupLang = "th";
  } else {
    currentPopupLang = "en";
  }
  applyPopupI18n();
  if (window.chrome?.storage?.local) {
    chrome.storage.local.get("extLang", (data) => {
      if (data && (data.extLang === "th" || data.extLang === "en") && data.extLang !== currentPopupLang) {
        currentPopupLang = data.extLang;
        applyPopupI18n();
        if (!popupVaultLocked && typeof renderAllItems === "function") {
          renderAllItems(document.getElementById("searchInput")?.value || "");
        }
      }
    });
  }
}

// Thai Mnemonic Pattern Constants
const THAI_DAYS = ["อา", "จ", "อ", "พ", "พฤ", "ศ", "ส"];
const THAI_DAY_FULL = ["วันอาทิตย์", "วันจันทร์", "วันอังคาร", "วันพุธ", "วันพฤหัสบดี", "วันศุกร์", "วันเสาร์"];
const THAI_MONTHS = ["มค", "กพ", "มีค", "เมย", "พค", "มิย", "กค", "สค", "กย", "ตค", "พย", "ธค"];
const THAI_MONTH_FULL = ["มกราคม", "กุมภาพันธ์", "มีนาคม", "เมษายน", "พฤษภาคม", "มิถุนายน", "กรกฎาคม", "สิงหาคม", "กันยายน", "ตุลาคม", "พฤศจิกายน", "ธันวาคม"];
const THAI_COLORS = ["แดง", "เหลือง", "ชมพู", "เขียว", "ส้ม", "ฟ้า", "ม่วง"];

// Cryptographically Secure Random Helpers (Unbiased rejection sampling & Fisher-Yates)
function cryptoRandInt(maxExclusive) {
  if (!Number.isInteger(maxExclusive) || maxExclusive <= 0 || maxExclusive > 0x100000000) {
    throw new RangeError("maxExclusive must be an integer between 1 and 2^32");
  }
  const maxUint32 = 0x100000000;
  const limit = maxUint32 - (maxUint32 % maxExclusive);
  const buf = new Uint32Array(1);
  let val;
  do {
    crypto.getRandomValues(buf);
    val = buf[0];
  } while (val >= limit);
  return val % maxExclusive;
}

function cryptoShuffleArray(arr) {
  for (let i = arr.length - 1; i > 0; i--) {
    const j = cryptoRandInt(i + 1);
    const tmp = arr[i];
    arr[i] = arr[j];
    arr[j] = tmp;
  }
  return arr;
}

function generateItemId() {
  const bytes = new Uint8Array(6);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
  return `item_${Date.now()}_${hex}`;
}

// 1. Generate Thai Mnemonic Code: ศ20พย69ฟ้า13 (with optional randomization on regeneration)
function generateThaiMnemonicCode(addSuffix = false, randomize = false) {
  const now = new Date();
  let dayOfWeek = now.getDay();
  let dateStr = String(now.getDate()).padStart(2, "0");
  let monthIndex = now.getMonth();
  let yearBE = String(now.getFullYear() + 543).slice(-2);
  let hourStr = String(now.getHours()).padStart(2, "0");

  if (randomize) {
    dayOfWeek = cryptoRandInt(7);
    const randDay = 1 + cryptoRandInt(28);
    dateStr = String(randDay).padStart(2, "0");
    monthIndex = cryptoRandInt(12);
    const randHour = cryptoRandInt(24);
    hourStr = String(randHour).padStart(2, "0");
  }

  const dayAbbr = THAI_DAYS[dayOfWeek];
  const monthAbbr = THAI_MONTHS[monthIndex];
  const colorStr = THAI_COLORS[dayOfWeek];

  let code = `${dayAbbr}${dateStr}${monthAbbr}${yearBE}${colorStr}${hourStr}`;
  if (addSuffix) code += "#";
  const breakdown = [
    { lbl: "วัน", val: `${dayAbbr} (${THAI_DAY_FULL[dayOfWeek]})` },
    { lbl: "วันที่", val: dateStr },
    { lbl: "เดือน", val: `${monthAbbr} (${THAI_MONTH_FULL[monthIndex]})` },
    { lbl: "ปี พ.ศ.", val: `${yearBE} (25${yearBE})` },
    { lbl: "สีประจำวัน", val: colorStr },
    { lbl: "เวลา/ชม.", val: `${hourStr}:00` }
  ];
  return { code, breakdown };
}

// 2. Generate Standard Random Password
function generateStandardPassword(length = 18, useUpper = true, useLower = true, useNums = true, useSyms = true) {
  let pool = "";
  const lower = "abcdefghijklmnopqrstuvwxyz";
  const upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  const numbers = "0123456789";
  const symbols = "!@#$%^&*()_+-=[]{}|;:,.<>?";

  if (useLower) pool += lower;
  if (useUpper) pool += upper;
  if (useNums) pool += numbers;
  if (useSyms) pool += symbols;
  if (!pool) pool = lower + numbers;

  const chars = [];
  if (useLower) chars.push(lower[cryptoRandInt(lower.length)]);
  if (useUpper) chars.push(upper[cryptoRandInt(upper.length)]);
  if (useNums) chars.push(numbers[cryptoRandInt(numbers.length)]);
  if (useSyms) chars.push(symbols[cryptoRandInt(symbols.length)]);

  while (chars.length < length) {
    chars.push(pool[cryptoRandInt(pool.length)]);
  }
  return cryptoShuffleArray(chars).join("");
}

// 3. Generate PIN Code
function generatePin(length = 6) {
  let pin = "";
  for (let i = 0; i < length; i++) {
    pin += String(cryptoRandInt(10));
  }
  return pin;
}

// 4. TOTP Computation
const B32_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function getTotpSecondsLeft(nowMs = Date.now()) {
  const epoch = Math.floor(nowMs / 1000);
  return 30 - (epoch % 30);
}

function parseBase32Secret(secret) {
  if (!secret) return null;
  const clean = String(secret).toUpperCase().replace(/[^A-Z2-7]/g, "");
  if (!clean) return null;
  let bits = "";
  for (let i = 0; i < clean.length; i++) {
    const val = B32_CHARS.indexOf(clean.charAt(i));
    if (val === -1) return null;
    bits += val.toString(2).padStart(5, "0");
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    bytes.push(parseInt(bits.substring(i, i + 8), 2));
  }
  if (bytes.length === 0) return null;
  return { clean, keyBytes: new Uint8Array(bytes) };
}

async function getTotp(secret) {
  try {
    const parsed = parseBase32Secret(secret);
    if (!parsed) return null;
    const nowMs = Date.now();
    const timeStep = Math.floor(nowMs / 30000);
    const secondsLeft = getTotpSecondsLeft(nowMs);
    const cacheKey = `${parsed.clean}:${timeStep}`;

    const cachedOtp = totpCodeCache.get(cacheKey);
    if (cachedOtp) {
      return { otp: cachedOtp, secondsLeft };
    }

    const timeBuf = new ArrayBuffer(8);
    const timeView = new DataView(timeBuf);
    timeView.setUint32(4, timeStep, false);

    const cryptoKey = await crypto.subtle.importKey(
      "raw",
      parsed.keyBytes,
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

    if (totpCodeCache.size > 128) {
      const suffix = `:${timeStep}`;
      for (const k of totpCodeCache.keys()) {
        if (!k.endsWith(suffix)) totpCodeCache.delete(k);
      }
      if (totpCodeCache.size > 256) totpCodeCache.clear();
    }
    totpCodeCache.set(cacheKey, otp);
    return { otp, secondsLeft };
  } catch (e) {
    return null;
  }
}

// Strict domain matching helpers
function extractDomainHostname(urlStr) {
  try {
    if (!urlStr) return "";
    let formatted = String(urlStr).trim();
    if (!formatted) return "";
    const isHostPort = /^[a-zA-Z0-9.-]+:\d+(\/|$)/.test(formatted);
    if (!isHostPort && /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(formatted)) {
      if (!/^https?:\/\//i.test(formatted)) return "";
    } else {
      formatted = "https://" + formatted;
    }
    const parsed = new URL(formatted);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "";
    return parsed.hostname.toLowerCase();
  } catch (e) {
    return "";
  }
}

function domainMatches(itemUrl, targetHost) {
  const itemHost = extractDomainHostname(itemUrl);
  if (!itemHost || !targetHost) return false;
  return itemHost === targetHost;
}

function itemMatchesHost(item, targetHost) {
  if (!item || !targetHost) return false;
  if (domainMatches(item.url, targetHost)) return true;
  if (Array.isArray(item.urls) && item.urls.some(url => domainMatches(url, targetHost))) return true;
  return Boolean(typeof item.rpId === "string" && item.rpId.toLowerCase() === targetHost);
}

// Toast helper
function showToast(text, isError = false) {
  const t = document.getElementById("toast");
  if (!t) return;
  if (toastTimer) clearTimeout(toastTimer);
  t.textContent = text;
  t.classList.toggle("toast-error", !!isError);
  t.classList.add("show");
  toastTimer = setTimeout(() => {
    t.classList.remove("show");
    toastTimer = null;
  }, 1800);
}

// Copy helper
function copyToClipboard(val, label) {
  if (!val) {
    showToast(extT("no_value_copy", { label }));
    return;
  }
  navigator.clipboard.writeText(val).then(() => {
    showToast(extT("copied_label", { label }));
  });
}

// Autofill helper
function autofillCredentials(itemId) {
  if (window.chrome?.runtime?.sendMessage) {
    const msg = { action: "autofill", itemId, lang: currentPopupLang };
    if (Number.isInteger(targetAutofillTabId) && targetAutofillTabId > 0) {
      msg.targetTabId = targetAutofillTabId;
    }
    chrome.runtime.sendMessage(msg, (res) => {
      const runtimeErr = chrome.runtime.lastError;
      if (runtimeErr || !res?.success) {
        showToast(res?.error || runtimeErr?.message || extT("autofill_failed"), true);
        return;
      }
      showToast(extT("autofilled_creds"));
    });
  } else {
    showToast(extT("autofill_requires_bg"), true);
  }
}

function escapeHtml(str) {
  return String(str || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

// TAB NAVIGATION
function switchTab(tabName) {
  if (document.body.classList.contains("vault-locked")) return;
  document.querySelectorAll(".tab-btn").forEach(btn => {
    btn.classList.toggle("active", btn.dataset.tab === tabName);
  });

  const tabVault = document.getElementById("tabVault");
  const tabGen = document.getElementById("tabGen");
  const tabSync = document.getElementById("tabSync");
  const tabSettings = document.getElementById("tabSettings");
  const drawer = document.getElementById("itemEditDrawer");

  if (drawer) drawer.style.display = "none";

  tabVault.style.display = tabName === "vault" ? "flex" : "none";
  tabGen.style.display = tabName === "gen" ? "flex" : "none";
  tabSync.style.display = tabName === "sync" ? "flex" : "none";
  tabSettings.style.display = tabName === "settings" ? "flex" : "none";

  if (tabName === "vault") {
    if (revealedTotpIds.size > 0) updateAllTotpTimers();
  } else if (tabName === "gen") {
    refreshGenOutput();
  } else if (tabName === "sync") {
    loadSyncStatus();
  } else if (tabName === "settings") {
    updateHealthMetrics();
    if (typeof loadExtSettings === "function") loadExtSettings();
    else loadAutoLockSetting();
    if (typeof loadNeverSaveOrigins === "function") loadNeverSaveOrigins();
    if (typeof loadExtensionRecoverySettings === "function") loadExtensionRecoverySettings();
  }
}

// In-place live TOTP timer updater (skips hidden tab & masked cards; cached per 30s window)
async function updateAllTotpTimers() {
  if (popupVaultLocked || document.body.classList.contains("vault-locked")) return;
  const tabVault = document.getElementById("tabVault");
  if (!tabVault || tabVault.style.display === "none") return;
  if (revealedTotpIds.size === 0) return;

  syncItemsIndexIfNeeded();
  const cards = document.querySelectorAll(".item-card[data-id]");
  for (const card of cards) {
    const id = card.dataset.id;
    if (!revealedTotpIds.has(id)) continue;
    const it = itemsById.get(id);
    if (!it || !it.totp) continue;
    const td = await getTotp(it.totp);
    if (!td) continue;
    const codeEl = card.querySelector(".totp-code");
    const timerEl = card.querySelector(".totp-timer");
    if (codeEl) {
      codeEl.textContent = `${td.otp.slice(0, 3)} ${td.otp.slice(3)}`;
    }
    if (timerEl) timerEl.textContent = `${td.secondsLeft}s`;
  }
}

// CREATE / RENDER ITEM CARDS
async function createItemCard(it, isSuggested = false, reusedSet = null) {
  const card = document.createElement("div");
  card.className = `item-card ${isSuggested ? "suggested" : ""}`;
  card.dataset.id = it.id || "";

  let totpHtml = "";
  if (it.totp) {
    const isRevealed = revealedTotpIds.has(it.id);
    let dispCode = "••• •••";
    let secondsLeft = null;
    if (isRevealed) {
      const totpData = await getTotp(it.totp);
      if (totpData) {
        dispCode = `${totpData.otp.slice(0, 3)} ${totpData.otp.slice(3)}`;
        secondsLeft = totpData.secondsLeft;
      }
    } else if (parseBase32Secret(it.totp)) {
      secondsLeft = getTotpSecondsLeft();
    }
    if (secondsLeft !== null) {
      totpHtml = `
        <div class="totp-row">
          <span class="totp-code">${dispCode}</span>
          <span class="totp-timer">${secondsLeft}s</span>
          <button type="button" class="btn-sm btn-toggle-totp" style="margin-left: auto;">${escapeHtml(extT(isRevealed ? "mask" : "reveal"))}</button>
          <button type="button" class="btn-sm btn-copy-totp">${escapeHtml(extT("copy_otp"))}</button>
        </div>
      `;
    }
  }

  let sub = it.username || it.user || it.rpId || "";
  if (it.type === "note") {
    sub = it.notes ? (it.notes.slice(0, 32) + (it.notes.length > 32 ? "…" : "")) : "Secure Note";
  } else if (it.type === "card") {
    sub = it.cardNumber ? ("•••• " + it.cardNumber.slice(-4)) : "Payment Card";
  } else if (!sub) {
    sub = "No username";
  }

  const favStar = it.favorite ? `<svg width="11" height="11" viewBox="0 0 24 24" fill="#eab308" stroke="#eab308" style="vertical-align:-1px; margin-right:4px;"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>` : "";

  // Category Icon SVG
  let iconSvg = `<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>`;
  if (it.type === "passkey") {
    iconSvg = `<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><circle cx="12" cy="11" r="3"/>`;
  } else if (it.type === "totp") {
    iconSvg = `<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>`;
  } else if (it.type === "card") {
    iconSvg = `<rect x="1" y="4" width="22" height="16" rx="2" ry="2"/><line x1="1" y1="10" x2="23" y2="10"/>`;
  } else if (it.type === "note") {
    iconSvg = `<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/>`;
  }

  const isReused = it.password && reusedSet && reusedSet.has(it.password);
  const reusedBadge = isReused ? `<span style="display:inline-flex; align-items:center; gap:2px; color:#f59e0b; font-size:10px; background:rgba(245,158,11,0.15); padding:1px 5px; border-radius:3px; margin-left:4px;" title="${escapeHtml(extT("reused_title"))}"><svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>${escapeHtml(extT("reused"))}</span>` : "";

  // Action buttons
  let actionButtonsHtml = "";
  if (it.type === "note") {
    actionButtonsHtml = `
      <button class="btn-sm btn-copy-note" title="${escapeHtml(extT("copy_note_title"))}">
        <span class="btn-text">${escapeHtml(extT("copy_note"))}</span>
      </button>
    `;
  } else if (it.type === "passkey") {
    actionButtonsHtml = `
      <button class="btn-sm btn-fill" title="${escapeHtml(extT("passkey_title"))}">
        <span class="btn-text">${escapeHtml(extT("passkey"))}</span>
      </button>
    `;
  } else {
    actionButtonsHtml = `
      <button class="btn-sm btn-fill" title="${escapeHtml(extT("fill_title"))}" aria-label="${escapeHtml(extT("fill"))}">
        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="20 6 9 17 4 12"/></svg>
        <span class="btn-text">${escapeHtml(extT("fill"))}</span>
      </button>
      <button class="btn-sm btn-copy-pass" title="${escapeHtml(extT("copy_pw_title"))}" aria-label="${escapeHtml(extT("copy_pw_title"))}">
        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
        <span class="btn-text">${escapeHtml(extT("copy"))}</span>
      </button>
    `;
  }

  card.innerHTML = `
    <div class="item-top-row">
      <div class="item-type-avatar">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">${iconSvg}</svg>
      </div>
      <div class="item-info">
        <div class="item-title">${favStar}${escapeHtml(it.title || "Untitled")}${reusedBadge}</div>
        <div class="item-sub">${escapeHtml(sub)}</div>
      </div>
      <div class="item-actions">
        ${actionButtonsHtml}
        <button class="btn-sm btn-edit-item" title="${escapeHtml(extT("edit_item_title"))}" aria-label="${escapeHtml(extT("edit_item_title"))}">
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/></svg>
        </button>
      </div>
    </div>
    ${totpHtml}
  `;

  card.addEventListener("click", () => {
    openItemEditor(it);
  });

  const btnFill = card.querySelector(".btn-fill");
  if (btnFill) {
    btnFill.addEventListener("click", (e) => {
      e.stopPropagation();
      if (!itemMatchesHost(it, currentHost)) {
        showToast(extT("site_not_approved"), true);
        return;
      }
      autofillCredentials(it.id);
    });
  }

  const btnCopyPass = card.querySelector(".btn-copy-pass");
  if (btnCopyPass) {
    btnCopyPass.addEventListener("click", (e) => {
      e.stopPropagation();
      copyToClipboard(it.password || "", extT("field_pw_label"));
    });
  }

  const btnCopyNote = card.querySelector(".btn-copy-note");
  if (btnCopyNote) {
    btnCopyNote.addEventListener("click", (e) => {
      e.stopPropagation();
      copyToClipboard(it.notes || "", extT("field_note_label"));
    });
  }

  const btnEdit = card.querySelector(".btn-edit-item");
  if (btnEdit) {
    btnEdit.addEventListener("click", (e) => {
      e.stopPropagation();
      openItemEditor(it);
    });
  }

  const totpRow = card.querySelector(".totp-row");
  if (totpRow) {
    totpRow.addEventListener("click", (e) => e.stopPropagation());
  }

  const btnToggleTotp = card.querySelector(".btn-toggle-totp");
  if (btnToggleTotp) {
    btnToggleTotp.addEventListener("click", async (e) => {
      e.stopPropagation();
      const willReveal = !revealedTotpIds.has(it.id);
      if (willReveal) {
        revealedTotpIds.add(it.id);
      } else {
        revealedTotpIds.delete(it.id);
      }
      const codeEl = card.querySelector(".totp-code");
      const timerEl = card.querySelector(".totp-timer");
      if (willReveal) {
        const td = await getTotp(it.totp);
        if (codeEl) {
          codeEl.textContent = td ? `${td.otp.slice(0, 3)} ${td.otp.slice(3)}` : "••• •••";
        }
        if (timerEl && td) timerEl.textContent = `${td.secondsLeft}s`;
      } else if (codeEl) {
        codeEl.textContent = "••• •••";
      }
      btnToggleTotp.textContent = extT(willReveal ? "mask" : "reveal");
    });
  }

  const btnCopyTotp = card.querySelector(".btn-copy-totp");
  if (btnCopyTotp) {
    btnCopyTotp.addEventListener("click", async (e) => {
      e.stopPropagation();
      const td = await getTotp(it.totp);
      if (td) copyToClipboard(td.otp, extT("field_2fa_label"));
    });
  }

  return card;
}

// RENDER ALL ITEMS
async function renderAllItems(query = "") {
  const seq = ++renderSeq;
  rebuildItemsIndex();

  const matchedContainer = document.getElementById("matchedList");
  const matchedSection = document.getElementById("matchedSection");
  const allContainer = document.getElementById("allItemsList");
  const allSectionTitle = document.getElementById("allSectionTitle");

  const q = query.toLowerCase().trim();

  // Filter valid non-trashed items
  let validItems = allItems.filter(it => !it.trashed && !it.archived);

  // Precompute password reuse set in one pass O(N)
  const passCounts = {};
  for (const it of validItems) {
    if (it.password) {
      passCounts[it.password] = (passCounts[it.password] || 0) + 1;
    }
  }
  const reusedSet = new Set(Object.keys(passCounts).filter(p => passCounts[p] > 1));

  // Filter by category pill
  if (activeCategory === "login") {
    validItems = validItems.filter(it => !it.type || it.type === "login");
  } else if (activeCategory === "passkey") {
    validItems = validItems.filter(it => it.type === "passkey");
  } else if (activeCategory === "totp") {
    validItems = validItems.filter(it => !!it.totp || it.type === "totp");
  } else if (activeCategory === "card") {
    validItems = validItems.filter(it => it.type === "card");
  } else if (activeCategory === "note") {
    validItems = validItems.filter(it => it.type === "note");
  } else if (activeCategory === "fav") {
    validItems = validItems.filter(it => !!it.favorite);
  }

  // Split into matched (for active site) and others
  const matchedItems = [];
  const otherItems = [];

  for (const it of validItems) {
    const isMatch = currentHost && itemMatchesHost(it, currentHost);

    if (isMatch) {
      matchedItems.push(it);
    } else {
      otherItems.push(it);
    }
  }

  // Filter by search query
  const filterFn = (it) => {
    if (!q) return true;
    const title = (it.title || "").toLowerCase();
    const user = (it.username || it.user || "").toLowerCase();
    const url = (it.url || "").toLowerCase();
    const notes = (it.notes || "").toLowerCase();
    const multiUrls = Array.isArray(it.urls) && it.urls.some(x => (x || "").toLowerCase().includes(q));
    const customFields = Array.isArray(it.customFields) && it.customFields.some(cf => (cf.label || "").toLowerCase().includes(q) || (cf.value || "").toLowerCase().includes(q));
    const attachments = Array.isArray(it.attachments) && it.attachments.some(att => (att.name || "").toLowerCase().includes(q));
    return title.includes(q) || user.includes(q) || url.includes(q) || multiUrls || customFields || attachments || notes.includes(q);
  };

  const finalMatched = matchedItems.filter(filterFn);
  const finalAll = otherItems.filter(filterFn);

  const matchedCards = [];
  for (const it of finalMatched) {
    if (seq !== renderSeq) return;
    matchedCards.push(await createItemCard(it, true, reusedSet));
  }

  const allCards = [];
  for (const it of finalAll) {
    if (seq !== renderSeq) return;
    allCards.push(await createItemCard(it, false, reusedSet));
  }

  if (seq !== renderSeq) return;

  matchedContainer.innerHTML = "";
  allContainer.innerHTML = "";

  // Render Matched Section
  if (matchedCards.length > 0) {
    matchedSection.style.display = "block";
    appendNodesWithFragment(matchedContainer, matchedCards);
  } else {
    matchedSection.style.display = "none";
  }

  // Render All Section
  if (allCards.length > 0) {
    allSectionTitle.textContent = matchedCards.length > 0 ? extT("other_vault_items") : extT("all_vault_items");
    appendNodesWithFragment(allContainer, allCards);
  } else if (matchedCards.length === 0) {
    const hasAnyActive = allItems.some(it => !it.trashed && !it.archived);
    const hasFilter = Boolean(q) || activeCategory !== "all";
    const emptyEl = document.createElement("div");
    emptyEl.style.textAlign = "center";
    emptyEl.style.color = "var(--muted)";
    emptyEl.style.padding = "24px 10px";
    emptyEl.style.fontSize = "12px";

    if (!hasAnyActive && !q && activeCategory === "all") {
      emptyEl.dataset.emptyState = "empty-vault";
      emptyEl.innerHTML = `<div style="font-weight:700;color:#fff;margin-bottom:4px;">${escapeHtml(extT("empty_vault_title"))}</div><div style="font-size:11px;margin-bottom:10px;">${escapeHtml(extT("empty_vault_body"))}</div>`;
      const addBtn = document.createElement("button");
      addBtn.type = "button";
      addBtn.className = "btn-sm btn-primary";
      addBtn.style.margin = "0 auto";
      addBtn.textContent = extT("empty_add_first");
      addBtn.addEventListener("click", () => openItemEditor(null));
      emptyEl.appendChild(addBtn);
    } else if (hasFilter) {
      emptyEl.dataset.emptyState = "no-results";
      emptyEl.innerHTML = `<div style="font-weight:700;color:#fff;margin-bottom:4px;">${escapeHtml(extT("empty_search_title"))}</div><div style="font-size:11px;margin-bottom:10px;">${escapeHtml(extT("empty_search_body"))}</div>`;
      const clrBtn = document.createElement("button");
      clrBtn.type = "button";
      clrBtn.className = "btn-sm btn-secondary";
      clrBtn.style.margin = "0 auto";
      clrBtn.textContent = extT("clear_filters");
      clrBtn.addEventListener("click", () => {
        const sInp = document.getElementById("searchInput");
        const clr = document.getElementById("btnClearSearch");
        if (sInp) sInp.value = "";
        if (clr) clr.style.display = "none";
        activeCategory = "all";
        renderAllItems("");
      });
      emptyEl.appendChild(clrBtn);
    } else {
      emptyEl.dataset.emptyState = "empty-bucket";
      emptyEl.textContent = extT("empty_bucket_title");
    }
    allContainer.appendChild(emptyEl);
  }
}

// ITEM EDITOR DRAWER (CREATE & EDIT)
function showDrawerError(msg) {
  const errEl = document.getElementById("drawerActionError");
  if (!errEl) return;
  if (!msg) {
    errEl.style.display = "none";
    errEl.textContent = "";
    return;
  }
  errEl.textContent = msg;
  errEl.style.display = "block";
}

function openItemEditor(item = null) {
  if (document.body.classList.contains("vault-locked")) return;
  const drawer = document.getElementById("itemEditDrawer");
  const drawerTitle = document.getElementById("drawerTitle");
  const btnDelete = document.getElementById("btnDrawerDelete");
  const btnOpenUrl = document.getElementById("btnOpenEditUrl");
  const previewTotp = document.getElementById("editTotpPreview");
  const totpInput = document.getElementById("editTotp");
  const totpEyeBtn = document.getElementById("btnToggleEditTotpEye");
  const totpCodeBtn = document.getElementById("btnToggleDrawerTotpCode");

  showDrawerError("");
  isPasswordVisible = false;
  isTotpSecretVisible = false;
  isDrawerTotpCodeVisible = false;
  document.getElementById("editPassword").type = "password";
  if (totpInput) totpInput.type = "password";
  if (totpEyeBtn) totpEyeBtn.textContent = extT("reveal");
  if (totpCodeBtn) totpCodeBtn.textContent = extT("reveal");

  if (!item) {
    // NEW ITEM
    drawerTitle.textContent = extT("new_vault_item");
    btnDelete.style.display = "none";
    document.getElementById("editItemId").value = "";
    document.getElementById("editType").value = "login";

    let defaultTitle = "";
    if (currentHost && currentHost !== "local / system page" && currentHost !== "desktop") {
      defaultTitle = currentHost.replace(/^www\./, "");
      defaultTitle = defaultTitle.charAt(0).toUpperCase() + defaultTitle.slice(1);
    }
    document.getElementById("editTitle").value = defaultTitle;
    document.getElementById("editUsername").value = "";
    document.getElementById("editPassword").value = generateStandardPassword(18);
    document.getElementById("editUrl").value = currentFullUrl || (currentHost ? `https://${currentHost}` : "");
    document.getElementById("editTotp").value = "";
    document.getElementById("editFolder").value = "";
    document.getElementById("editFavorite").checked = false;
    document.getElementById("editNotes").value = "";
    btnOpenUrl.style.display = document.getElementById("editUrl").value ? "block" : "none";
    previewTotp.style.display = "none";
  } else {
    // EDIT EXISTING ITEM
    drawerTitle.textContent = extT("edit_vault_item");
    btnDelete.style.display = "inline-flex";
    document.getElementById("editItemId").value = item.id || "";
    document.getElementById("editType").value = item.type || "login";
    document.getElementById("editTitle").value = item.title || "";
    document.getElementById("editUsername").value = item.username || item.user || "";
    document.getElementById("editPassword").value = item.password || "";
    document.getElementById("editUrl").value = item.url || "";
    document.getElementById("editTotp").value = item.totp || "";
    document.getElementById("editFolder").value = item.folder || "";
    document.getElementById("editFavorite").checked = !!item.favorite;
    document.getElementById("editNotes").value = item.notes || "";
    btnOpenUrl.style.display = item.url ? "block" : "none";
  }

  drawer.style.display = "flex";
  if (item) updateDrawerTotpPreview(item.totp);
  document.getElementById("editTitle").focus();
}

let deleteConfirmTimer = null;
function resetDeleteBtnState() {
  const btn = document.getElementById("btnDrawerDelete");
  if (btn) {
    delete btn.dataset.confirming;
    btn.disabled = false;
    btn.textContent = extT("delete_item");
    btn.style.background = "";
    btn.style.color = "";
    btn.style.borderColor = "";
  }
  if (deleteConfirmTimer) {
    clearTimeout(deleteConfirmTimer);
    deleteConfirmTimer = null;
  }
}

function closeItemEditor() {
  resetDeleteBtnState();
  showDrawerError("");
  isTotpSecretVisible = false;
  isDrawerTotpCodeVisible = false;
  document.getElementById("itemEditDrawer").style.display = "none";
}

// Live TOTP preview in drawer (masked by default until user clicks Reveal)
async function updateDrawerTotpPreview(secret) {
  const drawer = document.getElementById("itemEditDrawer");
  if (!drawer || !drawer.style.display || drawer.style.display === "none") {
    return;
  }
  const previewBox = document.getElementById("editTotpPreview");
  const codeEl = document.getElementById("editTotpCode");
  const timerEl = document.getElementById("editTotpTimer");
  const toggleBtn = document.getElementById("btnToggleDrawerTotpCode");

  if (!secret) {
    previewBox.style.display = "none";
    return;
  }

  if (!isDrawerTotpCodeVisible) {
    if (parseBase32Secret(secret)) {
      previewBox.style.display = "flex";
      codeEl.textContent = "••• •••";
      timerEl.textContent = `${getTotpSecondsLeft()}s`;
      if (toggleBtn) toggleBtn.textContent = extT("reveal");
    } else {
      previewBox.style.display = "none";
    }
    return;
  }

  const td = await getTotp(secret);
  if (td) {
    previewBox.style.display = "flex";
    codeEl.textContent = `${td.otp.slice(0, 3)} ${td.otp.slice(3)}`;
    timerEl.textContent = `${td.secondsLeft}s`;
    if (toggleBtn) toggleBtn.textContent = extT("mask");
  } else {
    previewBox.style.display = "none";
  }
}

// SAVE ITEM & AUTO-SYNC HANDLER
function handleSaveItem(e) {
  if (e) e.preventDefault();
  if (isSaving) return;
  showDrawerError("");

  const id = document.getElementById("editItemId").value;
  const title = document.getElementById("editTitle").value.trim();
  if (!title) {
    const msg = currentPopupLang === "th" ? "กรุณากรอกชื่อรายการ" : "Title is required";
    showDrawerError(msg);
    showToast(msg, true);
    return;
  }

  let urlVal = document.getElementById("editUrl").value.trim();
  if (urlVal && !urlVal.includes("://")) {
    urlVal = "https://" + urlVal;
  }

  syncItemsIndexIfNeeded();
  const existing = itemsById.get(id);
  const itemData = {
    ...(existing || {}),
    id: id || generateItemId(),
    title,
    type: document.getElementById("editType").value,
    username: document.getElementById("editUsername").value.trim(),
    password: document.getElementById("editPassword").value,
    url: urlVal,
    totp: document.getElementById("editTotp").value.trim(),
    folder: document.getElementById("editFolder").value.trim(),
    favorite: document.getElementById("editFavorite").checked,
    notes: document.getElementById("editNotes").value.trim(),
    updated_at: Math.floor(Date.now() / 1000)
  };

  const btnSave = document.getElementById("btnDrawerSave");
  const btnSaveTop = document.getElementById("btnDrawerSaveTop");
  btnSave.textContent = extT("saving");
  btnSave.disabled = true;
  if (btnSaveTop) { btnSaveTop.textContent = extT("saving"); btnSaveTop.disabled = true; }
  isSaving = true;

  const isPreview = isPreviewMode();

  const restoreSaveButtons = () => {
    btnSave.innerHTML = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/><polyline points="17 21 17 13 7 13 7 21"/><polyline points="7 3 7 8 15 8"/></svg> ${escapeHtml(extT("save_sync"))}`;
    btnSave.disabled = false;
    if (btnSaveTop) { btnSaveTop.textContent = extT("save"); btnSaveTop.disabled = false; }
    isSaving = false;
  };

  if (!isPreview) {
    chrome.runtime.sendMessage({ action: "saveItem", item: itemData }, (res) => {
      const runtimeErr = chrome.runtime.lastError;
      restoreSaveButtons();

      if (!runtimeErr && res && res.success) {
        showToast(extT("saved_synced"));
        closeItemEditor();
        loadVaultData();
      } else {
        const errMsg = extT("save_failed_retry", { err: runtimeErr?.message || res?.error || "Unknown" });
        showDrawerError(errMsg);
        showToast(errMsg, true);
      }
    });
  } else {
    // Standalone / Preview Mode
    const existingIdx = allItems.findIndex(it => it.id === itemData.id);
    if (existingIdx >= 0) {
      allItems[existingIdx] = itemData;
    } else {
      allItems.unshift(itemData);
    }
    rebuildItemsIndex();
    restoreSaveButtons();
    showToast(extT("saved_synced"));
    closeItemEditor();
    renderAllItems(document.getElementById("searchInput").value);
    updateHealthMetrics();
  }
}

// DELETE ITEM HANDLER (Safe 2-Step Inline Confirmation without window.confirm focus loss)
function handleDeleteItem() {
  if (isDeleting) return;
  const btn = document.getElementById("btnDrawerDelete");
  const id = document.getElementById("editItemId").value;
  if (!id) return;

  if (!btn.dataset.confirming) {
    btn.dataset.confirming = "true";
    btn.textContent = extT("confirm_delete_twice");
    btn.style.background = "rgba(239, 68, 68, 0.2)";
    btn.style.color = "#ef4444";
    btn.style.borderColor = "#ef4444";
    if (deleteConfirmTimer) clearTimeout(deleteConfirmTimer);
    deleteConfirmTimer = setTimeout(resetDeleteBtnState, 3500);
    return;
  }

  resetDeleteBtnState();
  showDrawerError("");

  const isPreview = isPreviewMode();

  if (!isPreview) {
    isDeleting = true;
    if (btn) { btn.disabled = true; btn.textContent = extT("deleting"); }
    chrome.runtime.sendMessage({ action: "deleteItem", id, permanent: false }, (res) => {
      const runtimeErr = chrome.runtime.lastError;
      isDeleting = false;
      resetDeleteBtnState();
      if (!runtimeErr && res && res.success) {
        showToast(extT("deleted_synced"));
        closeItemEditor();
        loadVaultData();
      } else {
        const msg = runtimeErr?.message || res?.error || "Unknown";
        showDrawerError(msg);
        showToast(msg, true);
      }
    });
  } else {
    allItems = allItems.filter(it => it.id !== id);
    rebuildItemsIndex();
    showToast(extT("deleted_synced"));
    closeItemEditor();
    renderAllItems(document.getElementById("searchInput").value);
    updateHealthMetrics();
  }
}

// GENERATOR CONTROLS
let genCurrentMode = "thai";

function refreshGenOutput(randomize = false) {
  const outputEl = document.getElementById("genResultOutput");
  const thaiBreakdown = document.getElementById("thaiBreakdownBox");
  const strengthText = document.getElementById("strengthText");

  if (genCurrentMode === "thai") {
    const res = generateThaiMnemonicCode(false, randomize);
    outputEl.value = res.code;
    thaiBreakdown.innerHTML = res.breakdown.map(b => `
      <div class="breakdown-chip">
        <span class="breakdown-chip-val">${b.val}</span>
        <span class="breakdown-chip-lbl">${b.lbl}</span>
      </div>
    `).join("");
    strengthText.textContent = "Chrono-Mnemonic (Thai Pattern)";
    strengthText.style.color = "var(--amber)";
  } else if (genCurrentMode === "std") {
    const len = parseInt(document.getElementById("stdLengthSlider").value, 10);
    const u = document.getElementById("chkUpper").checked;
    const l = document.getElementById("chkLower").checked;
    const n = document.getElementById("chkNumbers").checked;
    const s = document.getElementById("chkSymbols").checked;
    outputEl.value = generateStandardPassword(len, u, l, n, s);
    strengthText.textContent = len >= 16 ? "Very Strong (256-bit entropy)" : "Good";
    strengthText.style.color = "var(--accent)";
  } else if (genCurrentMode === "pin") {
    const len = parseInt(document.getElementById("pinLengthSlider").value, 10);
    outputEl.value = generatePin(len);
    strengthText.textContent = `Numeric PIN (${len} digits)`;
    strengthText.style.color = "var(--primary)";
  }
}

// SYNC STATUS & CONTROLS (Multi-Cloud: Google Drive, GitHub, GitLab, SafeHost)
function loadSyncStatus(autoPullIfConfigured = false) {
  const badge = document.getElementById("syncStatusBadge");
  const subtitle = document.getElementById("syncStatusSubtitle");
  const timestampEl = document.getElementById("syncLastTimestamp");
  const targetFolderEl = document.getElementById("syncTargetFolder");
  const headerIndicator = document.getElementById("headerSyncIndicator");

  if (window.chrome?.runtime?.sendMessage) {
    chrome.runtime.sendMessage({ action: "getSyncStatus" }, (res) => {
      if (res && res.success && res.data) {
        const d = res.data;
        const activeProvider = d.active_provider || "gdrive";
        const providerData = (d.providers && d.providers[activeProvider]) ? d.providers[activeProvider] : d;
        const providerName = providerData?.name || (activeProvider.toUpperCase());

        if (providerData?.connected) {
          badge.textContent = extT("sync_connected_badge", { provider: providerName });
          badge.className = "badge unlocked";
          subtitle.textContent = extT("sync_active_provider", { provider: providerName });
          timestampEl.textContent = providerData.last_sync || extT("sync_just_now");
          if (targetFolderEl) targetFolderEl.textContent = providerData.target_folder || providerData.repo || providerData.project_id || providerData.endpoint_url || "Cloud";
          if (headerIndicator) {
            const dot = headerIndicator.querySelector(".dot");
            const syncTxt = headerIndicator.querySelector(".sync-text");
            if (dot) dot.className = "dot online";
            if (syncTxt) syncTxt.textContent = extT("sync_tab");
          }

          if (autoPullIfConfigured && !window._hasAutoPulled) {
            window._hasAutoPulled = true;
            triggerSyncPull(true);
          }
        } else {
          badge.textContent = extT("sync_offline_badge");
          badge.className = "badge";
          subtitle.textContent = extT("sync_provider_offline", { provider: providerName });
          timestampEl.textContent = providerData?.last_sync || extT("sync_local_only");
          if (headerIndicator) {
            const dot = headerIndicator.querySelector(".dot");
            const syncTxt = headerIndicator.querySelector(".sync-text");
            if (dot) dot.className = "dot";
            if (syncTxt) syncTxt.textContent = extT("sync_local");
          }
        }
      } else {
        if (badge) {
          badge.textContent = extT("sync_ready");
          badge.className = "badge";
        }
        if (subtitle) subtitle.textContent = extT("sync_local_enc");
      }
    });
  } else {
    badge.textContent = extT("sync_multi_cloud_badge");
    badge.className = "badge unlocked";
    subtitle.textContent = extT("sync_multi_cloud_sub");
    timestampEl.textContent = new Date().toLocaleString();
  }
}

function triggerSyncPush() {
  const btn = document.getElementById("btnSyncPush");
  const feedback = document.getElementById("syncFeedbackBox");
  btn.textContent = extT("sync_pushing");
  btn.disabled = true;

  if (window.chrome?.runtime?.sendMessage) {
    chrome.runtime.sendMessage({ action: "syncPush" }, (res) => {
      btn.innerHTML = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="17 11 12 6 7 11"/><line x1="12" y1="6" x2="12" y2="18"/></svg> <span>${escapeHtml(extT("sync_push_btn"))}</span>`;
      btn.disabled = false;
      if (res && res.success) {
        showToast(extT("sync_pushed_toast"));
        feedback.style.display = "block";
        feedback.textContent = extT("sync_pushed_detail", { ts: res.data?.timestamp || extT("sync_just_now") });
        loadSyncStatus();
      } else {
        showToast(extT("sync_push_failed", { err: res?.error || "Error" }));
      }
    });
  } else {
    setTimeout(() => {
      btn.innerHTML = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="17 11 12 6 7 11"/><line x1="12" y1="6" x2="12" y2="18"/></svg> <span>${escapeHtml(extT("sync_push_btn"))}</span>`;
      btn.disabled = false;
      feedback.style.display = "block";
      feedback.textContent = extT("sync_pushed_detail", { ts: new Date().toLocaleTimeString() });
      showToast(extT("sync_pushed_toast"));
    }, 500);
  }
}

function triggerSyncPull(isSilent = false) {
  const btn = document.getElementById("btnSyncPull");
  const feedback = document.getElementById("syncFeedbackBox");
  if (!isSilent) {
    btn.textContent = extT("sync_pulling");
    btn.disabled = true;
  }

  if (window.chrome?.runtime?.sendMessage) {
    chrome.runtime.sendMessage({ action: "syncPull" }, (res) => {
      if (!isSilent) {
        btn.innerHTML = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="7 13 12 18 17 13"/><line x1="12" y1="18" x2="12" y2="6"/></svg> <span>${escapeHtml(extT("sync_pull_btn"))}</span>`;
        btn.disabled = false;
      }
      if (res && res.success) {
        const cnt = res.data?.item_count || 0;
        if (!isSilent) showToast(extT("sync_pulled_toast", { count: cnt }));
        feedback.style.display = "block";
        feedback.textContent = extT("sync_pulled_detail", { count: cnt, ts: res.data?.timestamp || extT("sync_just_now") });
        loadVaultData();
      } else if (!isSilent) {
        showToast(extT("sync_pull_failed", { err: res?.error || "Error" }));
      }
    });
  } else {
    setTimeout(() => {
      if (!isSilent) {
        btn.innerHTML = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="7 13 12 18 17 13"/><line x1="12" y1="18" x2="12" y2="6"/></svg> <span>${escapeHtml(extT("sync_pull_btn"))}</span>`;
        btn.disabled = false;
        feedback.style.display = "block";
        feedback.textContent = extT("sync_pulled_detail", { count: allItems.length, ts: extT("sync_just_now") });
        showToast(extT("sync_pulled_toast", { count: allItems.length }));
      }
    }, 500);
  }
}

// HEALTH METRICS & SETTINGS
function updateHealthMetrics() {
  const valid = allItems.filter(it => !it.trashed && !it.archived);
  document.getElementById("metricTotalItems").textContent = valid.length;
  document.getElementById("metricTotpCount").textContent = valid.filter(it => !!it.totp || it.type === "totp").length;
  document.getElementById("metricPasskeysCount").textContent = valid.filter(it => it.type === "passkey").length;

  const passMap = {};
  valid.forEach(it => {
    if (it.password) {
      passMap[it.password] = (passMap[it.password] || 0) + 1;
    }
  });
  const reusedCount = valid.filter(it => it.password && passMap[it.password] > 1).length;
  const weakCount = valid.filter(it => {
    const p = it.password || "";
    return p.length > 0 && p.length < 10;
  }).length;

  const elWeak = document.getElementById("metricWeakCount");
  if (elWeak) {
    elWeak.textContent = `${reusedCount} R / ${weakCount} W`;
    elWeak.title = `${reusedCount} accounts reuse passwords, ${weakCount} weak passwords`;
  }
}

// LOCK VAULT CONTROLLER & HANDLERS
const USERNAME_PATTERN = /^[a-zA-Z0-9_.-]{3,32}$/;
let authMode = "unlock";
let pending2faTempToken = null;
let pending2faUsername = "";
let isSingleUserServer = false;
let isLocalVaultUninitialized = false;
let currentConfiguredServerUrl = "https://au1password.onrender.com";

function isSafeHttpUrl(urlStr) {
  try {
    const parsed = new URL(String(urlStr || "").trim());
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch (e) {
    return false;
  }
}

function buildMigrateLegacyUrl(serverUrl) {
  const raw = String(serverUrl || "").trim();
  if (!isSafeHttpUrl(raw)) return "";
  try {
    const clean = raw.replace(/\/+$/, "");
    const target = `${clean}/?action=migrate-legacy`;
    return isSafeHttpUrl(target) ? new URL(target).href : "";
  } catch (e) {
    return "";
  }
}

function setLockedServerSwitchOpen(open) {
  const box = document.getElementById("lockedServerSwitchBox");
  const toggleBtn = document.getElementById("btnToggleLockedServerSwitch");
  if (box) box.style.display = open ? "block" : "none";
  if (toggleBtn) toggleBtn.textContent = extT(open ? "locked_server_hide" : "locked_server_change");
}

function resetPopupRegRecoveryUi() {
  popupPendingRegRecoveryKey = "";
  const chk = document.getElementById("popupRegWithRecoveryChk");
  const setup = document.getElementById("popupRegRecoverySetup");
  const disp = document.getElementById("popupRegRecoveryDisplay");
  const saved = document.getElementById("popupRegRecoverySavedChk");
  const verify = document.getElementById("popupRegRecoveryVerifyInput");
  const revBtn = document.getElementById("btnTogglePopupRegRecReveal");
  if (chk) chk.checked = false;
  if (setup) setup.style.display = "none";
  if (disp) { disp.value = ""; disp.type = "password"; }
  if (saved) saved.checked = false;
  if (verify) { verify.value = ""; verify.type = "password"; }
  if (revBtn) revBtn.textContent = extT("reveal");
}

function clearSensitiveAuthInputs() {
  pending2faTempToken = null;
  pending2faUsername = "";
  pending2faAccountId = null;
  popupUseBackup2fa = false;
  resetPopupRegRecoveryUi();
  const passInput = document.getElementById("popupMasterPass");
  const confirmInput = document.getElementById("popupConfirmPass");
  const totpInput = document.getElementById("popup2faCode");
  const backupInput = document.getElementById("popup2faBackupCode");
  const totpWrap = document.getElementById("popup2faWrapper");
  const backupWrap = document.getElementById("popup2faBackupInputWrap");
  const pinUnlockInput = document.getElementById("pinUnlockInput");
  const inputPinNew = document.getElementById("inputPinNew");
  const inputPinConfirm = document.getElementById("inputPinConfirm");
  if (passInput) passInput.value = "";
  if (confirmInput) confirmInput.value = "";
  if (totpInput) { totpInput.value = ""; totpInput.style.display = "block"; }
  if (backupInput) { backupInput.value = ""; backupInput.type = "password"; }
  if (backupWrap) backupWrap.style.display = "none";
  if (totpWrap) totpWrap.style.display = "none";
  if (pinUnlockInput) {
    pinUnlockInput.value = "";
    pinUnlockInput.classList.remove("input-error");
  }
  if (inputPinNew) {
    inputPinNew.value = "";
    inputPinNew.classList.remove("input-error");
  }
  if (inputPinConfirm) {
    inputPinConfirm.value = "";
    inputPinConfirm.classList.remove("input-error");
  }
}

function setPopupBootBanner(mode, msg = "") {
  const banner = document.getElementById("popupServerBootBanner");
  const txt = document.getElementById("popupServerBootText");
  const retryBtn = document.getElementById("btnRetryPopupStatus");
  const switchBtn = document.getElementById("btnBootSwitchServer");
  if (!banner) return;
  if (mode === "hidden") {
    banner.style.display = "none";
    if (retryBtn) retryBtn.style.display = "none";
    if (switchBtn) switchBtn.style.display = "none";
    return;
  }
  banner.style.display = "flex";
  if (mode === "error") {
    banner.style.background = "rgba(244,63,94,0.12)";
    banner.style.borderColor = "rgba(244,63,94,0.35)";
    if (txt) txt.textContent = msg;
    if (retryBtn) { retryBtn.textContent = extT("retry"); retryBtn.style.display = "inline-flex"; }
    if (switchBtn) { switchBtn.textContent = extT("switch_server_btn"); switchBtn.style.display = "inline-flex"; }
  } else {
    banner.style.background = "rgba(59,130,246,0.12)";
    banner.style.borderColor = "rgba(59,130,246,0.3)";
    if (txt) txt.textContent = msg || extT("server_connecting");
    if (retryBtn) retryBtn.style.display = "none";
    if (switchBtn) switchBtn.style.display = "none";
  }
}

function showUnlockError(message, { legacyServerUrl = null, showServerSwitch = false } = {}) {
  const errEl = document.getElementById("popupUnlockError");
  const legacyBox = document.getElementById("legacyUpgradeBox");
  const legacyLink = document.getElementById("linkLegacyUpgrade");

  if (errEl) {
    errEl.textContent = message;
    errEl.style.display = "block";
  }
  if (legacyBox) {
    const migrateHref = buildMigrateLegacyUrl(legacyServerUrl);
    if (migrateHref) {
      if (legacyLink) {
        legacyLink.href = migrateHref;
        legacyLink.textContent = extT("migrate_legacy_link");
      }
      legacyBox.style.display = "block";
    } else {
      legacyBox.style.display = "none";
    }
  }
  if (showServerSwitch) {
    setLockedServerSwitchOpen(true);
  }
}

function hideUnlockNotices() {
  const errEl = document.getElementById("popupUnlockError");
  const pinErrEl = document.getElementById("pinUnlockError");
  const legacyBox = document.getElementById("legacyUpgradeBox");
  const bannerEl = document.getElementById("popupLockReasonBanner");
  if (errEl) {
    errEl.textContent = "";
    errEl.style.display = "none";
  }
  if (pinErrEl) {
    pinErrEl.textContent = "";
    pinErrEl.style.display = "none";
  }
  if (legacyBox) legacyBox.style.display = "none";
  if (bannerEl) bannerEl.style.display = "none";
}

function resetUnlockFormChrome() {
  const heading = document.getElementById("unlockHeading");
  const confirmWrap = document.getElementById("confirmPassWrapper");
  const policyBox = document.getElementById("popupSignupPolicyBox");
  const regRecBox = document.getElementById("popupRegRecoveryBox");
  const forgotRow = document.getElementById("popupForgotRow");
  const migrateRow = document.getElementById("popupMigrateLegacyRow");
  const btnUnlock = document.getElementById("btnPopupUnlock");
  const btnToggle = document.getElementById("btnToggleAuthMode");
  if (heading) heading.innerHTML = `${escapeHtml(extT("unlock_title"))} <span style="color:#3B82F6;">Au1</span>Password`;
  if (confirmWrap) confirmWrap.style.display = "none";
  if (policyBox) policyBox.style.display = "none";
  if (regRecBox) regRecBox.style.display = "none";
  if (forgotRow) forgotRow.style.display = "block";
  if (migrateRow) migrateRow.style.display = "block";
  if (btnUnlock) btnUnlock.textContent = extT("unlock_btn");
  if (btnToggle) btnToggle.textContent = extT("create_btn");
}

function setAuthMode(mode) {
  authMode = mode === "register" ? "register" : "unlock";
  clearSensitiveAuthInputs();
  hideUnlockNotices();

  const heading = document.getElementById("unlockHeading");
  const subTitle = document.getElementById("unlockSubtitle");
  const confirmWrap = document.getElementById("confirmPassWrapper");
  const policyBox = document.getElementById("popupSignupPolicyBox");
  const regRecBox = document.getElementById("popupRegRecoveryBox");
  const forgotRow = document.getElementById("popupForgotRow");
  const migrateRow = document.getElementById("popupMigrateLegacyRow");
  const btnUnlock = document.getElementById("btnPopupUnlock");
  const btnToggle = document.getElementById("btnToggleAuthMode");
  const acctBox = document.getElementById("rememberedAccountBox");
  const inputWrap = document.getElementById("usernameInputWrapper");
  const userInp = document.getElementById("popupUsername");

  if (authMode === "register") {
    const pinBox = document.getElementById("pinUnlockBox");
    const unlockForm = document.getElementById("popupUnlockForm");
    if (pinBox) pinBox.style.display = "none";
    if (unlockForm) unlockForm.style.display = "block";
    if (heading) heading.innerHTML = `${escapeHtml(extT("create_zk_title"))} <span style="color:#3B82F6;">ZK</span> Account`;
    if (subTitle) subTitle.textContent = extT("unlock_sub_register");
    if (confirmWrap) confirmWrap.style.display = "block";
    if (policyBox) policyBox.style.display = "block";
    if (regRecBox) regRecBox.style.display = "block";
    if (forgotRow) forgotRow.style.display = "none";
    if (migrateRow) migrateRow.style.display = "none";
    if (btnUnlock) btnUnlock.textContent = extT("create_btn");
    if (btnToggle) btnToggle.textContent = extT("back_to_unlock");
    if (acctBox) acctBox.style.display = "none";
    if (inputWrap) inputWrap.style.display = "block";
    if (userInp) {
      userInp.value = "";
      userInp.focus();
    }
    return;
  }

  resetUnlockFormChrome();
  syncLockedUnlockView();

  if (isSingleUserServer) {
    if (acctBox) acctBox.style.display = "none";
    if (inputWrap) inputWrap.style.display = "none";
    if (subTitle && !isPinUnlockVisible()) subTitle.textContent = extT("unlock_sub_single");
  } else if (isLocalVaultUninitialized) {
    if (acctBox) acctBox.style.display = "none";
    if (inputWrap) inputWrap.style.display = "block";
    if (subTitle && !isPinUnlockVisible()) subTitle.textContent = extT("local_uninitialized_hint");
  } else if (window.chrome?.storage?.local) {
    chrome.storage.local.get("lastUsername", (data) => {
      if (authMode === "unlock" && !isSingleUserServer && !isLocalVaultUninitialized && typeof window.updateAccountUI === "function") {
        window.updateAccountUI(data?.lastUsername || "");
      }
    });
  } else if (typeof window.updateAccountUI === "function") {
    window.updateAccountUI("");
  }
}

function isPinUnlockVisible() {
  const pinBox = document.getElementById("pinUnlockBox");
  return Boolean(pinBox && pinBox.style.display === "block");
}

function focusActiveUnlockInput() {
  if (!popupVaultLocked) return;
  if (isPinUnlockVisible()) {
    document.getElementById("pinUnlockInput")?.focus();
    return;
  }
  if (authMode === "unlock") {
    const inputWrap = document.getElementById("usernameInputWrapper");
    const uInp = document.getElementById("popupUsername");
    const passInp = document.getElementById("popupMasterPass");
    if (inputWrap && inputWrap.style.display !== "none" && uInp && !uInp.value.trim()) {
      uInp.focus();
    } else if (passInp) {
      passInp.focus();
    }
  }
}

function syncLockedUnlockView({ focus = false } = {}) {
  const pinBox = document.getElementById("pinUnlockBox");
  const unlockForm = document.getElementById("popupUnlockForm");
  const recView = document.getElementById("popupRecoveryView");
  const subTitle = document.getElementById("unlockSubtitle");

  if (recView && recView.style.display === "block") {
    if (pinBox) pinBox.style.display = "none";
    return;
  }

  const showPin = Boolean(popupVaultLocked && authMode === "unlock" && pinUnlockAvailableState && !userChoseMasterPassword);
  if (pinBox) pinBox.style.display = showPin ? "block" : "none";
  if (unlockForm) unlockForm.style.display = showPin ? "none" : "block";

  if (subTitle && authMode === "unlock") {
    if (showPin) {
      subTitle.textContent = extT("pin_unlock_subtitle");
    } else if (isLocalVaultUninitialized) {
      subTitle.textContent = extT("local_uninitialized_hint");
    } else if (isSingleUserServer) {
      subTitle.textContent = extT("unlock_sub_single");
    } else {
      const hasRemembered = Boolean(document.getElementById("displayUsername")?.textContent?.trim());
      subTitle.textContent = extT(hasRemembered ? "unlock_sub_remembered" : "unlock_sub_multi");
    }
  }

  if (focus) focusActiveUnlockInput();
}

function syncPinStatusBadgeUI() {
  const badge = document.getElementById("pinStatusBadge");
  const clearBtn = document.getElementById("btnClearPin");
  if (badge) {
    badge.textContent = extT(pinConfiguredState ? "pin_status_configured" : "pin_status_not_set");
    badge.className = pinConfiguredState ? "badge unlocked" : "badge";
  }
  if (clearBtn) {
    clearBtn.style.display = pinConfiguredState ? "inline-flex" : "none";
  }
}

function syncAutoLockTimeoutUI() {
  const enabledChk = document.getElementById("settingAutoLockEnabled");
  const sel = document.getElementById("settingAutoLockMins");
  const customRow = document.getElementById("customAutoLockRow");
  const customInp = document.getElementById("settingAutoLockCustomMins");
  const customBtn = document.getElementById("btnSaveCustomAutoLock");

  const enabled = extSettingsState.autoLockEnabled !== false;
  if (enabledChk) enabledChk.checked = enabled;

  const mins = Number(extSettingsState.autoLockMins);
  const effectiveMins = Number.isFinite(mins) ? mins : 15;
  const minsStr = String(effectiveMins);

  if (sel) {
    if (PRESET_AUTOLOCK_VALUES.has(minsStr)) {
      sel.value = minsStr;
      if (customRow) customRow.style.display = "none";
    } else {
      sel.value = "custom";
      if (customRow) customRow.style.display = "flex";
      if (customInp) customInp.value = minsStr;
    }
    sel.disabled = !enabled;
  }
  if (customInp) customInp.disabled = !enabled;
  if (customBtn) customBtn.disabled = !enabled;
}

function syncExtSettingsUI() {
  syncAutoLockTimeoutUI();

  const lockModeSel = document.getElementById("settingLockMode");
  if (lockModeSel) {
    lockModeSel.value = extSettingsState.lockMode === "pin" ? "pin" : "master";
  }
  syncPinStatusBadgeUI();

  const toggleMap = {
    settingShowAutofillIcon: "showAutofillIcon",
    settingShowAutofillDropdown: "showAutofillDropdown",
    settingShowSaveBanner: "showSaveBanner",
    settingShowInlineToast: "showInlineToast",
    settingEnablePasskeys: "enablePasskeys"
  };
  for (const [elId, key] of Object.entries(toggleMap)) {
    const el = document.getElementById(elId);
    if (el) el.checked = extSettingsState[key] !== false;
  }
}

function applyExtSettingsResponse(res) {
  if (!res || typeof res !== "object") return;
  if (res.settings && typeof res.settings === "object") {
    extSettingsSupported = true;
    extSettingsState = { ...DEFAULT_EXT_SETTINGS, ...res.settings };
  }
  if (typeof res.pinConfigured === "boolean") {
    pinConfiguredState = res.pinConfigured;
  }
  if (typeof res.pinUnlockAvailable === "boolean") {
    pinUnlockAvailableState = res.pinUnlockAvailable;
  }
  syncExtSettingsUI();
}

function loadAutoLockSetting() {
  const sel = document.getElementById("settingAutoLockMins");
  if (!sel || !window.chrome?.runtime?.sendMessage) return;
  chrome.runtime.sendMessage({ action: "getAutoLockMins" }, (res) => {
    if (chrome.runtime.lastError || !res || !res.success) return;
    const val = Number(res.autoLockMins);
    if (Number.isFinite(val)) {
      extSettingsState.autoLockMins = val;
      syncAutoLockTimeoutUI();
    }
  });
}

function loadExtSettings() {
  syncExtSettingsUI();
  if (!window.chrome?.runtime?.sendMessage || isPreviewMode()) return;
  chrome.runtime.sendMessage({ action: "getExtSettings" }, (res) => {
    const runtimeErr = chrome.runtime.lastError;
    if (!runtimeErr && res && res.success && res.settings) {
      applyExtSettingsResponse(res);
    } else {
      loadAutoLockSetting();
    }
  });
}

function updateExtSettingsPatch(partial, { successToast = "", onDone = null } = {}) {
  if (!window.chrome?.runtime?.sendMessage || isPreviewMode()) {
    extSettingsState = { ...extSettingsState, ...partial };
    syncExtSettingsUI();
    if (successToast) showToast(successToast);
    if (onDone) onDone(true, { settings: extSettingsState });
    return;
  }
  chrome.runtime.sendMessage({ action: "updateExtSettings", settings: partial }, (res) => {
    const runtimeErr = chrome.runtime.lastError;
    if (runtimeErr || !res || !res.success) {
      syncExtSettingsUI();
      const errMsg = res?.error === "pin_not_configured"
        ? extT("pin_not_configured_toast")
        : (res?.error || runtimeErr?.message || extT("settings_update_failed"));
      showToast(errMsg, true);
      if (onDone) onDone(false, res);
      return;
    }
    applyExtSettingsResponse(res);
    if (successToast) showToast(successToast);
    if (onDone) onDone(true, res);
  });
}

function renderNeverSaveOriginsList() {
  const listEl = document.getElementById("neverSaveOriginsList");
  const clearBtn = document.getElementById("btnClearNeverSaveOrigins");
  if (!listEl) return;
  listEl.innerHTML = "";
  const origins = Array.isArray(neverSaveOriginsState) ? neverSaveOriginsState : [];
  if (clearBtn) {
    clearBtn.style.display = origins.length > 0 ? "inline-flex" : "none";
  }
  if (origins.length === 0) {
    const emptyEl = document.createElement("div");
    emptyEl.className = "suppressed-empty";
    emptyEl.textContent = extT("never_save_empty");
    listEl.appendChild(emptyEl);
    return;
  }
  const rows = origins.map((origin) => {
    const row = document.createElement("div");
    row.className = "suppressed-site-row";
    const span = document.createElement("span");
    span.className = "suppressed-site-origin";
    span.textContent = origin;
    span.title = origin;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn-sm btn-secondary btn-remove-suppressed";
    btn.textContent = extT("never_save_remove");
    btn.setAttribute("aria-label", `${extT("never_save_remove")} ${origin}`);
    btn.addEventListener("click", () => {
      if (!window.chrome?.runtime?.sendMessage || isPreviewMode()) {
        neverSaveOriginsState = neverSaveOriginsState.filter(o => o !== origin);
        renderNeverSaveOriginsList();
        showToast(extT("never_save_removed_toast"));
        return;
      }
      btn.disabled = true;
      chrome.runtime.sendMessage({ action: "removeNeverSaveOrigin", origin }, (res) => {
        btn.disabled = false;
        const runtimeErr = chrome.runtime.lastError;
        if (runtimeErr || !res || !res.success) {
          showToast(res?.error || runtimeErr?.message || extT("settings_update_failed"), true);
          return;
        }
        neverSaveOriginsState = Array.isArray(res.origins)
          ? res.origins
          : neverSaveOriginsState.filter(o => o !== origin);
        renderNeverSaveOriginsList();
        showToast(extT("never_save_removed_toast"));
      });
    });
    row.appendChild(span);
    row.appendChild(btn);
    return row;
  });
  appendNodesWithFragment(listEl, rows);
}

function loadNeverSaveOrigins() {
  renderNeverSaveOriginsList();
  if (!window.chrome?.runtime?.sendMessage || isPreviewMode()) return;
  chrome.runtime.sendMessage({ action: "getNeverSaveOrigins" }, (res) => {
    if (chrome.runtime.lastError || !res || !res.success) return;
    neverSaveOriginsState = Array.isArray(res.origins) ? res.origins : [];
    renderNeverSaveOriginsList();
  });
}

function showPinUnlockError(message) {
  const errEl = document.getElementById("pinUnlockError");
  if (!errEl) return;
  if (!message) {
    errEl.textContent = "";
    errEl.style.display = "none";
    return;
  }
  errEl.textContent = message;
  errEl.style.display = "block";
}

function handlePinUnlock(e) {
  if (e) e.preventDefault();
  if (pinUnlockInFlight) return;

  const pinInput = document.getElementById("pinUnlockInput");
  const unlockBtn = document.getElementById("btnUnlockWithPin");
  const pin = (pinInput ? pinInput.value : "").trim();

  if (pinInput) pinInput.classList.remove("input-error");
  showPinUnlockError("");

  if (!/^\d{4,8}$/.test(pin)) {
    showPinUnlockError(extT("pin_invalid_format"));
    if (pinInput) {
      pinInput.classList.add("input-error");
      pinInput.focus();
    }
    return;
  }

  if (!window.chrome?.runtime?.sendMessage) return;

  pinUnlockInFlight = true;
  if (unlockBtn) {
    unlockBtn.textContent = extT("unlocking_btn");
    unlockBtn.disabled = true;
  }

  chrome.runtime.sendMessage({ action: "unlockWithPin", pin }, (res) => {
    pinUnlockInFlight = false;
    if (unlockBtn) {
      unlockBtn.textContent = extT("unlock_btn");
      unlockBtn.disabled = false;
    }
    if (pinInput) pinInput.value = "";

    const runtimeErr = chrome.runtime.lastError;
    if (!runtimeErr && res && res.success) {
      userChoseMasterPassword = false;
      pinUnlockAvailableState = false;
      completeAuthUnlockSuccess(res.data?.username || res.username || "", {
        closeActionPopup: Boolean(res.closeActionPopup)
      });
      return;
    }

    const errCode = res?.error || "";
    if (errCode === "pin_locked_out" || errCode === "pin_not_available") {
      pinUnlockAvailableState = false;
      userChoseMasterPassword = true;
      syncLockedUnlockView({ focus: true });
      showUnlockError(extT(errCode === "pin_locked_out" ? "pin_locked_out_msg" : "pin_not_available_msg"));
      return;
    }

    let msg;
    if (errCode === "invalid_pin" && typeof res?.remainingAttempts === "number") {
      msg = extT("pin_invalid_attempts", { count: res.remainingAttempts });
    } else if (errCode === "invalid_pin") {
      msg = extT("pin_invalid_err");
    } else {
      msg = runtimeErr?.message || res?.error || extT("pin_invalid_err");
    }
    showPinUnlockError(msg);
    if (pinInput) {
      pinInput.classList.add("input-error");
      pinInput.focus();
    }
  });
}

function setExtensionLockedState(locked) {
  popupVaultLocked = Boolean(locked);
  vaultStateVersion += 1;
  document.body.classList.remove("vault-booting");

  if (locked) {
    allItems = [];
    itemsById.clear();
    totpCodeCache.clear();
    renderSeq += 1;
    if (searchDebounceTimer) {
      clearTimeout(searchDebounceTimer);
      searchDebounceTimer = null;
    }
    revealedTotpIds.clear();
    neverSaveOriginsState = [];
    userChoseMasterPassword = false;
    pinUnlockAvailableState = false;
    popupRecoveryState = null;
    popupSettingsRecMode = null;
    popupSettingsRecKeyString = "";
    popupStagedBackup = null;
    popupBackupRevealed = false;
  }

  const badge = document.getElementById("vaultStatusBadge");
  const matchedList = document.getElementById("matchedList");
  const allItemsList = document.getElementById("allItemsList");
  const lockedView = document.getElementById("lockedView");
  const tabsNav = document.getElementById("popupTabsNav");
  const tabVault = document.getElementById("tabVault");
  const tabGen = document.getElementById("tabGen");
  const tabSync = document.getElementById("tabSync");
  const tabSettings = document.getElementById("tabSettings");
  const drawer = document.getElementById("itemEditDrawer");
  const headerActions = document.querySelector(".header-actions");

  const unauthenticatedInertEls = [tabsNav, tabVault, tabGen, tabSync, tabSettings, drawer, headerActions].filter(Boolean);

  if (locked) {
    if (matchedList) matchedList.innerHTML = "";
    if (allItemsList) allItemsList.innerHTML = "";
    const neverSaveList = document.getElementById("neverSaveOriginsList");
    if (neverSaveList) neverSaveList.innerHTML = "";
    const settingsBakList = document.getElementById("popupSettingsBakList");
    if (settingsBakList) settingsBakList.innerHTML = "";
    const settingsBakStagePanel = document.getElementById("popupSettingsBakStagePanel");
    if (settingsBakStagePanel) settingsBakStagePanel.style.display = "none";
    const settingsBakVerify = document.getElementById("popupSettingsBakVerifyInput");
    if (settingsBakVerify) settingsBakVerify.value = "";
    const settingsRecSetupPanel = document.getElementById("popupSettingsRecSetupPanel");
    if (settingsRecSetupPanel) settingsRecSetupPanel.style.display = "none";
    const settingsRecDisplay = document.getElementById("popupSettingsRecDisplay");
    if (settingsRecDisplay) {
      settingsRecDisplay.value = "";
      settingsRecDisplay.type = "password";
    }
    const settingsRecRevealBtn = document.getElementById("btnTogglePopupSettingsRecReveal");
    if (settingsRecRevealBtn) settingsRecRevealBtn.textContent = extT("reveal");
    const settingsRecSavedChk = document.getElementById("popupSettingsRecSavedChk");
    if (settingsRecSavedChk) settingsRecSavedChk.checked = false;
    const settingsRecVerify = document.getElementById("popupSettingsRecVerifyInput");
    if (settingsRecVerify) settingsRecVerify.value = "";
    ["popupRecKeyInput", "popupRecNewPass", "popupRecConfirmPass", "popupRecNewKeyDisplay", "popupRecNewKeyVerifyInput"].forEach(id => {
      const el = document.getElementById(id);
      if (el) el.value = "";
    });
    const recNewSaved = document.getElementById("popupRecNewKeySavedChk");
    if (recNewSaved) recNewSaved.checked = false;
    document.body.classList.add("vault-locked");
    if (badge) {
      badge.textContent = extT("locked");
      badge.className = "badge locked";
    }
    unauthenticatedInertEls.forEach(el => {
      el.setAttribute("inert", "");
      el.setAttribute("aria-hidden", "true");
    });
    if (lockedView) {
      lockedView.removeAttribute("inert");
      lockedView.removeAttribute("aria-hidden");
      lockedView.style.display = "flex";
    }
    if (tabsNav) tabsNav.style.display = "none";
    if (tabVault) tabVault.style.display = "none";
    if (drawer) drawer.style.display = "none";

    clearSensitiveAuthInputs();
    syncLockedUnlockView();

    if (authMode === "unlock" && !isSingleUserServer && !isLocalVaultUninitialized && window.chrome?.storage?.local) {
      chrome.storage.local.get("lastUsername", (data) => {
        if (authMode === "unlock" && !isSingleUserServer && !isLocalVaultUninitialized && typeof window.updateAccountUI === "function") {
          window.updateAccountUI(data?.lastUsername || "");
        }
      });
    }

    focusActiveUnlockInput();
  } else {
    document.body.classList.remove("vault-locked");
    if (badge) {
      badge.textContent = extT("unlocked");
      badge.className = "badge unlocked";
    }
    unauthenticatedInertEls.forEach(el => {
      el.removeAttribute("inert");
      el.removeAttribute("aria-hidden");
    });
    if (lockedView) {
      lockedView.setAttribute("inert", "");
      lockedView.setAttribute("aria-hidden", "true");
      lockedView.style.display = "none";
    }
    if (tabsNav) tabsNav.style.display = "flex";
    if (tabVault) tabVault.style.display = "flex";
  }
}

function handleLockVault() {
  window._isExplicitlyLocked = true;
  clearSensitiveAuthInputs();
  setExtensionLockedState(true);
  if (window.chrome?.runtime?.sendMessage) {
    chrome.runtime.sendMessage({ action: "lock" }, (res) => {
      if (res?.pinUnlockAvailable) {
        pinUnlockAvailableState = true;
        syncLockedUnlockView({ focus: true });
      }
      showToast(extT("vault_locked_toast"));
    });
  } else {
    showToast(extT("vault_locked_toast"));
  }
}

function completeAuthUnlockSuccess(username, { closeActionPopup = false } = {}) {
  clearSensitiveAuthInputs();
  hideUnlockNotices();
  if (username && !isSingleUserServer && username !== "Local Vault" && window.chrome?.storage?.local) {
    chrome.storage.local.set({ lastUsername: username });
  }
  if (username && typeof window.updateAccountUI === "function") {
    window.updateAccountUI(username);
  }
  window._isExplicitlyLocked = false;
  setExtensionLockedState(false);
  loadVaultData();
  if (
    closeActionPopup &&
    typeof window.chrome?.tabs?.getCurrent === "function" &&
    typeof window.close === "function"
  ) {
    chrome.tabs.getCurrent((tab) => {
      if (!tab) {
        setTimeout(() => {
          try { window.close(); } catch (_) {}
        }, 40);
      }
    });
  }
}

// UNLOCK / REGISTER / 2FA HANDLER
let popupAuthInFlight = false;

function togglePopup2faMode() {
  popupUseBackup2fa = !popupUseBackup2fa;
  const totpInput = document.getElementById("popup2faCode");
  const backupWrap = document.getElementById("popup2faBackupInputWrap");
  const backupInput = document.getElementById("popup2faBackupCode");
  const modeBtn = document.getElementById("btnTogglePopup2faMode");
  if (totpInput) totpInput.style.display = popupUseBackup2fa ? "none" : "block";
  if (backupWrap) backupWrap.style.display = popupUseBackup2fa ? "block" : "none";
  if (modeBtn) modeBtn.textContent = extT(popupUseBackup2fa ? "use_totp_code" : "use_backup_code");
  if (popupUseBackup2fa) {
    if (backupInput) { backupInput.type = "password"; backupInput.focus(); }
    const revBtn = document.getElementById("btnTogglePopup2faBackupReveal");
    if (revBtn) revBtn.textContent = extT("reveal");
  } else if (totpInput) {
    totpInput.focus();
  }
}

function handlePopupUnlock(e) {
  if (e) e.preventDefault();
  if (popupAuthInFlight) return;
  const userInput = document.getElementById("popupUsername");
  let username = (userInput ? userInput.value : "").trim();
  if (!username && !isSingleUserServer && authMode === "unlock") {
    const disp = document.getElementById("displayUsername");
    if (disp) username = disp.textContent.trim();
  }
  const passInput = document.getElementById("popupMasterPass");
  const confirmInput = document.getElementById("popupConfirmPass");
  const totpWrap = document.getElementById("popup2faWrapper");
  const totpInput = document.getElementById("popup2faCode");
  const backupInput = document.getElementById("popup2faBackupCode");
  const btnUnlock = document.getElementById("btnPopupUnlock");

  // Step 2: 2FA Verification (TOTP or One-Time Backup Code) + Local Decryption
  if (pending2faTempToken) {
    const password = passInput ? passInput.value : "";
    if (!password) {
      clearSensitiveAuthInputs();
      showUnlockError(extT("err_pw_missing"));
      return;
    }

    if (popupUseBackup2fa) {
      const backupCode = (backupInput ? backupInput.value : "").trim();
      if (!backupCode) {
        showUnlockError(extT("err_enter_backup"));
        backupInput?.focus();
        return;
      }
      popupAuthInFlight = true;
      btnUnlock.textContent = extT("verifying_btn");
      btnUnlock.disabled = true;
      hideUnlockNotices();
      chrome.runtime.sendMessage({
        action: "useBackupCodeAndDecrypt",
        temp_token: pending2faTempToken,
        account_id: pending2faAccountId,
        backup_code: backupCode,
        password,
        username: pending2faUsername || username
      }, (res) => {
        popupAuthInFlight = false;
        btnUnlock.textContent = extT("unlock_btn");
        btnUnlock.disabled = false;
        const runtimeErr = chrome.runtime.lastError;
        if (!runtimeErr && res && res.success) {
          completeAuthUnlockSuccess(res.data?.username || pending2faUsername || username, { closeActionPopup: Boolean(res.closeActionPopup) });
          showToast(currentPopupLang === "th"
            ? `ยืนยันด้วยรหัสสำรองแล้ว (เหลือ ${res.remaining_count ?? "?"} รหัส)`
            : `Signed in with backup code (${res.remaining_count ?? "?"} remaining)`);
        } else {
          const msg = runtimeErr?.message || res?.error || extT("err_invalid_backup");
          if (/expired|password/i.test(msg)) {
            clearSensitiveAuthInputs();
          }
          showUnlockError(msg);
          backupInput?.focus();
        }
      });
      return;
    }

    const code = (totpInput ? totpInput.value : "").trim();
    if (!code) {
      showUnlockError(extT("err_enter_totp"));
      totpInput?.focus();
      return;
    }

    popupAuthInFlight = true;
    btnUnlock.textContent = extT("verifying_btn");
    btnUnlock.disabled = true;
    hideUnlockNotices();

    chrome.runtime.sendMessage({
      action: "verify2faAndDecrypt",
      temp_token: pending2faTempToken,
      totp_code: code,
      password,
      username: pending2faUsername || username,
      account_id: pending2faAccountId || undefined
    }, (res) => {
      popupAuthInFlight = false;
      btnUnlock.textContent = extT("unlock_btn");
      btnUnlock.disabled = false;
      const runtimeErr = chrome.runtime.lastError;
      if (!runtimeErr && res && res.success) {
        completeAuthUnlockSuccess(res.data?.username || pending2faUsername || username, { closeActionPopup: Boolean(res.closeActionPopup) });
      } else {
        const msg = runtimeErr?.message || res?.error || extT("err_invalid_totp");
        if (/expired|password/i.test(msg)) {
          clearSensitiveAuthInputs();
        }
        showUnlockError(msg);
        totpInput?.focus();
        totpInput?.select();
      }
    });
    return;
  }

  const password = passInput ? passInput.value : "";
  passInput?.classList.remove("input-error");
  confirmInput?.classList.remove("input-error");
  hideUnlockNotices();

  // Registration Mode
  if (authMode === "register") {
    const confirmPass = confirmInput ? confirmInput.value : "";
    if (!USERNAME_PATTERN.test(username)) {
      showUnlockError(extT("err_username_invalid"));
      userInput?.classList.add("input-error");
      userInput?.focus();
      return;
    }
    if (!password) {
      showUnlockError(extT("err_enter_pw"));
      passInput?.classList.add("input-error");
      passInput?.focus();
      return;
    }
    if (password.length < 12) {
      showUnlockError(extT("pw_min12"));
      passInput?.classList.add("input-error");
      passInput?.focus();
      return;
    }
    if (password !== confirmPass) {
      showUnlockError(extT("pw_mismatch"));
      confirmInput?.classList.add("input-error");
      confirmInput?.focus();
      return;
    }

    const wantsRec = Boolean(document.getElementById("popupRegWithRecoveryChk")?.checked);
    let recKeyPayload = undefined;
    if (wantsRec) {
      const savedChk = Boolean(document.getElementById("popupRegRecoverySavedChk")?.checked);
      const typedVerify = (document.getElementById("popupRegRecoveryVerifyInput")?.value || "").replace(/\s+/g, "");
      if (!popupPendingRegRecoveryKey || !savedChk || typedVerify !== popupPendingRegRecoveryKey) {
        showUnlockError(extT("rec_confirm_err"));
        document.getElementById("popupRegRecoveryVerifyInput")?.focus();
        return;
      }
      recKeyPayload = popupPendingRegRecoveryKey;
    }

    popupAuthInFlight = true;
    btnUnlock.textContent = extT("creating_btn");
    btnUnlock.disabled = true;

    if (window.chrome?.runtime?.sendMessage) {
      const regMsg = {
        action: "register",
        username,
        password,
        confirmPassword: confirmPass
      };
      if (recKeyPayload) regMsg.recoveryKeyString = recKeyPayload;
      chrome.runtime.sendMessage(regMsg, (res) => {
        popupAuthInFlight = false;
        btnUnlock.textContent = extT("create_btn");
        btnUnlock.disabled = false;

        const runtimeErr = chrome.runtime.lastError;
        if (!runtimeErr && res && res.unsupported_zk_server) {
          showUnlockError(
            extT("err_unsupported_zk_server", { url: res.serverUrl || currentConfiguredServerUrl }),
            { showServerSwitch: true }
          );
          return;
        }
        if (!runtimeErr && res && (res.username_taken || res.code === "username_taken")) {
          const takenName = res.username || username;
          showUnlockError(
            extT("err_username_taken", { username: takenName }),
            { legacyServerUrl: res.serverUrl || currentConfiguredServerUrl }
          );
          userInput?.classList.add("input-error");
          userInput?.focus();
          userInput?.select?.();
          return;
        }
        if (!runtimeErr && res && res.success) {
          if (passInput) passInput.value = "";
          if (confirmInput) confirmInput.value = "";
          resetPopupRegRecoveryUi();
          authMode = "unlock";
          resetUnlockFormChrome();
          completeAuthUnlockSuccess(res.data?.username || username, { closeActionPopup: Boolean(res.closeActionPopup) });
        } else {
          showUnlockError(runtimeErr?.message || res?.error || extT("err_create_failed"));
        }
      });
    } else {
      popupAuthInFlight = false;
    }
    return;
  }

  // Unlock Mode
  if (!isSingleUserServer && !username) {
    showUnlockError(extT("err_enter_username"));
    userInput?.classList.add("input-error");
    userInput?.focus();
    return;
  }

  if (!password) {
    showUnlockError(extT("err_enter_pw"));
    passInput?.classList.add("input-error");
    passInput?.focus();
    return;
  }

  popupAuthInFlight = true;
  btnUnlock.textContent = extT("unlocking_btn");
  btnUnlock.disabled = true;

  if (window.chrome?.runtime?.sendMessage) {
    chrome.runtime.sendMessage({ action: "unlock", username, password }, (res) => {
      popupAuthInFlight = false;
      btnUnlock.textContent = extT("unlock_btn");
      btnUnlock.disabled = false;
      const runtimeErr = chrome.runtime.lastError;

      if (!runtimeErr && res && res.requires_2fa) {
        pending2faTempToken = res.temp_token;
        pending2faUsername = res.username || username;
        pending2faAccountId = res.account_id || null;
        popupUseBackup2fa = false;
        if (totpWrap) totpWrap.style.display = "block";
        if (totpInput) {
          totpInput.style.display = "block";
          totpInput.value = "";
          totpInput.focus();
        }
        const backupWrap = document.getElementById("popup2faBackupInputWrap");
        const modeBtn = document.getElementById("btnTogglePopup2faMode");
        if (backupWrap) backupWrap.style.display = "none";
        if (modeBtn) modeBtn.textContent = extT("use_backup_code");
        showUnlockError(extT("prompt_2fa_unlock"));
        return;
      }

      if (passInput) passInput.value = "";

      if (!runtimeErr && res && res.unsupported_zk_server) {
        showUnlockError(
          extT("err_unsupported_zk_server", { url: res.serverUrl || currentConfiguredServerUrl }),
          { showServerSwitch: true }
        );
        return;
      }

      if (!runtimeErr && res && (res.legacy_upgrade_required || res.mode === "legacy_upgrade_required")) {
        showUnlockError(
          res.error || extT("err_legacy_upgrade"),
          { legacyServerUrl: res.serverUrl || currentConfiguredServerUrl }
        );
        return;
      }

      if (!runtimeErr && res && res.success) {
        completeAuthUnlockSuccess(res.data?.username || username, { closeActionPopup: Boolean(res.closeActionPopup) });
      } else {
        const rawErr = runtimeErr?.message || res?.error || extT("err_bad_creds");
        const isMultiUserCredErr = !runtimeErr && !isSingleUserServer && !/too many failed|unavailable|timed out|required/i.test(rawErr);
        showUnlockError(
          isMultiUserCredErr ? extT("err_bad_creds_legacy_hint") : rawErr,
          isMultiUserCredErr ? { legacyServerUrl: currentConfiguredServerUrl } : {}
        );
      }
    });
  } else {
    popupAuthInFlight = false;
    btnUnlock.textContent = extT("unlock_btn");
    btnUnlock.disabled = false;
    window._isExplicitlyLocked = false;
    setExtensionLockedState(false);
    renderAllItems();
  }
}

function renderPopupRecoveryBadges() {
  const recBadge = document.getElementById("popupSettingsRecBadge");
  const btnEnroll = document.getElementById("btnPopupEnrollRec");
  const btnRotate = document.getElementById("btnPopupRotateRec");
  const btnRevoke = document.getElementById("btnPopupRevokeRec");
  const bakBadge = document.getElementById("popupSettingsBakBadge");
  const btnBak = document.getElementById("btnPopupStageBackupCodes");
  const hint2fa = document.getElementById("popupSettingsBak2faHint");

  if (!popupRecoveryState) {
    if (btnBak) btnBak.disabled = !popupTwofaEnabled;
    if (hint2fa) hint2fa.style.display = popupTwofaEnabled ? "none" : "block";
    return;
  }

  const enrolled = Boolean(popupRecoveryState.recovery_enrolled);
  const gen = Number(popupRecoveryState.recovery_generation) || 0;
  if (recBadge) {
    recBadge.textContent = enrolled ? extT("rec_enrolled_badge", { gen }) : extT("rec_none_badge");
  }
  if (btnEnroll) btnEnroll.style.display = enrolled ? "none" : "inline-flex";
  if (btnRotate) btnRotate.style.display = enrolled ? "inline-flex" : "none";
  if (btnRevoke) btnRevoke.style.display = enrolled ? "inline-flex" : "none";

  const bakActive = Boolean(popupRecoveryState.backup_active);
  const bakRem = Number(popupRecoveryState.backup_remaining_count) || 0;
  if (bakBadge) {
    bakBadge.textContent = bakActive ? extT("bak_active_badge", { count: bakRem }) : extT("bak_none_badge");
  }
  if (btnBak) {
    btnBak.disabled = !popupTwofaEnabled;
    btnBak.textContent = extT(bakActive ? "regen_bak_codes" : "gen_bak_codes");
  }
  if (hint2fa) {
    hint2fa.style.display = popupTwofaEnabled ? "none" : "block";
  }
}

function loadExtensionRecoverySettings() {
  if (!window.chrome?.runtime?.sendMessage) return;
  chrome.runtime.sendMessage({ action: "getRecoveryState" }, (res) => {
    const errEl = document.getElementById("popupSettingsRecError");
    if (chrome.runtime.lastError || !res || !res.success) {
      if (errEl && res?.error) {
        errEl.textContent = res.error;
        errEl.style.display = "block";
      }
      return;
    }
    if (errEl) errEl.style.display = "none";
    popupRecoveryState = res.state || null;
    popupTwofaEnabled = Boolean(res.twofa_enabled);
    renderPopupRecoveryBadges();
  });
}

function renderPopupBackupCodesList() {
  const listEl = document.getElementById("popupSettingsBakList");
  const toggleBtn = document.getElementById("btnTogglePopupBakReveal");
  if (toggleBtn) toggleBtn.textContent = extT(popupBackupRevealed ? "mask" : "reveal");
  if (!listEl) return;
  listEl.innerHTML = "";
  if (!popupStagedBackup || !Array.isArray(popupStagedBackup.codes)) return;
  popupStagedBackup.codes.forEach((c, idx) => {
    const row = document.createElement("div");
    row.style.display = "flex";
    row.style.justifyContent = "space-between";
    row.style.gap = "6px";
    const span = document.createElement("span");
    span.textContent = `${idx + 1}. ${popupBackupRevealed ? c.codeString : "au1bc1_••••••••••••"}`;
    const cpBtn = document.createElement("button");
    cpBtn.type = "button";
    cpBtn.className = "btn-sm btn-secondary";
    cpBtn.style.fontSize = "9.5px";
    cpBtn.style.padding = "1px 5px";
    cpBtn.textContent = extT("copy");
    cpBtn.addEventListener("click", () => copyToClipboard(c.codeString, `Backup #${idx + 1}`));
    row.appendChild(span);
    row.appendChild(cpBtn);
    listEl.appendChild(row);
  });
}

// LOAD VAULT STATUS & ITEMS
function loadVaultData() {
  const statusBadge = document.getElementById("vaultStatusBadge");
  const urlParams = getPopupSearchParams();
  const isPreview = isPreviewMode();

  if (isPreview && window._isExplicitlyLocked) {
    setExtensionLockedState(true);
    return;
  }

  if (isPreview) {
    if (urlParams.get("state") === "locked") {
      setExtensionLockedState(true);
      return;
    }

    setExtensionLockedState(false);

    if (allItems.length === 0) {
      allItems = [
        {
          id: "item_kbank",
          title: "KBank K-Cyber",
          username: "phongsakorn.dev",
          password: "ศ20พย69ฟ้า13#",
          url: "https://online.kasikornbank.com",
          totp: "JBSWY3DPEHPK3PXP",
          type: "login",
          favorite: true
        },
        {
          id: "item_gh",
          title: "GitHub Personal",
          username: "phongsakorn.dev@gmail.com",
          password: "SuperSecretPassword123!",
          url: "https://github.com",
          totp: "HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ",
          type: "login",
          favorite: true
        },
        {
          id: "item_google",
          title: "Google Workspace",
          username: "phongsakorn20mlw@gmail.com",
          password: "MySecurePass2026#",
          url: "https://accounts.google.com",
          type: "login"
        },
        {
          id: "item_passkey1",
          title: "Cloudflare FIDO2 Key",
          username: "security@domain.com",
          password: "",
          url: "https://dash.cloudflare.com",
          type: "passkey"
        }
      ];
    }
    rebuildItemsIndex();

    renderAllItems(document.getElementById("searchInput").value);
    updateHealthMetrics();
    loadSyncStatus();

    const previewTab = urlParams.get("tab");
    if (previewTab) {
      switchTab(previewTab);
      if (previewTab === "edit") {
        openItemEditor(allItems[0]);
      }
    }
    return;
  }

  // Real Chrome Extension Runtime Call
  const statusRequestVersion = vaultStateVersion;
  let statusDone = false;
  const bootTimer = setTimeout(() => {
    if (!statusDone) setPopupBootBanner("connecting", extT("server_connecting"));
  }, 500);

  chrome.runtime.sendMessage({ action: "getStatus" }, (res) => {
    statusDone = true;
    clearTimeout(bootTimer);
    if (statusRequestVersion !== vaultStateVersion) return;

    if (!res || !res.success) {
      if (statusBadge) {
        statusBadge.textContent = extT("offline");
        statusBadge.className = "badge locked";
      }
      const sUrl = res?.serverUrl || "https://au1password.onrender.com";
      const offlineMsg = extT("server_unreachable", { url: sUrl });
      setPopupBootBanner("error", offlineMsg);
      const errEl = document.getElementById("popupUnlockError");
      if (errEl) {
        errEl.textContent = offlineMsg;
        errEl.style.display = "block";
      }
      setExtensionLockedState(true);
      return;
    }

    setPopupBootBanner("hidden");
    const st = res.data;
    const hasSingleUserShape = Boolean(st && st.user_count === 0 && (st.mode === "single_user" || !st.mode));
    const computedSingleUser = Boolean(hasSingleUserShape && (st.exists === true || (st.exists === undefined && st.mode === "single_user")));
    isLocalVaultUninitialized = Boolean(hasSingleUserShape && st.exists === false);

    const statusExtSettings = res.extSettings ?? st?.extSettings;
    const statusPinConfigured = res.pinConfigured ?? st?.pinConfigured;
    const statusPinUnlockAvailable = res.pinUnlockAvailable ?? st?.pinUnlockAvailable;

    if (st && st.unlocked && !window._isExplicitlyLocked) {
      isSingleUserServer = computedSingleUser;
      setExtensionLockedState(false);
      if (statusExtSettings || typeof statusPinConfigured === "boolean" || typeof statusPinUnlockAvailable === "boolean") {
        applyExtSettingsResponse({
          settings: statusExtSettings,
          pinConfigured: statusPinConfigured,
          pinUnlockAvailable: statusPinUnlockAvailable
        });
      }
      const itemRequestVersion = vaultStateVersion;

      chrome.runtime.sendMessage({ action: "getItems" }, (itemRes) => {
        if (itemRequestVersion !== vaultStateVersion || popupVaultLocked) return;

        if (itemRes && itemRes.success) {
          allItems = itemRes.items || [];
          rebuildItemsIndex();
          renderAllItems(document.getElementById("searchInput").value);
          updateHealthMetrics();
          loadSyncStatus(true);

          // Stale-while-revalidate: quietly pull newer server blob (e.g. after Web App import/edit)
          chrome.runtime.sendMessage({ action: "refreshVaultFromServer" }, (refRes) => {
            if (chrome.runtime.lastError || !refRes) return;
            if (itemRequestVersion !== vaultStateVersion || popupVaultLocked) return;
            if (refRes.locked) {
              showUnlockError(refRes.error || extT("err_session_expired"));
              setExtensionLockedState(true);
              return;
            }
            if (refRes.success && refRes.changed && Array.isArray(refRes.items)) {
              allItems = refRes.items;
              rebuildItemsIndex();
              renderAllItems(document.getElementById("searchInput").value);
              updateHealthMetrics();
            }
          });
        } else {
          showUnlockError(itemRes?.error || extT("err_session_expired"));
          setExtensionLockedState(true);
        }
      });
    } else {
      isSingleUserServer = computedSingleUser;
      setExtensionLockedState(true);
      if (statusExtSettings || typeof statusPinConfigured === "boolean" || typeof statusPinUnlockAvailable === "boolean") {
        applyExtSettingsResponse({
          settings: statusExtSettings,
          pinConfigured: statusPinConfigured,
          pinUnlockAvailable: statusPinUnlockAvailable
        });
      }

      const bannerEl = document.getElementById("popupLockReasonBanner");
      if (bannerEl) {
        if (st?.lastLockReason === "auto_locked") {
          bannerEl.textContent = extT("lock_auto");
          bannerEl.style.display = "block";
        } else if (st?.lastLockReason === "key_rotated") {
          bannerEl.textContent = extT("lock_rotated");
          bannerEl.style.display = "block";
        } else {
          bannerEl.style.display = "none";
        }
      }

      if (isSingleUserServer && authMode === "unlock") {
        const acctBox = document.getElementById("rememberedAccountBox");
        const inputWrap = document.getElementById("usernameInputWrapper");
        if (acctBox) acctBox.style.display = "none";
        if (inputWrap) inputWrap.style.display = "none";
      } else if (isLocalVaultUninitialized && authMode === "unlock") {
        const acctBox = document.getElementById("rememberedAccountBox");
        const inputWrap = document.getElementById("usernameInputWrapper");
        if (acctBox) acctBox.style.display = "none";
        if (inputWrap) inputWrap.style.display = "block";
      }

      if (st?.zk_supported === false) {
        pinUnlockAvailableState = false;
        syncLockedUnlockView();
        showUnlockError(
          extT("err_unsupported_zk_server", { url: res?.serverUrl || currentConfiguredServerUrl }),
          { showServerSwitch: true }
        );
      } else {
        syncLockedUnlockView({ focus: true });
      }
    }
  });
}

// INITIALIZE EXTENSION POPUP
document.addEventListener("DOMContentLoaded", () => {
  const urlParams = getPopupSearchParams();
  initPopupLanguage();

  const handleLangFlip = () => setPopupLanguage(currentPopupLang === "en" ? "th" : "en");
  document.getElementById("btnPopupLangToggle")?.addEventListener("click", handleLangFlip);
  document.getElementById("btnLockedLangToggle")?.addEventListener("click", handleLangFlip);
  document.getElementById("settingLangSelect")?.addEventListener("change", (e) => setPopupLanguage(e.target.value));
  document.getElementById("btnRetryPopupStatus")?.addEventListener("click", () => {
    setPopupBootBanner("connecting", extT("server_connecting"));
    loadVaultData();
  });

  function togglePopupInputReveal(inputId, btnId) {
    const inp = document.getElementById(inputId);
    const btn = document.getElementById(btnId);
    if (!inp) return;
    const isPw = inp.type === "password";
    inp.type = isPw ? "text" : "password";
    if (btn) btn.textContent = extT(isPw ? "mask" : "reveal");
  }

  document.getElementById("popupRegWithRecoveryChk")?.addEventListener("change", async (e) => {
    const setup = document.getElementById("popupRegRecoverySetup");
    const disp = document.getElementById("popupRegRecoveryDisplay");
    if (!e.target.checked) {
      resetPopupRegRecoveryUi();
      return;
    }
    try {
      popupPendingRegRecoveryKey = await generateRecoveryKeyWithFallback();
      if (disp) { disp.value = popupPendingRegRecoveryKey; disp.type = "password"; }
      if (setup) setup.style.display = "block";
    } catch (err) {
      e.target.checked = false;
      showUnlockError(err.message || "Failed to generate recovery key");
    }
  });
  document.getElementById("btnTogglePopupRegRecReveal")?.addEventListener("click", () => togglePopupInputReveal("popupRegRecoveryDisplay", "btnTogglePopupRegRecReveal"));
  document.getElementById("btnCopyPopupRegRecKey")?.addEventListener("click", () => {
    if (popupPendingRegRecoveryKey) copyToClipboard(popupPendingRegRecoveryKey, extT("field_recovery_key_label"));
  });

  document.getElementById("btnTogglePopup2faMode")?.addEventListener("click", togglePopup2faMode);
  document.getElementById("btnTogglePopup2faBackupReveal")?.addEventListener("click", () => togglePopupInputReveal("popup2faBackupCode", "btnTogglePopup2faBackupReveal"));

  // Popup Account Recovery Flow
  let popupRecStep2KeyString = "";
  const resetPopupRecViewState = () => {
    popupRecStep2KeyString = "";
    ["popupRecUsername", "popupRecKeyInput", "popupRecNewPass", "popupRecConfirmPass", "popupRecNewKeyDisplay", "popupRecNewKeyVerifyInput"].forEach(id => {
      const el = document.getElementById(id);
      if (el) el.value = "";
    });
    const chk = document.getElementById("popupRecNewKeySavedChk");
    if (chk) chk.checked = false;
    const s1 = document.getElementById("popupRecStep1");
    const s2 = document.getElementById("popupRecStep2");
    const err = document.getElementById("popupRecError");
    if (s1) s1.style.display = "block";
    if (s2) s2.style.display = "none";
    if (err) { err.style.display = "none"; err.textContent = ""; }
  };

  document.getElementById("btnPopupForgotRecovery")?.addEventListener("click", () => {
    resetPopupRecViewState();
    const formEl = document.getElementById("popupUnlockForm");
    const recView = document.getElementById("popupRecoveryView");
    const uVal = (document.getElementById("popupUsername")?.value || document.getElementById("displayUsername")?.textContent || "").trim();
    const recUser = document.getElementById("popupRecUsername");
    if (recUser && uVal) recUser.value = uVal;
    if (formEl) formEl.style.display = "none";
    if (recView) recView.style.display = "block";
  });
  document.getElementById("btnCancelPopupRecovery")?.addEventListener("click", () => {
    resetPopupRecViewState();
    if (window.chrome?.runtime?.sendMessage) chrome.runtime.sendMessage({ action: "cancelRecoveryRestore" }, () => {});
    document.getElementById("popupRecoveryView").style.display = "none";
    document.getElementById("popupUnlockForm").style.display = "block";
    syncLockedUnlockView({ focus: true });
  });
  document.getElementById("btnTogglePopupRecReveal")?.addEventListener("click", () => togglePopupInputReveal("popupRecKeyInput", "btnTogglePopupRecReveal"));
  document.getElementById("btnTogglePopupRecNewReveal")?.addEventListener("click", () => togglePopupInputReveal("popupRecNewKeyDisplay", "btnTogglePopupRecNewReveal"));
  document.getElementById("btnCopyPopupRecNewKey")?.addEventListener("click", () => {
    if (popupRecStep2KeyString) copyToClipboard(popupRecStep2KeyString, extT("field_recovery_key_label"));
  });
  document.getElementById("btnPopupRecVerify")?.addEventListener("click", () => {
    const errEl = document.getElementById("popupRecError");
    if (errEl) errEl.style.display = "none";
    const uname = (document.getElementById("popupRecUsername")?.value || "").trim();
    const rkey = (document.getElementById("popupRecKeyInput")?.value || "").trim();
    const btn = document.getElementById("btnPopupRecVerify");
    if (!uname || !rkey) {
      if (errEl) { errEl.textContent = "Enter username and Recovery Key"; errEl.style.display = "block"; }
      return;
    }
    btn.disabled = true;
    chrome.runtime.sendMessage({ action: "startRecoveryRestore", username: uname, recoveryKeyString: rkey }, (res) => {
      btn.disabled = false;
      const rErr = chrome.runtime.lastError;
      if (rErr || !res?.success) {
        if (errEl) { errEl.textContent = rErr?.message || res?.error || "Verification failed"; errEl.style.display = "block"; }
        return;
      }
      document.getElementById("popupRecKeyInput").value = "";
      popupRecStep2KeyString = res.replacementRecoveryKeyString;
      const sumEl = document.getElementById("popupRecSummary");
      if (sumEl) sumEl.textContent = extT("rec_decrypted_summary", { count: res.item_count || 0 });
      const disp = document.getElementById("popupRecNewKeyDisplay");
      if (disp) { disp.value = popupRecStep2KeyString; disp.type = "password"; }
      document.getElementById("popupRecStep1").style.display = "none";
      document.getElementById("popupRecStep2").style.display = "block";
    });
  });
  document.getElementById("btnPopupRecComplete")?.addEventListener("click", () => {
    const errEl = document.getElementById("popupRecError");
    if (errEl) errEl.style.display = "none";
    const newPassword = document.getElementById("popupRecNewPass")?.value || "";
    const confirmPass = document.getElementById("popupRecConfirmPass")?.value || "";
    const saved = Boolean(document.getElementById("popupRecNewKeySavedChk")?.checked);
    const verifyTyped = (document.getElementById("popupRecNewKeyVerifyInput")?.value || "").replace(/\s+/g, "");
    if (newPassword.length < 12) {
      if (errEl) { errEl.textContent = extT("pw_min12"); errEl.style.display = "block"; }
      return;
    }
    if (newPassword !== confirmPass) {
      if (errEl) { errEl.textContent = extT("pw_mismatch"); errEl.style.display = "block"; }
      return;
    }
    if (!saved || verifyTyped !== popupRecStep2KeyString) {
      if (errEl) { errEl.textContent = extT("rec_confirm_err"); errEl.style.display = "block"; }
      return;
    }
    const btn = document.getElementById("btnPopupRecComplete");
    btn.disabled = true;
    chrome.runtime.sendMessage({ action: "completeRecoveryRestore", newPassword, replacementVerifyString: verifyTyped }, (res) => {
      btn.disabled = false;
      const rErr = chrome.runtime.lastError;
      if (rErr || !res?.success) {
        if (errEl) { errEl.textContent = rErr?.message || res?.error || "Restore failed"; errEl.style.display = "block"; }
        return;
      }
      resetPopupRecViewState();
      document.getElementById("popupRecoveryView").style.display = "none";
      document.getElementById("popupUnlockForm").style.display = "block";
      showToast(extT("rec_success"));
      if (res.unlocked) {
        completeAuthUnlockSuccess(res.data?.username || "");
      }
    });
  });

  // Extension Settings: Recovery Key & Backup Codes Handlers
  const startPopupRecSettingsFlow = async (mode) => {
    const errEl = document.getElementById("popupSettingsRecError");
    if (errEl) errEl.style.display = "none";
    popupSettingsRecMode = mode;
    try {
      popupSettingsRecKeyString = await generateRecoveryKeyWithFallback();
      const disp = document.getElementById("popupSettingsRecDisplay");
      if (disp) { disp.value = popupSettingsRecKeyString; disp.type = "password"; }
      document.getElementById("popupSettingsRecSavedChk").checked = false;
      document.getElementById("popupSettingsRecVerifyInput").value = "";
      document.getElementById("popupSettingsRecSetupPanel").style.display = "block";
    } catch (ex) {
      if (errEl) { errEl.textContent = ex.message; errEl.style.display = "block"; }
    }
  };
  document.getElementById("btnPopupEnrollRec")?.addEventListener("click", () => startPopupRecSettingsFlow("enroll"));
  document.getElementById("btnPopupRotateRec")?.addEventListener("click", () => startPopupRecSettingsFlow("rotate"));
  document.getElementById("btnTogglePopupSettingsRecReveal")?.addEventListener("click", () => togglePopupInputReveal("popupSettingsRecDisplay", "btnTogglePopupSettingsRecReveal"));
  document.getElementById("btnCopyPopupSettingsRec")?.addEventListener("click", () => {
    if (popupSettingsRecKeyString) copyToClipboard(popupSettingsRecKeyString, extT("field_recovery_key_label"));
  });
  document.getElementById("btnCancelPopupSettingsRec")?.addEventListener("click", () => {
    popupSettingsRecMode = null;
    popupSettingsRecKeyString = "";
    document.getElementById("popupSettingsRecSetupPanel").style.display = "none";
  });
  document.getElementById("btnConfirmPopupSettingsRec")?.addEventListener("click", () => {
    const errEl = document.getElementById("popupSettingsRecError");
    if (errEl) errEl.style.display = "none";
    const saved = Boolean(document.getElementById("popupSettingsRecSavedChk")?.checked);
    const typed = (document.getElementById("popupSettingsRecVerifyInput")?.value || "").replace(/\s+/g, "");
    if (!saved || typed !== popupSettingsRecKeyString) {
      if (errEl) { errEl.textContent = extT("rec_confirm_err"); errEl.style.display = "block"; }
      return;
    }
    const action = popupSettingsRecMode === "rotate" ? "rotateRecovery" : "enrollRecovery";
    const btn = document.getElementById("btnConfirmPopupSettingsRec");
    btn.disabled = true;
    chrome.runtime.sendMessage({ action, recoveryKeyString: popupSettingsRecKeyString }, (res) => {
      btn.disabled = false;
      const rErr = chrome.runtime.lastError;
      if (rErr || !res?.success) {
        if (errEl) { errEl.textContent = rErr?.message || res?.error || "Operation failed"; errEl.style.display = "block"; }
        return;
      }
      popupSettingsRecMode = null;
      popupSettingsRecKeyString = "";
      document.getElementById("popupSettingsRecSetupPanel").style.display = "none";
      popupRecoveryState = res.state || popupRecoveryState;
      renderPopupRecoveryBadges();
      showToast(extT(action === "rotateRecovery" ? "rec_rotated_toast" : "rec_enrolled_toast"));
    });
  });
  document.getElementById("btnPopupRevokeRec")?.addEventListener("click", () => {
    const errEl = document.getElementById("popupSettingsRecError");
    if (errEl) errEl.style.display = "none";
    chrome.runtime.sendMessage({ action: "revokeRecovery" }, (res) => {
      const rErr = chrome.runtime.lastError;
      if (rErr || !res?.success) {
        if (errEl) { errEl.textContent = rErr?.message || res?.error || "Failed to revoke"; errEl.style.display = "block"; }
        return;
      }
      popupRecoveryState = res.state || popupRecoveryState;
      renderPopupRecoveryBadges();
      showToast(extT("rec_revoked_toast"));
    });
  });
  document.getElementById("btnPopupStageBackupCodes")?.addEventListener("click", () => {
    const errEl = document.getElementById("popupSettingsRecError");
    if (errEl) errEl.style.display = "none";
    chrome.runtime.sendMessage({ action: "stageBackupCodes" }, (res) => {
      const rErr = chrome.runtime.lastError;
      if (rErr || !res?.success) {
        if (errEl) { errEl.textContent = rErr?.message || res?.error || "Failed to stage backup codes"; errEl.style.display = "block"; }
        return;
      }
      popupStagedBackup = { set_id: res.set_id, codes: res.codes || [] };
      popupBackupRevealed = false;
      document.getElementById("popupSettingsBakVerifyInput").value = "";
      document.getElementById("popupSettingsBakStagePanel").style.display = "block";
      renderPopupBackupCodesList();
      if (res.state) { popupRecoveryState = res.state; renderPopupRecoveryBadges(); }
    });
  });
  document.getElementById("btnTogglePopupBakReveal")?.addEventListener("click", () => {
    popupBackupRevealed = !popupBackupRevealed;
    renderPopupBackupCodesList();
  });
  document.getElementById("btnCopyPopupBakAll")?.addEventListener("click", () => {
    if (!popupStagedBackup?.codes) return;
    copyToClipboard(popupStagedBackup.codes.map((c, i) => `${i + 1}. ${c.codeString}`).join("\n"), extT("field_bak_label"));
  });
  document.getElementById("btnActivatePopupBakStage")?.addEventListener("click", () => {
    if (!popupStagedBackup) return;
    const errEl = document.getElementById("popupSettingsRecError");
    if (errEl) errEl.style.display = "none";
    const backupCodeString = (document.getElementById("popupSettingsBakVerifyInput")?.value || "").trim();
    const btn = document.getElementById("btnActivatePopupBakStage");
    btn.disabled = true;
    chrome.runtime.sendMessage({ action: "activateBackupCodes", setId: popupStagedBackup.set_id, backupCodeString }, (res) => {
      btn.disabled = false;
      const rErr = chrome.runtime.lastError;
      if (rErr || !res?.success) {
        if (errEl) { errEl.textContent = rErr?.message || res?.error || "Activation failed"; errEl.style.display = "block"; }
        return;
      }
      popupStagedBackup = null;
      popupBackupRevealed = false;
      document.getElementById("popupSettingsBakStagePanel").style.display = "none";
      document.getElementById("popupSettingsBakList").innerHTML = "";
      document.getElementById("popupSettingsBakVerifyInput").value = "";
      popupRecoveryState = res.state || popupRecoveryState;
      renderPopupRecoveryBadges();
      showToast(extT("bak_activated_toast"));
    });
  });
  document.getElementById("btnCancelPopupBakStage")?.addEventListener("click", () => {
    const setId = popupStagedBackup?.set_id || "";
    popupStagedBackup = null;
    popupBackupRevealed = false;
    document.getElementById("popupSettingsBakStagePanel").style.display = "none";
    document.getElementById("popupSettingsBakList").innerHTML = "";
    document.getElementById("popupSettingsBakVerifyInput").value = "";
    if (setId) {
      chrome.runtime.sendMessage({ action: "cancelBackupCodes", setId }, () => loadExtensionRecoverySettings());
    }
  });

  function updateServerUrlUI(sUrl) {
    if (isSafeHttpUrl(sUrl)) {
      currentConfiguredServerUrl = String(sUrl).trim().replace(/\/+$/, "");
    }
    const lbl = document.getElementById("currentServerLabel");
    if (lbl) lbl.textContent = sUrl;
    const inp = document.getElementById("settingServerUrl");
    if (inp) inp.value = sUrl;
    const lockedInp = document.getElementById("lockedServerUrlInput");
    if (lockedInp) lockedInp.value = sUrl;
    const linkApp = document.getElementById("linkOpenApp");
    if (linkApp && isSafeHttpUrl(sUrl)) linkApp.href = sUrl;
    const linkSettings = document.getElementById("linkOpenAppSettings");
    if (linkSettings && isSafeHttpUrl(sUrl)) linkSettings.href = sUrl;
    const migrateHref = buildMigrateLegacyUrl(sUrl);
    const linkLegacy = document.getElementById("linkLegacyUpgrade");
    if (linkLegacy && migrateHref) linkLegacy.href = migrateHref;
    const linkLockedLegacy = document.getElementById("linkLockedMigrateLegacy");
    if (linkLockedLegacy && migrateHref) linkLockedLegacy.href = migrateHref;
  }

  window.updateAccountUI = function(savedUsername) {
    const acctBox = document.getElementById("rememberedAccountBox");
    const inputWrap = document.getElementById("usernameInputWrapper");
    const nameSpan = document.getElementById("displayUsername");
    const uInp = document.getElementById("popupUsername");
    const subTitle = document.getElementById("unlockSubtitle");
    const passInp = document.getElementById("popupMasterPass");

    const canAutoFocusUnlock = () => {
      if (!popupVaultLocked || authMode !== "unlock" || isPinUnlockVisible()) return false;
      const ae = document.activeElement;
      return !ae || ae === document.body || ae === document.getElementById("btnSwitchAccount");
    };

    if (savedUsername && savedUsername.trim()) {
      if (acctBox) acctBox.style.display = "flex";
      if (inputWrap) inputWrap.style.display = "none";
      if (nameSpan) nameSpan.textContent = savedUsername.trim();
      if (uInp) uInp.value = savedUsername.trim();
      if (subTitle && !isPinUnlockVisible()) subTitle.textContent = extT("unlock_sub_remembered");
      if (passInp && canAutoFocusUnlock()) passInp.focus();
    } else {
      if (acctBox) acctBox.style.display = "none";
      if (inputWrap) inputWrap.style.display = "block";
      if (subTitle && !isPinUnlockVisible()) subTitle.textContent = extT(isLocalVaultUninitialized ? "local_uninitialized_hint" : "unlock_sub_multi");
      if (uInp && canAutoFocusUnlock()) uInp.focus();
    }
  };

  // Restore remembered username (guarded against single-user mode)
  if (window.chrome?.storage?.local) {
    chrome.storage.local.get("lastUsername", (data) => {
      if (authMode === "unlock" && !isSingleUserServer && !isLocalVaultUninitialized) {
        window.updateAccountUI(data?.lastUsername || "");
      }
    });
  } else {
    window.updateAccountUI("");
  }

  // Switch account button handler
  const btnSwitch = document.getElementById("btnSwitchAccount");
  if (btnSwitch) {
    btnSwitch.addEventListener("click", () => {
      clearSensitiveAuthInputs();
      hideUnlockNotices();
      const acctBox = document.getElementById("rememberedAccountBox");
      const inputWrap = document.getElementById("usernameInputWrapper");
      const uInp = document.getElementById("popupUsername");
      if (acctBox) acctBox.style.display = "none";
      if (inputWrap) inputWrap.style.display = "block";
      if (uInp) {
        uInp.focus();
        uInp.select();
      }
    });
  }

  // Create Account / Back to Unlock toggle & Cancel 2FA
  const btnToggleAuthMode = document.getElementById("btnToggleAuthMode");
  if (btnToggleAuthMode) {
    btnToggleAuthMode.addEventListener("click", () => {
      setAuthMode(authMode === "register" ? "unlock" : "register");
    });
  }

  const btnCancel2fa = document.getElementById("btnCancel2fa");
  if (btnCancel2fa) {
    btnCancel2fa.addEventListener("click", () => {
      clearSensitiveAuthInputs();
      hideUnlockNotices();
      document.getElementById("popupMasterPass")?.focus();
    });
  }

  // Load & bind Extension Settings (Auto-Lock, Lock Mode, Quick PIN, Autofill Display, Suppressed Sites)
  loadExtSettings();

  const settingAutoLockEnabled = document.getElementById("settingAutoLockEnabled");
  if (settingAutoLockEnabled) {
    settingAutoLockEnabled.addEventListener("change", () => {
      const enabled = Boolean(settingAutoLockEnabled.checked);
      extSettingsState.autoLockEnabled = enabled;
      syncAutoLockTimeoutUI();
      updateExtSettingsPatch(
        { autoLockEnabled: enabled },
        { successToast: extT(enabled ? "autolock_enabled_toast" : "autolock_disabled_toast") }
      );
    });
  }

  const settingAutoLockMins = document.getElementById("settingAutoLockMins");
  if (settingAutoLockMins) {
    settingAutoLockMins.addEventListener("change", () => {
      const rawVal = settingAutoLockMins.value;
      const customRow = document.getElementById("customAutoLockRow");
      const customInp = document.getElementById("settingAutoLockCustomMins");

      if (rawVal === "custom") {
        if (customRow) customRow.style.display = "flex";
        if (customInp) {
          const cur = Number(extSettingsState.autoLockMins);
          customInp.value = Number.isInteger(cur) && cur >= 1 && cur <= 1440 ? String(cur) : "15";
          customInp.focus();
          customInp.select?.();
        }
        return;
      }

      if (customRow) customRow.style.display = "none";
      const val = Number(rawVal);
      if (val === 1) {
        updateExtSettingsPatch(
          { autoLockMins: 1, autoLockEnabled: true },
          { successToast: extT("autolock_set_toast", { mins: 1 }) }
        );
        return;
      }

      if (!window.chrome?.runtime?.sendMessage) return;
      chrome.runtime.sendMessage({ action: "setAutoLockMins", autoLockMins: val }, (res) => {
        const runtimeErr = chrome.runtime.lastError;
        if (runtimeErr || !res || !res.success) {
          showToast(res?.error || runtimeErr?.message || extT("autolock_update_failed"), true);
          loadExtSettings();
          return;
        }
        extSettingsState.autoLockMins = val;
        if (extSettingsSupported && val > 0) {
          chrome.runtime.sendMessage({ action: "updateExtSettings", settings: { autoLockMins: val } }, (syncRes) => {
            if (!chrome.runtime.lastError && syncRes?.success) applyExtSettingsResponse(syncRes);
          });
        }
        showToast(val === 0 ? extT("autolock_restart_toast") : extT("autolock_set_toast", { mins: val }));
      });
    });
  }

  const submitCustomAutoLock = () => {
    const customInp = document.getElementById("settingAutoLockCustomMins");
    const raw = (customInp?.value || "").trim();
    const val = Number(raw);
    if (!raw || !Number.isInteger(val) || val < 1 || val > 1440) {
      showToast(extT("autolock_custom_invalid"), true);
      customInp?.classList.add("input-error");
      customInp?.focus();
      return;
    }
    customInp?.classList.remove("input-error");
    updateExtSettingsPatch(
      { autoLockMins: val, autoLockEnabled: true },
      { successToast: extT("autolock_set_toast", { mins: val }) }
    );
  };
  document.getElementById("btnSaveCustomAutoLock")?.addEventListener("click", submitCustomAutoLock);
  document.getElementById("settingAutoLockCustomMins")?.addEventListener("input", (e) => {
    e.target.classList.remove("input-error");
  });
  document.getElementById("settingAutoLockCustomMins")?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      submitCustomAutoLock();
    }
  });

  const settingLockMode = document.getElementById("settingLockMode");
  if (settingLockMode) {
    settingLockMode.addEventListener("change", () => {
      const modeVal = settingLockMode.value === "pin" ? "pin" : "master";
      updateExtSettingsPatch(
        { lockMode: modeVal },
        {
          onDone: (ok, res) => {
            if (!ok) {
              if (modeVal === "pin") document.getElementById("inputPinNew")?.focus();
              return;
            }
            if (modeVal === "pin" && !pinConfiguredState && !res?.pinConfigured) {
              showToast(extT("pin_need_setup_hint"));
              document.getElementById("inputPinNew")?.focus();
            } else {
              showToast(extT("lock_mode_updated_toast"));
            }
          }
        }
      );
    });
  }

  const btnSavePin = document.getElementById("btnSavePin");
  const inputPinNew = document.getElementById("inputPinNew");
  const inputPinConfirm = document.getElementById("inputPinConfirm");
  if (inputPinNew) inputPinNew.addEventListener("input", () => inputPinNew.classList.remove("input-error"));
  if (inputPinConfirm) inputPinConfirm.addEventListener("input", () => inputPinConfirm.classList.remove("input-error"));

  if (btnSavePin) {
    btnSavePin.addEventListener("click", () => {
      if (pinActionInFlight) return;
      const pin = (inputPinNew?.value || "").trim();
      const confirmPin = (inputPinConfirm?.value || "").trim();
      inputPinNew?.classList.remove("input-error");
      inputPinConfirm?.classList.remove("input-error");

      if (!/^\d{4,8}$/.test(pin)) {
        showToast(extT("pin_invalid_format"), true);
        inputPinNew?.classList.add("input-error");
        inputPinNew?.focus();
        return;
      }
      if (pin !== confirmPin) {
        showToast(extT("pin_mismatch"), true);
        inputPinConfirm?.classList.add("input-error");
        inputPinConfirm?.focus();
        return;
      }
      if (!window.chrome?.runtime?.sendMessage || isPreviewMode()) {
        if (inputPinNew) inputPinNew.value = "";
        if (inputPinConfirm) inputPinConfirm.value = "";
        pinConfiguredState = true;
        syncPinStatusBadgeUI();
        showToast(extT("pin_saved_toast"));
        return;
      }

      pinActionInFlight = true;
      btnSavePin.disabled = true;
      btnSavePin.textContent = extT("pin_saving_btn");
      chrome.runtime.sendMessage({ action: "setPinLock", pin }, (res) => {
        pinActionInFlight = false;
        btnSavePin.disabled = false;
        btnSavePin.textContent = extT("pin_save_btn");
        const runtimeErr = chrome.runtime.lastError;
        if (runtimeErr || !res || !res.success) {
          showToast(res?.error || runtimeErr?.message || extT("settings_update_failed"), true);
          return;
        }
        if (inputPinNew) inputPinNew.value = "";
        if (inputPinConfirm) inputPinConfirm.value = "";
        applyExtSettingsResponse(res);
        showToast(extT("pin_saved_toast"));
      });
    });
  }

  const btnClearPin = document.getElementById("btnClearPin");
  if (btnClearPin) {
    btnClearPin.addEventListener("click", () => {
      if (pinActionInFlight) return;
      if (inputPinNew) inputPinNew.value = "";
      if (inputPinConfirm) inputPinConfirm.value = "";
      if (!window.chrome?.runtime?.sendMessage || isPreviewMode()) {
        pinConfiguredState = false;
        pinUnlockAvailableState = false;
        extSettingsState.lockMode = "master";
        syncExtSettingsUI();
        showToast(extT("pin_cleared_toast"));
        return;
      }

      pinActionInFlight = true;
      btnClearPin.disabled = true;
      chrome.runtime.sendMessage({ action: "clearPinLock" }, (res) => {
        pinActionInFlight = false;
        btnClearPin.disabled = false;
        const runtimeErr = chrome.runtime.lastError;
        if (runtimeErr || !res || !res.success) {
          showToast(res?.error || runtimeErr?.message || extT("settings_update_failed"), true);
          return;
        }
        applyExtSettingsResponse(res);
        showToast(extT("pin_cleared_toast"));
      });
    });
  }

  [
    ["settingShowAutofillIcon", "showAutofillIcon"],
    ["settingShowAutofillDropdown", "showAutofillDropdown"],
    ["settingShowSaveBanner", "showSaveBanner"],
    ["settingShowInlineToast", "showInlineToast"],
    ["settingEnablePasskeys", "enablePasskeys"]
  ].forEach(([elId, settingKey]) => {
    const chk = document.getElementById(elId);
    if (!chk) return;
    chk.addEventListener("change", () => {
      const checked = Boolean(chk.checked);
      updateExtSettingsPatch(
        { [settingKey]: checked },
        { successToast: extT("settings_updated_toast") }
      );
    });
  });

  const btnClearNeverSave = document.getElementById("btnClearNeverSaveOrigins");
  if (btnClearNeverSave) {
    btnClearNeverSave.addEventListener("click", () => {
      if (!window.chrome?.runtime?.sendMessage || isPreviewMode()) {
        neverSaveOriginsState = [];
        renderNeverSaveOriginsList();
        showToast(extT("never_save_cleared_toast"));
        return;
      }
      btnClearNeverSave.disabled = true;
      chrome.runtime.sendMessage({ action: "clearNeverSaveOrigins" }, (res) => {
        btnClearNeverSave.disabled = false;
        const runtimeErr = chrome.runtime.lastError;
        if (runtimeErr || !res || !res.success) {
          showToast(res?.error || runtimeErr?.message || extT("settings_update_failed"), true);
          return;
        }
        neverSaveOriginsState = Array.isArray(res.origins) ? res.origins : [];
        renderNeverSaveOriginsList();
        showToast(extT("never_save_cleared_toast"));
      });
    });
  }

  // Load configured server URL
  if (window.chrome?.runtime?.sendMessage) {
    chrome.runtime.sendMessage({ action: "getServerUrl" }, (res) => {
      if (res && res.serverUrl) {
        updateServerUrlUI(res.serverUrl);
      }
    });
  }

  // Server setting controls (shared between Settings tab & Locked-view Server Switcher)
  function applyServerUrlSetting(val, successMsg) {
    window._isExplicitlyLocked = false;
    hideUnlockNotices();
    clearSensitiveAuthInputs();
    if (window.chrome?.runtime?.sendMessage) {
      setExtensionLockedState(true);
      chrome.runtime.sendMessage({ action: "setServerUrl", serverUrl: val }, (res) => {
        const runtimeErr = chrome.runtime.lastError;
        if (runtimeErr || !res || !res.success) {
          showToast(res?.error || runtimeErr?.message || extT("invalid_server_url"), true);
          loadVaultData();
          return;
        }
        updateServerUrlUI(res.serverUrl);
        setLockedServerSwitchOpen(false);
        showToast(successMsg || extT("server_updated_toast", { url: res.serverUrl }));
        loadVaultData();
      });
    } else {
      updateServerUrlUI(val);
      setLockedServerSwitchOpen(false);
      showToast(successMsg || extT("server_updated_toast", { url: val }));
    }
  }

  function bindServerSwitchControls({ inputId, saveBtnId, cloudBtnId, localBtnId }) {
    document.getElementById(saveBtnId)?.addEventListener("click", () => {
      const val = (document.getElementById(inputId)?.value || "").trim();
      if (!val) return;
      applyServerUrlSetting(val);
    });
    document.getElementById(cloudBtnId)?.addEventListener("click", () => {
      const val = "https://au1password.onrender.com";
      const inp = document.getElementById(inputId);
      if (inp) inp.value = val;
      applyServerUrlSetting(val, extT("switched_cloud_toast"));
    });
    document.getElementById(localBtnId)?.addEventListener("click", () => {
      const val = "http://127.0.0.1:8765";
      const inp = document.getElementById(inputId);
      if (inp) inp.value = val;
      applyServerUrlSetting(val, extT("switched_local_toast"));
    });
  }

  bindServerSwitchControls({
    inputId: "settingServerUrl",
    saveBtnId: "btnSaveServerUrl",
    cloudBtnId: "btnPresetCloud",
    localBtnId: "btnPresetLocal"
  });
  bindServerSwitchControls({
    inputId: "lockedServerUrlInput",
    saveBtnId: "btnLockedSaveServerUrl",
    cloudBtnId: "btnLockedPresetCloud",
    localBtnId: "btnLockedPresetLocal"
  });

  document.getElementById("btnToggleLockedServerSwitch")?.addEventListener("click", () => {
    const box = document.getElementById("lockedServerSwitchBox");
    setLockedServerSwitchOpen(!(box && box.style.display === "block"));
  });
  document.getElementById("btnBootSwitchServer")?.addEventListener("click", () => {
    setLockedServerSwitchOpen(true);
    document.getElementById("lockedServerUrlInput")?.focus();
  });

  // Tab switching buttons
  document.querySelectorAll(".tab-btn").forEach(btn => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  // Category filter pills
  document.querySelectorAll(".pill-btn").forEach(pill => {
    pill.addEventListener("click", () => {
      document.querySelectorAll(".pill-btn").forEach(p => p.classList.remove("active"));
      pill.classList.add("active");
      activeCategory = pill.dataset.category;
      renderAllItems(document.getElementById("searchInput").value);
    });
  });

  function applyActiveTabUrl(rawUrl) {
    if (!rawUrl) {
      document.getElementById("activeSiteHost").textContent = "Desktop";
      return;
    }
    try {
      currentFullUrl = rawUrl;
      const u = new URL(rawUrl);
      currentHost = u.hostname.toLowerCase();
      document.getElementById("activeSiteHost").textContent = currentHost;
    } catch (e) {
      document.getElementById("activeSiteHost").textContent = "Local / System Page";
    }
  }

  // Query active tab URL & Host (supports ?from=dropdown&tabId= when opened in auxiliary popup window)
  const fromDropdown = urlParams.get("from") === "dropdown";
  const tabIdParam = Number(urlParams.get("tabId"));
  if (fromDropdown && Number.isInteger(tabIdParam) && tabIdParam > 0 && window.chrome?.tabs?.get) {
    targetAutofillTabId = tabIdParam;
    chrome.tabs.get(tabIdParam, (tab) => {
      if (!chrome.runtime?.lastError && tab?.url) {
        applyActiveTabUrl(tab.url);
      } else {
        document.getElementById("activeSiteHost").textContent = "Local / System Page";
      }
      loadVaultData();
    });
  } else if (window.chrome?.tabs?.query) {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      applyActiveTabUrl(tabs?.[0]?.url || "");
      loadVaultData();
    });
  } else {
    currentHost = urlParams.get("host") || "online.kasikornbank.com";
    currentFullUrl = "https://online.kasikornbank.com/login";
    document.getElementById("activeSiteHost").textContent = currentHost;
    loadVaultData();
  }

  // Quick PIN unlock handlers
  const pinUnlockForm = document.getElementById("pinUnlockForm");
  const pinUnlockInput = document.getElementById("pinUnlockInput");
  const btnUnlockWithPin = document.getElementById("btnUnlockWithPin");
  const btnSwitchToMaster = document.getElementById("btnSwitchToMasterPassword");
  if (pinUnlockForm) {
    pinUnlockForm.addEventListener("submit", handlePinUnlock);
  }
  if (btnUnlockWithPin) {
    btnUnlockWithPin.addEventListener("click", (e) => {
      e.preventDefault();
      handlePinUnlock();
    });
  }
  if (pinUnlockInput) {
    pinUnlockInput.addEventListener("input", () => {
      pinUnlockInput.classList.remove("input-error");
      showPinUnlockError("");
    });
  }
  if (btnSwitchToMaster) {
    btnSwitchToMaster.addEventListener("click", () => {
      userChoseMasterPassword = true;
      clearSensitiveAuthInputs();
      hideUnlockNotices();
      syncLockedUnlockView({ focus: true });
    });
  }

  // Master password unlock form
  const popupUsername = document.getElementById("popupUsername");
  const popupMasterPass = document.getElementById("popupMasterPass");
  const popupConfirmPass = document.getElementById("popupConfirmPass");
  document.getElementById("popupUnlockForm").addEventListener("submit", handlePopupUnlock);
  window.addEventListener("pagehide", clearSensitiveAuthInputs);
  window.addEventListener("unload", clearSensitiveAuthInputs);
  if (popupUsername) {
    popupUsername.addEventListener("input", () => {
      popupUsername.classList.remove("input-error");
      hideUnlockNotices();
    });
  }
  if (popupMasterPass) {
    popupMasterPass.addEventListener("input", () => {
      popupMasterPass.classList.remove("input-error");
      hideUnlockNotices();
    });
  }
  if (popupConfirmPass) {
    popupConfirmPass.addEventListener("input", () => {
      popupConfirmPass.classList.remove("input-error");
      hideUnlockNotices();
    });
  }

  // Quick Lock button
  document.getElementById("btnQuickLock").addEventListener("click", handleLockVault);
  document.getElementById("btnLockVaultNow").addEventListener("click", handleLockVault);

  // New Item button
  document.getElementById("btnNewItem").addEventListener("click", () => openItemEditor(null));

  // Search input & Clear (debounced ~80ms with renderSeq cancellation)
  const searchInput = document.getElementById("searchInput");
  const btnClearSearch = document.getElementById("btnClearSearch");

  searchInput.addEventListener("input", (e) => {
    const val = e.target.value;
    btnClearSearch.style.display = val ? "block" : "none";
    if (searchDebounceTimer) clearTimeout(searchDebounceTimer);
    searchDebounceTimer = setTimeout(() => {
      searchDebounceTimer = null;
      renderAllItems(val);
    }, 80);
  });

  btnClearSearch.addEventListener("click", () => {
    if (searchDebounceTimer) {
      clearTimeout(searchDebounceTimer);
      searchDebounceTimer = null;
    }
    searchInput.value = "";
    btnClearSearch.style.display = "none";
    renderAllItems("");
    searchInput.focus();
  });

  // Drawer Back & Close
  document.getElementById("btnDrawerBack").addEventListener("click", closeItemEditor);

  // Drawer Form Save
  document.getElementById("itemEditForm").addEventListener("submit", handleSaveItem);
  document.getElementById("btnDrawerSaveTop").addEventListener("click", () => {
    document.getElementById("itemEditForm").requestSubmit();
  });

  // Drawer Form Delete
  document.getElementById("btnDrawerDelete").addEventListener("click", handleDeleteItem);

  // Password Visibility Toggle Eye
  document.getElementById("btnToggleEditPassEye").addEventListener("click", () => {
    isPasswordVisible = !isPasswordVisible;
    const passInput = document.getElementById("editPassword");
    passInput.type = isPasswordVisible ? "text" : "password";
  });

  // Copy buttons in Drawer
  document.getElementById("btnCopyEditUser").addEventListener("click", () => {
    copyToClipboard(document.getElementById("editUsername").value, extT("field_username_label"));
  });

  document.getElementById("btnCopyEditPass").addEventListener("click", () => {
    copyToClipboard(document.getElementById("editPassword").value, extT("field_pw_label"));
  });

  document.getElementById("btnOpenEditUrl").addEventListener("click", () => {
    const raw = (document.getElementById("editUrl").value || "").trim();
    if (!raw) return;
    try {
      const isHostPort = /^[a-zA-Z][a-zA-Z0-9+.-]*:\d+(?:[/?#]|$)/.test(raw);
      const hasScheme = !isHostPort && /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(raw);
      const parsed = new URL(hasScheme ? raw : `https://${raw}`);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        showToast(extT("err_http_url_only"), true);
        return;
      }
      window.open(parsed.href, "_blank", "noopener,noreferrer");
    } catch (e) {
      showToast(extT("err_invalid_url"), true);
    }
  });

  document.getElementById("btnCopyEditTotp").addEventListener("click", async () => {
    const secret = document.getElementById("editTotp").value;
    const td = await getTotp(secret);
    if (td) copyToClipboard(td.otp, extT("field_2fa_label"));
  });

  // Inline Password Generator in Drawer
  document.getElementById("btnGenInlinePass").addEventListener("click", () => {
    const newPass = generateThaiMnemonicCode(false, true).code;
    document.getElementById("editPassword").value = newPass;
    document.getElementById("editPassword").type = "text";
    isPasswordVisible = true;
    showToast(extT("gen_thai_pw_toast"));
  });

  // Drawer TOTP reveal & live listener
  document.getElementById("btnToggleEditTotpEye").addEventListener("click", () => {
    isTotpSecretVisible = !isTotpSecretVisible;
    const inp = document.getElementById("editTotp");
    const btn = document.getElementById("btnToggleEditTotpEye");
    if (inp) inp.type = isTotpSecretVisible ? "text" : "password";
    if (btn) btn.textContent = extT(isTotpSecretVisible ? "mask" : "reveal");
  });

  document.getElementById("btnToggleDrawerTotpCode").addEventListener("click", () => {
    isDrawerTotpCodeVisible = !isDrawerTotpCodeVisible;
    updateDrawerTotpPreview(document.getElementById("editTotp")?.value.trim() || "");
  });

  document.getElementById("editTotp").addEventListener("input", (e) => {
    updateDrawerTotpPreview(e.target.value.trim());
  });

  // GENERATOR TAB CONTROLS
  const tabModeThai = document.getElementById("tabModeThai");
  const tabModeStd = document.getElementById("tabModeStd");
  const tabModePin = document.getElementById("tabModePin");
  const thaiControls = document.getElementById("thaiControls");
  const stdControls = document.getElementById("stdControls");
  const pinControls = document.getElementById("pinControls");

  tabModeThai.addEventListener("click", () => {
    genCurrentMode = "thai";
    tabModeThai.classList.add("active");
    tabModeStd.classList.remove("active");
    tabModePin.classList.remove("active");
    thaiControls.style.display = "flex";
    stdControls.style.display = "none";
    pinControls.style.display = "none";
    refreshGenOutput();
  });

  tabModeStd.addEventListener("click", () => {
    genCurrentMode = "std";
    tabModeStd.classList.add("active");
    tabModeThai.classList.remove("active");
    tabModePin.classList.remove("active");
    thaiControls.style.display = "none";
    stdControls.style.display = "flex";
    pinControls.style.display = "none";
    refreshGenOutput();
  });

  tabModePin.addEventListener("click", () => {
    genCurrentMode = "pin";
    tabModePin.classList.add("active");
    tabModeThai.classList.remove("active");
    tabModeStd.classList.remove("active");
    thaiControls.style.display = "none";
    stdControls.style.display = "none";
    pinControls.style.display = "flex";
    refreshGenOutput();
  });

  document.getElementById("btnGenerateThai").addEventListener("click", () => refreshGenOutput(true));
  document.getElementById("btnGenRefresh").addEventListener("click", () => refreshGenOutput(true));

  document.getElementById("stdLengthSlider").addEventListener("input", (e) => {
    document.getElementById("stdLengthVal").textContent = e.target.value;
    refreshGenOutput();
  });

  ["chkUpper", "chkLower", "chkNumbers", "chkSymbols"].forEach(id => {
    document.getElementById(id).addEventListener("change", () => refreshGenOutput());
  });

  document.getElementById("pinLengthSlider").addEventListener("input", (e) => {
    document.getElementById("pinLengthVal").textContent = e.target.value;
    refreshGenOutput();
  });

  document.getElementById("btnGenerateStd").addEventListener("click", () => refreshGenOutput());
  document.getElementById("btnGeneratePin").addEventListener("click", () => refreshGenOutput());

  document.getElementById("btnGenCopy").addEventListener("click", () => {
    const val = document.getElementById("genResultOutput").value;
    copyToClipboard(val, extT("field_gen_pw_label"));
  });

  // Shortcut from Generator -> Create Item
  document.getElementById("btnUsePassInNewItem").addEventListener("click", () => {
    const generatedPass = document.getElementById("genResultOutput").value;
    switchTab("vault");
    openItemEditor(null);
    const passEl = document.getElementById("editPassword");
    passEl.value = generatedPass;
    passEl.type = "text";
    isPasswordVisible = true;
  });

  // SYNC TAB BUTTONS
  document.getElementById("btnSyncPush").addEventListener("click", triggerSyncPush);
  document.getElementById("btnSyncPull").addEventListener("click", () => triggerSyncPull(false));

  // Re-compute TOTPs every second only when unlocked and visible/unmasked
  setInterval(() => {
    if (popupVaultLocked || document.body.classList.contains("vault-locked")) return;
    if (revealedTotpIds.size > 0) {
      updateAllTotpTimers();
    }
    const drawer = document.getElementById("itemEditDrawer");
    if (drawer && drawer.style.display && drawer.style.display !== "none") {
      const currentDrawerSecret = document.getElementById("editTotp")?.value.trim();
      if (currentDrawerSecret) {
        updateDrawerTotpPreview(currentDrawerSecret);
      }
    }
  }, 1000);

  // Strict Event Interception & Focus Trap while vault is locked (Prevents click/tap bleed-through on sticky/fixed elements)
  ["click", "mousedown", "pointerdown", "touchstart"].forEach(evtName => {
    document.addEventListener(evtName, (e) => {
      if (document.body.classList.contains("vault-locked")) {
        const lockedView = document.getElementById("lockedView");
        if (lockedView && !lockedView.contains(e.target)) {
          e.preventDefault();
          e.stopPropagation();
          e.stopImmediatePropagation();
          focusActiveUnlockInput();
        }
      }
    }, true);
  });

  window.addEventListener("keydown", (e) => {
    if (document.body.classList.contains("vault-locked")) {
      const lockedView = document.getElementById("lockedView");
      if (lockedView) {
        if (e.key === "Escape") {
          e.preventDefault();
          e.stopPropagation();
        }
        if (e.key === "Tab") {
          const allFocusable = Array.from(lockedView.querySelectorAll('input, button, [tabindex]:not([tabindex="-1"])'));
          const focusable = allFocusable.filter(el => !el.disabled && el.offsetParent !== null);
          if (focusable.length > 0) {
            const first = focusable[0];
            const last = focusable[focusable.length - 1];
            if (e.shiftKey && document.activeElement === first) {
              e.preventDefault();
              last.focus();
            } else if (!e.shiftKey && document.activeElement === last) {
              e.preventDefault();
              first.focus();
            }
          }
        }
        if (!lockedView.contains(document.activeElement)) {
          focusActiveUnlockInput();
        }
      }
    }
  }, true);
});
