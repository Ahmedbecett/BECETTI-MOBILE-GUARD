# BECETTI MOBILE GUARD — Privacy Policy / سياسة الخصوصية / Politique de confidentialité

Last updated: 2026-12-21 · Developer: Ahmed Becetti

BECETTI MOBILE GUARD is an Android security app. This policy describes exactly
what the app does and does not do. The same commitments are enforced in code
(manifest permissions, on-device engines, local-only storage).

## What the app NEVER does

- ❌ Never requests, collects, stores or transmits your **banking password,
  Edahabia PIN, card CVV, or OTP codes**.
- ❌ Never reads your SMS inbox secretly. Message analysis works only on text
  **you paste or share** into the analyzer (the app holds no SMS permission).
- ❌ Never reads screen content, keystrokes, notifications content, contacts,
  call logs, photos or files.
- ❌ Never sells data, shows ads, or includes third-party trackers.

## What stays on your device

- Installed-app inventory (package name, label, requested permissions,
  signing-certificate hash, installer) — used locally for risk auditing.
- Security incidents you generate (truncated, digit-scrubbed previews —
  long number runs are redacted before storage), your local domain blocklist,
  and the registry of flagged packages used by the optional overlay guard.
- All detection engines run **100% on-device** and work offline.

## Optional features you control

- **Overlay Guard + Link Guard (Accessibility service, OFF by default):**
  only if you enable it in Android Accessibility settings. For overlay
  detection it reads **only app package names** of the foreground/overlay
  windows. The Link Guard duty additionally reads **visible link text
  inside whitelisted chat apps only** (WhatsApp, Telegram, Signal, …):
  links are checked locally against offline rules; only the risky link's
  **host name** is logged as an incident — message bodies are never
  stored, transmitted or logged. SMS content, passwords and keystrokes
  are never read. Disable it any time in system settings.
- **Notification Guard (NotificationListenerService, OFF by default):**
  only if you grant Notification Access in system settings. It checks
  links inside notification title/text locally with the same offline
  rules and alerts on HIGH/CRITICAL hosts. **Notification text itself is
  never stored, logged or transmitted** (it can contain OTP codes) —
  only the risky link's host name reaches the local incident store.
  Revoke Notification Access any time in system settings.
- **Local VPN Firewall (OFF by default, user-started):** when you start
  it, Android routes device traffic through an on-device tunnel
  (`VpnService`) so BECETTI can filter it locally: blocked domains are
  answered with NXDOMAIN and blocked flows are rejected. **There is no
  remote server**: traffic is never sent to, routed by, or logged by any
  third party — flows continue only to the destinations your own apps
  chose. Only block *decisions* (domain/IP/app + timestamp) are stored
  locally as incidents; packet contents are never stored.
- **Threat-intelligence feed:** the app may download a list of *verified*
  malicious domains/packages over HTTPS from the BECETTI backend. The feed
  download does not upload your messages, apps or identifiers.
- **User reports (optional):** if you choose to report a scam to the backend,
  only a truncated, digit-scrubbed preview is sent, and it stays *pending*
  until a human admin verifies it.

## Permissions used (and why)

| Permission | Why |
|---|---|
| `QUERY_ALL_PACKAGES` | Audit installed apps for banking impersonation and dangerous permission combinations |
| `INTERNET` | Optional verified threat-intelligence feed (HTTPS only) |
| `POST_NOTIFICATIONS` | Attack alerts from the optional overlay guard / defense actions |
| Accessibility service (optional) | Package-owner detection for overlay attacks + Link Guard link checking in chat apps (see above) |
| `FOREGROUND_SERVICE` / `FOREGROUND_SERVICE_SPECIAL_USE` | Keeps the user-started local VPN firewall running with its persistent notification |
| VPN service (`BIND_VPN_SERVICE`, user-started) | On-device traffic filtering only; no remote routing or logging (see above) |
| Notification listener (optional) | Link checking inside notifications only; text never stored (see above) |
| `PACKAGE_USAGE_STATS` (special access, user-granted) | Transaction Shield: know when the official banking app is in the foreground |

No `READ_SMS`, no location, no contacts, no camera/microphone permission.

## Your controls

- Delete **all** local data anytime: Settings → "Delete all local data".
- Nothing is backed up to the cloud by the app (`allowBackup=false`).
- Uninstalling the app removes all local data.

## Backend (threat intelligence)

The optional backend stores verified threat domains/packages, pending user
reports (scrubbed), and enforces admin-only changes with API keys and
rate limiting. It does not receive banking credentials (the app has no way
to send them) and is reachable over HTTPS only (cleartext is disabled in the
app's network security config).

## Contact

GitHub: https://github.com/Ahmedbecett/BECETTI-MOBILE-GUARD
Official Algérie Poste support: **1530** · baridimob.rec@poste.dz

---

### العربية (ملخص ملزم)
التطبيق لا يطلب ولا يجمع ولا يخزّن أبداً كلمة سر البنك أو PIN البطاقة الذهبية
أو CVV أو رموز OTP. تحليل الرسائل يدوي بلصق النص فقط ولا يُقرأ صندوق SMS.
كل التحليلات تتم على جهازك دون اتصال. حارس الحقن اختياري ومتوقف افتراضياً
ويقرأ أسماء حزم التطبيقات فقط. حارس الإشعارات وحارس الروابط اختياريان ولا يُحفظ نص رسائلك أو إشعاراتك أبداً — يُسجَّل اسم نطاق الرابط الخطير فقط. يمكنك حذف كل بياناتك المحلية في أي وقت من الإعدادات.

### Français (résumé)
L'application ne demande, ne collecte et ne stocke jamais mot de passe
bancaire, PIN, CVV ou codes OTP. L'analyse SMS est manuelle (texte collé),
100 % locale. La garde anti-superposition est optionnelle et ne lit que les
noms de packages. Les gardes liens/notifications sont optionnelles et le texte de vos messages/notifications n'est jamais stocké — seul le domaine du lien fautif est enregistré. Suppression totale des données locales possible à tout moment.
