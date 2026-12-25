# BECETTI MOBILE GUARD — Architecture & Honest Phase Status

Version targeted: **1.0** · Developer: Ahmed Becetti · Market: Algeria → international

## Guiding principles (from the product specification)

1. **Never claim success without verification.** The UI may only say a threat
   was neutralised after a re-check (e.g. `DefenseEngine.verifyAppRemoved`
   against a fresh package scan).
2. **Never request banking credentials** — no BaridiMob password, Edahabia
   PIN, CVV or OTP is ever asked for, collected, stored or transmitted.
3. **Privacy first:** all analysis engines run on-device. SMS analysis is
   manual paste/share only in v1.0 (no secret inbox reading; `READ_SMS`/
   `RECEIVE_SMS` are restricted Play permissions and are *not* requested).
4. **Deterministic rules first.** Scores are evidence-based rule outcomes.
   The "AI" layer (Phase 8) must complement, never override unverified rules.
5. **Android-supported containment only:** open the official Settings /
   uninstall flows and guide the user. No root tricks, no hidden process
   killing, no bypassing Android protections.

## Repository layout

```
android/                     Kotlin + Jetpack Compose app (compileSdk/target 35, minSdk 26)
  app/src/main/java/com/becetti/mobileguard/
    core/model/              Pure-Kotlin domain models (no Android deps)
    core/engine/             Pure-Kotlin detection engines (unit-testable on JVM)
      TextNormalizer         Arabic/French/Darija normalisation + edit distance
      OfficialRegistry       Verified Algérie Poste domains/packages (see below)
      UrlAnalyzer            Phishing/typosquat/shortener/IP/punycode heuristics
      SmsFraudEngine         AR/FR/EN/Darija SMS fraud scoring
      AppRiskEngine          App impersonation + permission-combo auditor
      DefenseEngine          Containment planning + verified remediation + emergency scope
    data/local/              Room: incidents, verified threat domains/packages
    data/device/             PackageManager/Settings reader (installed apps, posture)
    data/remote/             Optional Retrofit verified-intel feed (HTTPS only)
    data/repository/         Coordinates engines + persistence, privacy scrubbing
    data/work/               WorkManager daily intel sync
    ui/                      Compose screens (AR/FR/EN, RTL, dark/light), ViewModel
backend/                     FastAPI threat-intelligence service + admin dashboard
  app/main.py                Verified-only feed, pending user reports, admin API/UI
  tests/                     pytest suite (7 tests)
assets/branding/             Original icon artwork (1254×1254) from the designer
tools/generate_icons.py      Regenerates all launcher icon densities
```

## Verified official identity registry

Sources checked on 2026-12-21:

- Google Play listing **“BaridiMob” by ALGERIE POSTE** —
  package id `ru.bpc.mobilebank.bpc`.
- Algérie Poste official web areas live under **`poste.dz`**
  (incl. `baridiweb.poste.dz`, `edcarte.poste.dz`) and **`algerieposte.dz`**.
- Official support: **1530**, `baridimob.rec@poste.dz`.

`OfficialRegistry` therefore treats `*.poste.dz` / `*.algerieposte.dz` as
official and `ru.bpc.mobilebank.bpc` as the official BaridiMob package.
The official signing-certificate SHA-256 map is intentionally **empty**
until verified on a real device (`adb shell dumpsys package
ru.bpc.mobilebank.bpc`); an unknown fingerprint is reported as
“unverified”, never as proof of impersonation.

**Before any Play release:** re-verify this registry from Algérie Poste’s
official site and record the certificate fingerprint + the ECCP package id.

## Detection design

| Engine | Inputs | Strong signals |
|---|---|---|
| `SmsFraudEngine` | Pasted/shared message | OTP/code request, card-suspension scare, banking brand + urgency, money/prize lures, dangerous combos, link analysis. Legitimate “never share your code” warnings *reduce* the score (false-positive control). |
| `UrlAnalyzer` | URL / message links | Verified blocklist hit, brand impersonation, typosquat (edit distance 1–2 to official domains), IP host, punycode, userinfo trick, shortener, brand-in-path, deep subdomains, abused TLDs. Never fetches the URL. |
| `AppRiskEngine` | Installed apps + permissions | Verified malicious package, banking impersonation, bad signature (only with a recorded fingerprint), accessibility/device-admin/notification-listener, spyware capability stack, sideloaded look-alikes. |
| `DefenseEngine` | Engine reports | Supported actions only (notify → open Settings/uninstall → verify). Emergency scope classification: application-level vs account-compromise risk vs suspected device compromise. |

Risk bands: SAFE 0–19 · LOW 20–39 · MEDIUM 40–64 · HIGH 65–84 · CRITICAL 85–100.

## Phase status (honest)

| Phase (spec §15) | Status in this repo |
|---|---|
| 1 Android foundation (Compose, Clean-ish layers, Room, WorkManager) | ✅ Implemented |
| 2 Local security engine | ✅ Implemented + unit tests (`core/engine`, JVM-testable) |
| 3 App scanner & permission auditor | ✅ Implemented |
| 4 SMS & phishing detection | ✅ Manual mode implemented (AR/FR/EN/Darija). Automatic SMS reading: **not** in v1 (Play restricted permission; needs separate compliant review) |
| 5 BaridiMob/Edahabia protection (“Banking Shield”) | ✅ Implemented (official registry, warnings AR/FR, recovery guidance) |
| 6 Active Defense & containment | ✅ Guided, user-confirmed, verification-gated + real-time overlay guard (opt-in AccessibilityService, package-names only) |
| 7 Backend threat intelligence + admin | ✅ FastAPI service + minimal admin UI implemented & tested. External feeds (Safe Browsing/URLhaus/PhishTank) are **integration tasks** (API keys + licence terms), not yet wired |
| 8 AI security intelligence | ⚠️ Rule engine ships now; ML/NLP service is roadmap (must complement rules, per spec) |
| 9 Network protection (VPN/DNS) | ✅ Real local VPN firewall shipped: TUN capture via `VpnService`, protected-socket TCP/UDP proxying, local NXDOMAIN answers for blocklisted DNS, RST/ICMP rejection, per-app UID blocking (`getConnectionOwnerUid`). Official Algérie Poste/BaridiMob domains are hard-exempt in `FirewallRules`. Link Guard (chat-app link scanning in the opt-in accessibility service, host-only logging), ARP-spoof inspector (`/proc/net/arp`), user-CA/MITM-tool detection, OTP Watchdog (sideloaded sensitive-permission apps with direct remediation intents), Notification Guard (opt-in NotificationListenerService; notification text never stored, host-only incidents), Transaction Shield (UsageStats foreground awareness + remote-access detector for AnyDesk/TeamViewer/AirDroid + existing overlay guard), official-app integrity verdicts (package + SHA-256 fingerprint + installer; fingerprint still intentionally unrecorded until captured from a real device). Play VPN declaration still required before Play publication |
| 10 Security testing & optimisation | ✅ GitHub Actions: JUnit engine tests + Lint + Debug/Release APK builds green; backend pytest 9/9 + smoke test. Full device/battery/false-positive programmes remain |
| 11 Play compliance & release | ⚠️ Checklist below; not submitted |

## Google Play compliance checklist (before release)

- [ ] Declare `QUERY_ALL_PACKAGES` with prominent disclosure video in Play Console (explain banking-impersonation auditing).
- [ ] Default SMS mode is manual — if automatic SMS is ever added, complete the SMS/Call-Log permission declaration (core-functionality justification) or use the default-SMS-handler route.
- [x] VPN declaration now required for Play: Phase 9 shipped a real local implementation (no remote server, traffic never leaves the device except as the user's own proxied flows). Complete the VPN declaration in Play Console before publication.
- [ ] Accessibility-service declaration must disclose the added Link Guard duty (chat-app visible-link checking, host-only logging).
- [ ] Notification-listener declaration must disclose the Notification Guard duty (link checking inside notifications, text never stored) with the in-app transparency text matching that behaviour.
- [ ] Privacy policy URL (state: no credentials collected, on-device analysis, optional intel feed, local data deletion in-app).
- [ ] Data-safety section matching the manifest (INTERNET only for the verified feed; notifications permission).
- [ ] Re-verify `OfficialRegistry` domains/packages + record the official BaridiMob signing fingerprint.
- [ ] Sign release build (keystore kept outside the repo), test on Android 8–15 devices, check RTL Arabic layouts.

## Build

See the root `README.md` (Android Studio steps + backend runbook).
