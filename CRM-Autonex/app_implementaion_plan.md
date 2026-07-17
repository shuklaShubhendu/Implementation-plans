# Cybersecurity Audit & Remediation Proposal
## CRM Portal — Mobile Application (Expo / React Native)

**Document Version**: 1.0  
**Date**: 17 July 2026  
**Application**: CRM Portal Mobile  
**Stack**: Expo SDK 57 · React Native 0.86 · TypeScript  
**Platforms**: Android · iOS · Web  

---

## 1. Current Security Posture

An audit of the current codebase (`dev-staging` branch) reveals that the application is in its initial scaffold phase with **no security controls implemented**. The following areas have been assessed:

| Area | Finding |
|---|---|
| Authentication | Not implemented |
| Secure Storage | Not implemented |
| Network Security | No certificate pinning, no cleartext traffic blocking |
| Data Encryption | Not implemented |
| Input Validation | Not implemented |
| Binary Protection | No obfuscation, no integrity checks |
| Dependency Auditing | No automated scanning configured |

> This document outlines all identified threat vectors applicable to the mobile application and proposes remediation measures for each, along with a phased implementation roadmap.

---

## 2. Threat Analysis & Remediation

### 2.1 Network Layer Security

#### 2.1.1 Man-in-the-Middle (MITM) Interception
**Threat**: An attacker on the same network intercepts API traffic between the mobile client and the backend to capture sensitive CRM data (leads, customer information, deal values).

**Remediation**:
- Enforce HTTPS for all API communication
- Disable cleartext HTTP traffic on Android via network security configuration in `app.json`
- iOS enforces HTTPS by default via App Transport Security (ATS) — ensure no ATS exceptions are added

---

#### 2.1.2 Certificate Pinning Bypass
**Threat**: An attacker installs a rogue Certificate Authority on the device (common in enterprise MDM environments or compromised devices), enabling decryption of HTTPS traffic despite valid certificates.

**Remediation**:
- Implement SSL/TLS certificate pinning by pinning the public key hash of the backend server's certificate
- Use a pinning library compatible with Expo's managed workflow or implement via a custom native module
- Maintain a pin rotation strategy — pin both the current and next certificate to avoid app lockout during certificate renewal

---

#### 2.1.3 SSL Strip Attack
**Threat**: An attacker downgrades the connection from HTTPS to HTTP before it reaches the server, exposing data in transit.

**Remediation**:
- Block all cleartext traffic on Android (`android:usesCleartextTraffic="false"`)
- Validate that all API base URLs use the `https://` scheme at the application layer
- The backend must enforce HSTS headers to prevent downgrade on web targets

---

#### 2.1.4 DNS Spoofing
**Threat**: An attacker redirects DNS resolution to a malicious server impersonating the backend.

**Remediation**:
- Certificate pinning (§2.1.2) mitigates this — even if DNS is spoofed, the pinned certificate will not match
- Consider implementing DNS-over-HTTPS for API resolution as an additional layer

---

### 2.2 Data-at-Rest Security

#### 2.2.1 Insecure Token Storage
**Threat**: Authentication tokens stored in plain text (e.g., AsyncStorage) can be extracted by an attacker with physical device access or via a backup extraction.

**Remediation**:
- Store all sensitive credentials (access tokens, refresh tokens) in `expo-secure-store`, which leverages:
  - **iOS**: Keychain Services (hardware-backed encryption)
  - **Android**: EncryptedSharedPreferences (AES-256)
- Never store tokens in AsyncStorage, MMKV, or any unencrypted storage mechanism

---

#### 2.2.2 Insecure Local Data Cache
**Threat**: Offline-cached CRM data (leads, contacts, deal pipelines) stored in plaintext databases can be extracted from the device filesystem.

**Remediation**:
- Use an encrypted local database (e.g., `expo-sqlite` with SQLCipher encryption) for any offline data
- Encrypt the database key and store it in `expo-secure-store`
- Implement data classification — only cache non-sensitive data offline; sensitive records should require network access

---

#### 2.2.3 Screenshot & Screen Recording Capture
**Threat**: Malicious applications or screen recording tools capture sensitive CRM data displayed on screen.

**Remediation**:
- Use `expo-screen-capture` to prevent screenshots on screens displaying sensitive information (customer details, financial data, deal values)
- On Android, apply `FLAG_SECURE` to sensitive activities
- Implement a screen overlay/blur when the app enters the background (app switcher protection)

---

#### 2.2.4 Clipboard Data Leakage
**Threat**: Sensitive data copied to the system clipboard (e.g., customer phone numbers, email addresses) is accessible by other applications.

**Remediation**:
- Implement auto-clear of clipboard contents after 30 seconds when the user copies sensitive fields
- Disable paste functionality on sensitive input fields (passwords, OTPs)
- On Android 13+, leverage the system's auto-clipboard clearing feature

---

#### 2.2.5 Debug & Log Leakage
**Threat**: Console logs containing sensitive data (tokens, API responses with PII) are accessible via device logs (`adb logcat` on Android, Console.app on iOS).

**Remediation**:
- Strip all `console.log`, `console.warn`, and `console.error` statements in production builds via Babel transform
- Implement a structured logging utility that automatically redacts sensitive fields (email, phone, token)
- Disable React Native's developer menu in production builds

---

#### 2.2.6 Backup Extraction
**Threat**: Android allows application data backup by default, enabling extraction of local data via ADB.

**Remediation**:
- Set `android:allowBackup="false"` in the Android manifest via Expo config plugin
- Exclude sensitive directories from iOS backups using `NSURLIsExcludedFromBackupKey`

---

### 2.3 Authentication & Session Management

#### 2.3.1 Brute Force & Credential Stuffing
**Threat**: Automated attacks attempting to guess user credentials through repeated login attempts.

**Remediation**:
- Implement server-side rate limiting on authentication endpoints (maximum 5 attempts per minute per IP/device)
- Display CAPTCHA after 3 consecutive failed login attempts
- Implement progressive delay (exponential backoff) on the client side after failed attempts
- Implement account lockout after 10 consecutive failures with email notification to the account holder

---

#### 2.3.2 Session Hijacking via Token Theft
**Threat**: An attacker obtains a valid session token and impersonates the authenticated user.

**Remediation**:
- Use short-lived access tokens (15-minute expiry)
- Implement refresh token rotation — each refresh issues a new refresh token and invalidates the previous one
- Implement reuse detection — if a previously rotated refresh token is used, invalidate all tokens for that session (indicates theft)
- Bind tokens to the device fingerprint (device ID + OS version + app version hash)

---

#### 2.3.3 Missing Biometric Authentication
**Threat**: If the device is unlocked and unattended, any person can access the CRM application and its data.

**Remediation**:
- Implement biometric authentication (Face ID / Touch ID / Fingerprint) for app re-entry after background timeout
- Require biometric confirmation for high-sensitivity actions (exporting data, deleting records, modifying deal values)
- Use `expo-local-authentication` for cross-platform biometric support

---

#### 2.3.4 Insecure Session Timeout
**Threat**: Sessions that remain active indefinitely increase the window of opportunity for token theft or unauthorized access.

**Remediation**:
- Implement automatic session timeout after 15 minutes of inactivity
- Force re-authentication after 24 hours regardless of activity
- Clear all cached data and tokens on explicit logout

---

### 2.4 API Layer Security

#### 2.4.1 Absence of Rate Limiting
**Threat**: An attacker floods API endpoints to exhaust backend resources, extract data in bulk, or brute-force business logic.

**Remediation (Server-Side)**:
| Endpoint Category | Limit |
|---|---|
| Authentication (login, signup, password reset) | 5 requests/minute/IP |
| Standard API (CRUD operations) | 100 requests/minute/user |
| Search & filter | 30 requests/minute/user |
| File upload | 10 requests/minute/user |
| Data export | 5 requests/hour/user |
| Password reset | 3 requests/hour/email |

**Client-Side Handling**:
- Implement exponential backoff when receiving `429 Too Many Requests`
- Queue failed requests and retry with jitter to avoid thundering herd

---

#### 2.4.2 Input Validation & Injection Prevention
**Threat**: Malformed or malicious input sent from the mobile client to the API can exploit injection vulnerabilities (SQL injection, NoSQL injection, command injection).

**Remediation**:
- Validate all user inputs on the client side before transmission (using Zod schemas)
- Enforce maximum field lengths, data types, and format constraints
- Sanitize all text inputs to strip control characters and potential injection payloads
- Server-side validation remains the authoritative layer — client validation is for user experience only

---

#### 2.4.3 API Key Exposure in Client Bundle
**Threat**: API keys or secrets embedded in the application bundle can be extracted via decompilation.

**Remediation**:
- Only the Supabase anonymous key (public, read-only by RLS design) should be present in the mobile bundle
- Never embed service role keys, admin keys, or third-party API secrets in the client
- Use environment-based configuration via `expo-constants` and EAS build secrets
- All privileged operations must go through authenticated backend endpoints

---

#### 2.4.4 Insecure Data Exposure in API Responses
**Threat**: API responses return more data than required (e.g., internal IDs, metadata, other users' data), which can be captured and exploited.

**Remediation**:
- Implement response DTOs (Data Transfer Objects) that expose only required fields
- Enforce Supabase Row Level Security (RLS) so queries inherently filter by the authenticated user
- Never return raw database rows to the client

---

#### 2.4.5 Request Integrity (Optional — Advanced)
**Threat**: An attacker modifies API requests in transit or replays previously captured requests.

**Remediation**:
- Implement request signing using HMAC — each request includes a signature computed from the request body + timestamp + client secret
- Include a timestamp in every request; the server rejects requests older than 60 seconds (prevents replay attacks)
- This is an advanced measure recommended for Phase 3

---

### 2.5 Binary & Application Protection

#### 2.5.1 APK/IPA Decompilation & Reverse Engineering
**Threat**: An attacker decompiles the application binary to extract API endpoints, business logic, validation rules, or hardcoded values.

**Remediation**:
- Enable ProGuard/R8 code obfuscation for Android release builds
- Enable Bitcode for iOS builds (handled by Xcode)
- Use Hermes bytecode (enabled by default in Expo SDK 57), which provides a layer of obfuscation over plain JavaScript
- Move all sensitive business logic to the backend

---

#### 2.5.2 Application Tampering & Repackaging
**Threat**: An attacker modifies the application (disabling security checks, adding malicious code) and redistributes it.

**Remediation**:
- Implement application integrity verification using:
  - **Android**: Google Play Integrity API
  - **iOS**: Apple App Attest / DeviceCheck
- Validate the application signature on the server side before processing sensitive requests
- Distribute exclusively through official app stores

---

#### 2.5.3 Rooted/Jailbroken Device Detection
**Threat**: Rooted or jailbroken devices have weakened security controls, enabling attackers to bypass certificate pinning, access secure storage, and hook into application functions.

**Remediation**:
- Detect root/jailbreak status at application startup
- Display a security warning to the user on compromised devices
- Optionally restrict access to sensitive CRM features on detected compromised devices
- Use `expo-device` for basic detection; consider a specialized detection library for comprehensive checks

---

#### 2.5.4 Dynamic Instrumentation (Frida, Xposed, Magisk)
**Threat**: An attacker uses runtime hooking frameworks to bypass security checks, modify application behavior, or extract data from memory.

**Remediation**:
- Implement anti-debugging detection (detect attached debuggers at runtime)
- Server-side validation is the primary defense — never rely solely on client-side security checks
- Implement response encryption for highly sensitive data so that even intercepted responses require decryption

---

### 2.6 Runtime & Platform Security

#### 2.6.1 Deep Link Injection
**Threat**: Maliciously crafted deep links (`myapp://`) can redirect users to phishing screens or trigger unintended actions within the application.

**Remediation**:
- Validate all deep link parameters before processing
- Never auto-execute actions from deep links without user confirmation
- Use Universal Links (iOS) and App Links (Android) for verified domain association
- The app's scheme is currently `myapp` — ensure all route handlers validate expected parameters

---

#### 2.6.2 WebView Vulnerabilities (If Applicable)
**Threat**: If WebView components are introduced (e.g., for displaying reports or third-party content), they can be exploited for XSS, data exfiltration, or phishing.

**Remediation**:
- Disable JavaScript in WebViews unless explicitly required
- Restrict WebView navigation to whitelisted domains only
- Disable file access from WebViews
- Never load user-supplied URLs in a WebView without validation

---

#### 2.6.3 Inter-Process Communication (IPC) Leakage
**Threat**: On Android, exported components (activities, services, broadcast receivers) can be accessed by other applications.

**Remediation**:
- Ensure all application components are not exported unless explicitly required
- Use explicit intents for internal communication
- Expo's managed workflow handles most of this by default, but custom native modules should be audited

---

### 2.7 Dependency & Supply Chain Security

#### 2.7.1 Vulnerable Dependencies
**Threat**: Known vulnerabilities (CVEs) in npm packages are exploited to compromise the application.

**Remediation**:
- Run `npm audit` as part of the CI/CD pipeline; fail builds on high/critical vulnerabilities
- Configure automated dependency updates via Dependabot or Renovate
- Audit current dependencies — the project has 17 runtime and 2 dev dependencies

---

#### 2.7.2 Expo OTA Update Tampering
**Threat**: Over-the-air (OTA) updates delivered via EAS Update could be intercepted or tampered with.

**Remediation**:
- EAS Update signs all update manifests cryptographically — ensure this is enabled
- Use code signing for OTA updates to verify integrity before applying
- Consider disabling OTA updates for security-critical releases and requiring full app store updates

---

## 3. Implementation Roadmap

### Phase 1 — Foundation (Week 1–2)
| # | Item | Priority |
|---|---|---|
| 1 | Enforce HTTPS / disable cleartext traffic | Critical |
| 2 | Implement secure token storage (`expo-secure-store`) | Critical |
| 3 | Authentication flow with Supabase Auth | Critical |
| 4 | Client-side input validation (Zod schemas) | Critical |
| 5 | API key management via environment configuration | Critical |
| 6 | Strip debug logs in production builds | Critical |
| 7 | Rate limiting on authentication endpoints (server-side) | Critical |

### Phase 2 — Hardening (Week 3–4)
| # | Item | Priority |
|---|---|---|
| 8 | Certificate pinning | High |
| 9 | Biometric authentication for app re-entry | High |
| 10 | Session timeout and token rotation | High |
| 11 | Full API rate limiting (all tiers) | High |
| 12 | Screenshot/screen recording prevention | High |
| 13 | Backup prevention (Android) | High |
| 14 | Dependency audit + automated scanning | High |

### Phase 3 — Advanced Protection (Week 5–6)
| # | Item | Priority |
|---|---|---|
| 15 | Root/jailbreak detection | Medium |
| 16 | Code obfuscation (ProGuard/R8) | Medium |
| 17 | App integrity verification (Play Integrity / App Attest) | Medium |
| 18 | Deep link validation | Medium |
| 19 | Clipboard auto-clear | Medium |
| 20 | Anti-debugging detection | Medium |
| 21 | OTA update code signing verification | Medium |
| 22 | Request signing (HMAC) | Medium |

---

## 4. Latency Optimization Recommendations

As an additional objective, the following measures are recommended to improve application responsiveness:

| Optimization | Expected Impact |
|---|---|
| Implement data caching with TanStack Query (React Query) | Eliminates redundant API calls; instant reads from cache |
| Use Supabase Realtime subscriptions for live CRM data | Push-based updates instead of polling; reduces API calls by ~60% |
| Implement offline-first architecture with encrypted SQLite | Instant reads regardless of network; background sync |
| Optimize image loading (already using `expo-image`) | Pre-caching, progressive loading |
| Hermes engine (enabled by default in SDK 57) | ~30% faster JS execution, reduced memory usage |
| Lazy load non-critical screens | Faster initial app launch time |
| Implement request deduplication | Prevent duplicate network calls on rapid navigation |
| Use pagination with cursor-based approach | Faster list loads, reduced payload size |

---

## 5. Summary

This proposal identifies **22 specific threat vectors** across 7 categories applicable to the CRM Portal mobile application. The implementation is structured into 3 phases over 6 weeks, prioritized by severity and business impact.

**Estimated effort**: 6 weeks for full implementation across all phases.

Upon approval, implementation will begin with Phase 1 (Foundation), focusing on the most critical security controls required before any CRM data is handled by the mobile application.

---

*End of Document*
