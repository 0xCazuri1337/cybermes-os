---
id: "offensive-ios-redteam-pipeline"
name: "iOS RedTeam Pipeline"
version: "1.1.0"
class_id: "mobile_ios"
category: "offensive"
tier: "production"
status: "active"
author: "human"
created: "2026-12-03"
updated: "2026-12-04"
references:
  - url: "https://github.com/OWASP/owasp-mstg"
    title: "OWASP Mobile Security Testing Guide (MSTG) - Latest"
    type: "standard"
  - url: "https://owasp.org/www-project-mobile-top-10/"
    title: "OWASP Mobile Top 10 2024"
    type: "standard"
  - url: "https://frida.re/docs/latest/"
    title: "Frida Documentation - Latest"
    type: "tool"
  - url: "https://github.com/sensepost/objection"
    title: "Objection - Runtime Mobile Exploration"
    type: "tool"
  - url: "https://github.com/DopamineTeam/Dopamine"
    title: "Dopamine Jailbreak (iOS 15-16.6.1, rootless)"
    type: "tool"
  - url: "https://github.com/palera1n/palera1n"
    title: "palera1n Jailbreak (iOS 15-17, rootful/rootless)"
    type: "tool"
  - url: "https://github.com/Frida/frida-gadget"
    title: "Frida Gadget - No-Jailbreak Injection"
    type: "tool"
  - url: "https://www.zerodayinitiative.com/blog/2025/3/15/ios-18-security-features-and-bypasses"
    title: "iOS 18 Security Features and Bypasses (ZDI 2025)"
    type: "research"
  - url: "https://github.com/alphahinex/ios-re-signing"
    title: "iOS Re-signing Techniques"
    type: "reference"
  - url: "https://github.com/objection/objection/wiki/Objection-1.0-Release"
    title: "Objection 1.0 Release Notes (2024-2025)"
    type: "release"
---

# Skill: iOS RedTeam Pipeline

**Purpose:** Identify and analyze iOS application vulnerabilities in authorized environments. Focus on iOS application analysis, binary analysis, runtime manipulation, jailbreak detection bypass, keychain access, data storage, network traffic interception, and App Store review bypass techniques.

**Trigger conditions:** iOS application (IPA file), source code (if available), test device (jailbroken or non-jailbroken), Xcode, Frida, Objection, Hopper, Ghidra, IDA Pro.

**Required inputs:** IPA file, source code (if available), test device, analysis tools, provisioning profile (for re-signing).

**Preconditions and authorization constraints:** Must have explicit authorization for the engagement scope. No testing against production App Store apps without explicit authorization. Do not distribute modified IPAs. Use test devices only.

## Research Foundation

This skill integrates research from:
- **AgntX-Hunter** — Offensive/RedTeam/Mobile family skill (iOS redteam pipeline)
- **OWASP** — Mobile Security Testing Guide (MSTG), Mobile Top 10 2024
- **Research** — iOS Security Research (Jonathan Levin, Stefan Esser, various)
- **Tools** — Frida, Objection, Hopper, Ghidra, IDA Pro, class-dump, class-dump-dyld, otool, nm, strings, codesign, ldid, insert_dylib, optool
- **2024-2025 Updates:** Dopamine/Palera1n rootless jailbreaks (iOS 15-17+), Frida Gadget no-jailbreak injection, Objection 1.0 with 60%+ coverage improvement, iOS 18 security features (Pointer Authentication Codes, Hardened Runtime enhancements), iOS re-signing automation, iOS 17.4+ EU DMA changes (alternative app marketplaces, sideloading)

---

## Methodology

### Phase 1: Discovery & Static Analysis

1. **IPA Analysis:**
   - **Extract IPA:** `unzip app.ipa -d app_extracted`
   - **Info.plist analysis:** Bundle ID, version, permissions, URL schemes, associated domains, entitlements
   - **Entitlements:** `codesign -d --entitlements :- app.app`
   - **Provisioning profile:** `security cms -D -i embedded.mobileprovision`
   - **Binary analysis:** `otool -l`, `otool -L`, `nm`, `strings`, `class-dump`, `class-dump-dyld`

2. **Binary Analysis:**
   - **Mach-O analysis:** `otool -l`, `otool -L`, `nm -arch arm64`, `strings`
   - **Symbol analysis:** `nm -arch arm64`, `nm -arch arm64 -m`
   - **ObjC runtime:** `class-dump`, `class-dump-dyld`, `otool -oV`
   - **Swift analysis:** `otool -s __TEXT __swift5_proto`, `otool -s __TEXT __swift5_fieldmd`
   - **Encryption check:** `cryptid` in load commands, `cryptid` value
   - **2024-2025:** Check for **Pointer Authentication Codes (PAC)** — `otool -l | grep LC_DYLD_CHAINED_FIXUPS` — PAC-signed binaries resist ROP/JOP
   - **2024-2025:** Check for **Hardened Runtime** — `codesign -d -v --entitlements :- app.app | grep hardened` — blocks DYLD injection, unsigned code

3. **Static Analysis (Source/Decompiled):**
   - **Decompilation:** Hopper, Ghidra, IDA Pro
   - **ObjC analysis:** `class-dump`, method swizzling detection
   - **Swift analysis:** SIL analysis, protocol witness tables
   - **Hardcoded secrets:** API keys, tokens, certificates, passwords
   - **URL schemes:** `CFBundleURLTypes`, `LSApplicationQueriesSchemes`
   - **Associated domains:** `com.apple.developer.associated-domains`
   - **App groups:** `com.apple.security.application-groups`
   - **Keychain access groups:** `keychain-access-groups`
   - **2024-2025:** **Swift 5.9+** — `@objc` inference changes, `Sendable` checking, structured concurrency analysis
   - **2024-2025:** **iOS 17+ Privacy Manifest** — `PrivacyInfo.xcprivacy` — required for App Store, declares data use, tracking domains

### Phase 2: Dynamic Analysis & Runtime Manipulation

1. **Environment Setup (2024-2025 Updated):**
   - **Jailbroken device (Rootless - Preferred 2024-2025):**
     - **Dopamine:** iOS 15.0-16.6.1 (rootless, Semi-Untethered) — https://github.com/DopamineTeam/Dopamine
     - **palera1n:** iOS 15.0-17.x (rootful on A8-A11, rootless on A12+) — https://github.com/palera1n/palera1n
     - **Advantage:** Rootless = no fs snapshotting, no SEP bypass, App Store apps work, better stability
   - **Jailbroken device (Rootful - Legacy/Research):**
     - checkra1n (A8-A11, iOS 12-14)
     - palera1n rootful (A8-A11, iOS 15-17)
   - **Non-jailbroken (2024-2025 Primary):**
     - **Frida Gadget:** Embed `FridaGadget.dylib` in IPA, re-sign — no jailbreak needed!
     - **Objection:** `objection -g com.target.app explore` — auto-injects Frida Gadget
     - **frida-ios-dump:** Dump decrypted IPA from App Store (requires jailbreak for decryption)
     - **iOS 17.4+ EU DMA:** Sideloading via alternative marketplaces (AltStore, SideStore) — test on non-jailbroken
   - **Frida:** `frida -U -f com.target.app --no-pause`
   - **Objection:** `objection -g com.target.app explore`
   - **Frida scripts:** Custom hooks, RPC, enumeration

2. **Runtime Analysis:**
   - **Class enumeration:** `ObjC.classes`, `ObjC.classes.<ClassName>`
   - **Method hooking:** `Interceptor.attach`, `ObjC.implementation`
   - **Method swizzling detection:** `ObjC.classes.<Class>['- methodName']`
   - **Keychain access:** `SecItemCopyMatching`, `SecItemAdd`, `SecItemUpdate`, `SecItemDelete`
   - **Data storage:** `NSUserDefaults`, `Keychain`, `CoreData`, `SQLite`, `Realm`, `FMDB`
   - **Network traffic:** `NSURLSession`, `NSURLRequest`, `AFNetworking`, `Alamofire`, `URLSession`
   - **2024-2025:** **Swift Concurrency** — `Task`, `async/await`, `Actor` — hook via `swift_getAsyncFunctionPointer`
   - **2024-2025:** **Combine Framework** — `Publisher`, `Subscriber` — hook `receive(subscriber:)`

3. **Anti-Analysis Bypass (2024-2025 Enhanced):**
   - **Jailbreak detection bypass:** `JailbreakDetectionBypass.js`, `SSL Pinning Bypass`
   - **SSL Pinning Bypass:** `SSLKillSwitch2`, `TrustKit` bypass, `AFNetworking`/`Alamofire` pinning bypass
   - **Anti-debug:** `ptrace`, `sysctl`, `sysctl` bypass
   - **Anti-tamper:** Checksum bypass, integrity check bypass
   - **Time-based checks:** `NSTimer`, `dispatch_after`, `sleep` bypass
   - **2024-2025: Pointer Authentication Code (PAC) Bypass** — Frida 16+ supports PAC signing via `signPointer()` / `authPointer()` for ARM64e
   - **2024-2025: Hardened Runtime Bypass** — Frida Gadget + re-signing with `--entitlements` including `com.apple.security.cs.allow-dyld-environment-variables`, `com.apple.security.cs.allow-unsigned-executable-memory`
   - **2024-2025: iOS 18** — **Lockdown Mode** detection bypass, **Advanced Data Protection** keychain analysis

### Phase 3: Vulnerability Hunting

#### 1. Data Storage Vulnerabilities
| Vector | Detection | 2024-2025 Notes |
|---|---|---|
| **NSUserDefaults** | Sensitive data in `NSUserDefaults` | Still common in legacy code |
| **Keychain** | Insecure `kSecAttrAccessible` (not `WhenUnlockedThisDeviceOnly`) | **iOS 17+:** `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` |
| **CoreData / SQLite** | Unencrypted sensitive data | **SQLCipher** detection: `PRAGMA cipher_version` |
| **Realm / FMDB** | Unencrypted databases | Realm encryption: `RLMRealmConfiguration.encryptionKey` |
| **Plist files** | Sensitive data in `.plist` files | **iOS 17+:** `NSFileProtectionComplete` on plists |
| **Keychain Access Groups** | Overly broad access groups | Check `access-groups` entitlement |
| **App Groups** | Shared data accessible by other apps | `com.apple.security.application-groups` |
| **iCloud Sync** | Sensitive data synced to iCloud | `NSUbiquitousKeyValueStore`, `NSFileProtectionNone` |
| **2024-2025: SwiftData** | `@Model` persisted without encryption | New in iOS 17, check `ModelContainer` config |
| **2024-2025: Keychain Sync** | `kSecAttrSynchronizable` = true | iCloud Keychain sync — audit for sensitive items |

#### 2. Network Security
| Vector | Detection | 2024-2025 Notes |
|---|---|---|
| **HTTP (not HTTPS)** | `http://` URLs in code | **ATS:** `NSAllowsArbitraryLoads` = true = fail |
| **ATS Disabled** | `NSAppTransportSecurity` with `NSAllowsArbitraryLoads` | **iOS 17+:** ATS enforced by default, no opt-out for new apps |
| **SSL Pinning Missing** | No `NSURLSession` delegate for pinning | **2024-2025:** Test bypass via Frida/Objection |
| **Certificate Pinning Bypass** | Frida/Objection bypass | **Objection 1.0:** `ios sslpinning disable` — 90%+ coverage |
| **Certificate Validation** | `allowsArbitraryLoads`, `allowsArbitraryLoadsInWebContent` | **WKWebView:** `WKWebsiteDataStore` inspection |
| **Hostname Validation** | `validatesDomainName` disabled | Custom `URLSessionDelegate` |
| **2024-2025: Network Extension** | `NEAppProxyProvider`, `NEPacketTunnelProvider` | VPN/proxy apps — inspect traffic handling |
| **2024-2025: App Transport Security (ATS) Exceptions** | `NSExceptionDomains`, `NSExceptionAllowsInsecureHTTPLoads` | Per-domain exceptions — audit each |

#### 3. Authentication & Session
| Vector | Detection | 2024-2025 Notes |
|---|---|---|
| **Hardcoded Credentials** | API keys, tokens in code | **2024-2025:** Check `Info.plist` for `ITSAppUsesNonExemptEncryption` |
| **Session Management** | No token expiration, no refresh | JWT `exp` claim, refresh token rotation |
| **Token Storage** | Tokens in `NSUserDefaults`, not Keychain | **iOS 17+:** `ASAuthorizationAppleIDCredential` for Sign in with Apple |
| **Biometric Bypass** | `LAContext` bypass, `evaluatePolicy` bypass | **Face ID/Touch ID:** `LAContext.localizedReason` inspection |
| **Session Fixation** | Session ID not rotated on login | Check `sessionID` before/after auth |
| **2024-2025: Passkeys / WebAuthn** | `ASAuthorizationPlatformPublicKeyCredentialProvider` | FIDO2/WebAuthn — test credential registration/auth |
| **2024-2025: Sign in with Apple** | `ASAuthorizationAppleIDProvider` | Mandatory for apps with third-party sign-in |

#### 4. Code Injection / Runtime Manipulation
| Vector | Detection | 2024-2025 Notes |
|---|---|---|
| **Method Swizzling** | `method_exchangeImplementations` | **ObjC only** — Swift uses v-table |
| **DYLD Injection** | `DYLD_INSERT_LIBRARIES`, `DYLD_INSERT_LIBRARIES` | **Blocked by Hardened Runtime** — requires re-signing |
| **Frida/Objection** | Frida server detected, Objection runtime | **Frida Gadget** — no server needed |
| **Dynamic Library Injection** | `dlopen`, `dlopen` with malicious dylib | **2024-2025:** `insert_dylib` + re-sign |
| **Code Signing Bypass** | `ldid`, `optool`, `insert_dylib` | **2024-2025:** `zsign` (faster, supports entitlements) |

#### 5. iOS-Specific Vulnerabilities
| Vulnerability | Description | 2024-2025 Notes |
|---|---|---|
| **URL Scheme Hijacking** | Custom URL scheme hijacking (`myapp://`) | **iOS 17+:** Universal Links preferred, `openURL` deprecation |
| **Universal Links** | Associated domains hijacking | `apple-app-site-association` — check `applinks` |
| **App Groups** | Shared container access | `com.apple.security.application-groups` |
| **Keychain Access Groups** | Overly broad access groups | `keychain-access-groups` entitlement |
| **Pasteboard** | Sensitive data in `UIPasteboard` | **iOS 14+:** `UIPasteboardDetection` — check `UIPasteboard.general.string` |
| **Screenshot** | Sensitive data in screenshots (`applicationDidEnterBackground`) | **iOS 17+:** `applicationProtectedDataWillBecomeUnavailable` |
| **Background Snapshots** | Sensitive data in app switcher snapshots | `applicationDidEnterBackground` — hide sensitive views |
| **Keyboard Cache** | Sensitive data in keyboard cache | `UITextField` — `textContentType` = `.oneTimeCode`, `.password` |
| **Analytics/Logging** | Sensitive data in logs, analytics | **OSLog** — `os_log` with `OS_LOG_TYPE_DEBUG` |
| **2024-2025: App Intents / Siri** | `AppIntent` — shortcuts expose data | Check `AppShortcutsProvider` |
| **2024-2025: Live Activities** | `ActivityKit` — lock screen data | `Activity<Attributes>` — sensitive data on lock screen |
| **2024-2025: Widgets** | `WidgetKit` — data in widgets | `TimelineEntry` — check for PII |
| **2024-2025: App Clips** | `AppClip` — limited data | `NSUserActivity` — check `userInfo` |

### Phase 4: Exploitation & Post-Exploitation

#### 1. Frida/Objection Exploitation (2024-2025 Enhanced)
```javascript
// Frida hook example - Swift async/await
Interceptor.attach(Module.findExportByName(null, "swift_getAsyncFunctionPointer"), {
    onEnter: function(args) {
        console.log("Swift async function called");
    }
});

// Frida hook - URLSession
Interceptor.attach(ObjC.classes.NSURLSession["- dataTaskWithRequest:completionHandler:"].implementation, {
    onEnter: function(args) {
        var request = args[2];
        console.log("Request URL: " + request.URL().absoluteString());
        console.log("Headers: " + request.allHTTPHeaderFields());
    },
    onLeave: function(retval) {}
});

// Objection keychain dump (2024-2025: Objection 1.0+)
objection -g com.target.app explore
> ios keychain dump

// Objection SSL pinning bypass (2024-2025: 90%+ coverage)
objection -g com.target.app explore
> ios sslpinning disable

// Objection 2024-2025: New commands
> ios hooking list classes
> ios hooking search_class Keychain
> ios hooking watch_class_method "NSUserDefaults" "setObject:forKey:"
// ... many more
```

#### 2. Keychain Dumping
```bash
# Objection
objection -g com.target.app explore
> ios keychain dump

# Frida
frida -U -f com.target.app -l keychain_dump.js --no-pause

# 2024-2025: frida-ios-dump for App Store apps (requires jailbreak)
git clone https://github.com/AloneMonkey/frida-ios-dump
cd frida-ios-dump
python3 dump.py com.target.app
```

#### 3. Network Traffic Interception
```bash
# Frida SSL pinning bypass
frida -U -f com.target.app -l ssl_pinning_bypass.js --no-pause

# Objection
objection -g com.target.app explore
> ios sslpinning disable

# 2024-2025: HTTP/2 + QUIC inspection
# Frida: Hook NSURLSession + CFNetwork + Network.framework
# mitmproxy with Frida script for HTTP/2
```

#### 4. Binary Modification (Re-signing) (2024-2025: zsign)
```bash
# Extract IPA
unzip app.ipa -d app_extracted

# Modify binary (Hopper/Ghidra/IDA)

# Re-sign with zsign (2024-2025: faster, better entitlement support)
zsign -k "iPhone Developer: Name (TEAMID)" \
      --entitlements entitlements.plist \
      -o modified.ipa \
      app_extracted/Payload/App.app

# Or traditional codesign
codesign -f -s "iPhone Developer: Name (TEAMID)" --entitlements entitlements.plist Payload/App.app

# Re-package
zip -r modified.ipa Payload/
```

#### 5. 2024-2025: Frida Gadget No-Jailbreak Injection
```bash
# 1. Download FridaGadget.dylib for iOS arm64
# https://github.com/frida/frida/releases/latest

# 2. Insert into IPA
insert_dylib --inplace --strip-codesig --weak @executable_path/Frameworks/FridaGadget.dylib Payload/App.app/App

# 3. Copy FridaGadget.dylib to Frameworks/
cp FridaGadget.dylib Payload/App.app/Frameworks/

# 4. Re-sign with entitlements for Frida
cat > entitlements.plist << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.cs.allow-dyld-environment-variables</key>
    <true/>
    <key>com.apple.security.cs.allow-unsigned-executable-memory</key>
    <true/>
    <key>com.apple.security.cs.debugger</key>
    <true/>
    <key>get-task-allow</key>
    <true/>
</dict>
</plist>
EOF

codesign -f -s "iPhone Developer: Name (TEAMID)" --entitlements entitlements.plist Payload/App.app

# 5. Install on device (iOS 17.4+ EU: AltStore/SideStore; else: Xcode/ios-deploy)
ios-deploy --bundle modified.ipa
```

### Phase 5: Post-Exploitation
1. **Data Exfiltration:** Keychain, NSUserDefaults, CoreData, Keychain, Pasteboard
2. **Persistence:** Keychain persistence, Keychain access groups, App Groups
3. **Lateral Movement:** Universal Links, URL Schemes, Associated Domains
4. **Cleanup:** Remove Frida/Objection traces, clear logs

---

## Validation Criteria

| Test | Pass Criteria |
|---|---|
| Binary Analysis | Identify encryption, entitlements, symbols, PAC, Hardened Runtime |
| Static Analysis | Find hardcoded secrets, URL schemes, Privacy Manifest |
| Dynamic Analysis | Hook methods, dump keychain, intercept traffic, bypass PAC |
| Jailbreak Bypass | Bypass jailbreak detection (rootless/rootful) |
| SSL Pinning Bypass | Intercept HTTPS traffic (Frida/Objection/Friida Gadget) |
| Keychain Dump | Extract keychain items (including iCloud sync items) |
| Data Storage | Find sensitive data in storage (SwiftData, Keychain, etc.) |
| 2024-2025: No-Jailbreak | Frida Gadget injection + re-sign successful |

---

## False Positive Reduction

| Scenario | Not a Vulnerability |
|---|---|
| Encrypted storage | Data properly encrypted (SQLCipher, Realm encryption) |
| Proper Keychain usage | `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` or `WhenPasscodeSetThisDeviceOnly` |
| SSL Pinning enforced | Cannot bypass pinning (even with Frida Gadget) |
| No sensitive data in logs | No PII in logs (OSLog, NSLog) |
| Proper ATS configuration | ATS enforced, no `NSAllowsArbitraryLoads` |
| Hardened Runtime enforced | DYLD injection blocked, requires re-sign |
| Pointer Authentication Codes | PAC-signed binaries resist ROP/JOP |

---

## Attack Chains

| Chain | Initial | Intermediate | Final Impact |
|---|---|---|---|
| Static Analysis → Secrets | Hardcoded API keys | API access | Data breach |
| Keychain → Credential Theft | Insecure Keychain | Credential theft | Account takeover |
| Network → MITM | No SSL pinning | Traffic interception | Data theft |
| Runtime → RCE | Frida/Objection hook | Method swizzling | Logic bypass |
| URL Scheme → XSS | URL scheme hijack | XSS in WebView | Session theft |
| Frida Gadget → No-Jailbreak | Gadget injection | Full runtime access | All above without jailbreak |
| 2024-2025: App Clip → Data | App Clip launch | NSUserActivity data | Limited data access |
| 2024-2025: Live Activity → PII | Lock screen widget | Activity attributes | PII on lock screen |

---

## Evidence Requirements
- Static analysis findings (screenshots, reports)
- Dynamic analysis logs (Frida/Objection output)
- Keychain dump output
- Network traffic captures (PCAP)
- Modified IPA (re-signed)
- Frida Gadget injection proof
- Reproduction steps

---

## Failure Modes
- Jailbreak detection prevents analysis
- SSL Pinning prevents interception
- Code obfuscation prevents static analysis
- Anti-tamper prevents re-signing
- App Store version cannot be analyzed (encrypted)
- Certificate pinning prevents MITM
- Keychain properly configured
- ATS enforced
- Hardened Runtime + PAC blocks injection without re-sign
- Lockdown Mode enabled
- Advanced Data Protection enabled

---

## References and Provenance

- **Primary:** AgntX-Hunter Offensive/RedTeam/Mobile family skill (iOS redteam pipeline)
- **Primary:** OWASP Mobile Security Testing Guide (MSTG) — https://github.com/OWASP/owasp-mstg
- **Primary:** OWASP Mobile Top 10 2024 — https://owasp.org/www-project-mobile-top-10/
- **Tool:** Frida — https://frida.re/
- **Tool:** Objection — https://github.com/sensepost/objection
- **Tool:** Hopper — https://www.hopperapp.com/
- **Tool:** Ghidra — https://ghidra-sre.org/
- **Tool:** IDA Pro — https://hex-rays.com/ida-pro/
- **Tool:** Dopamine Jailbreak — https://github.com/DopamineTeam/Dopamine
- **Tool:** palera1n Jailbreak — https://github.com/palera1n/palera1n
- **Tool:** Frida Gadget — https://github.com/frida/frida-gadget
- **Tool:** zsign — https://github.com/zhlynn/zsign
- **Reference:** iOS Security Guide — https://www.apple.com/business/docs/iOS_Security_Guide.pdf
- **Reference:** iOS Hacker's Handbook — Charlie Miller, Dion Blazakis, et al.
- **2024-2025:** iOS 18 Security Features (ZDI 2025), EU DMA Sideloading, Objection 1.0

---

## Related Skills & Capabilities

- `skills/offensive/redteam/mobile/ios-redteam-pipeline/` — This skill
- `skills/vuln-mobile/` — Mobile vulnerability classes
- `skills/web/ssrf/` — SSRF via mobile app
- `skills/web/api_trust/` — Mobile API security
- `capabilities/recon/ios-app-analysis/` — iOS app analysis capability

---

## Tests and Acceptance Criteria

- System can describe iOS redteam hunting purpose
- System can perform static analysis on IPA (including PAC, Hardened Runtime, Privacy Manifest)
- System can perform dynamic analysis with Frida/Objection (including Swift concurrency hooks)
- System can bypass jailbreak detection and SSL pinning (including Frida Gadget no-jailbreak)
- System can extract keychain data (including iCloud sync items)
- System enforces safety constraints (scope, test devices only)