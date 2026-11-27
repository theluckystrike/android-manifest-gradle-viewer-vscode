# Android Manifest & SDK Viewer for VS Code

Inspect `AndroidManifest.xml`, `proguard-rules.pro`, `gradle.properties` and `network_security_config.xml` files in VS Code without running Gradle, `aapt2` or Android Studio. Android app configs often carry dangerous permissions, exported activities or services without permission guards, `android:debuggable="true"`, cleartext HTTP traffic, or hardcoded signing passwords in `gradle.properties`. This extension parses those files statically in plain JavaScript with zero network or subprocess calls.

![Android Manifest & SDK Viewer showing dangerous permissions, exported components, SDK targets and security findings](images/screenshot.png)

## What it opens

- `AndroidManifest.xml` manifests (package ID, SDK targets, `<uses-permission>`, `<application>` flags, `<activity>`, `<service>`, `<receiver>`, `<provider>` components and `<intent-filter>` actions/schemes).
- `network_security_config.xml` policies (`base-config`, `domain-config`, `cleartextTrafficPermitted`, `trust-anchors` and certificate `pin-set` entries).
- `gradle.properties` build flags (JVM heap args, AndroidX, Jetifier, Gradle caching, parallel build settings and signing secret checks).
- `proguard-rules.pro` shrinker rules (`-keep`, `-keepclassmembers`, `-dontwarn`, `-dontobfuscate`, `-dontshrink` and `-keepattributes`).

## The free part

- Project summary bar: shows format (`AndroidManifest.xml`, `Network Security Config`, `Gradle Properties`, or `ProGuard Rules`), line count, total entries, components and intent filters, permissions and SDK settings, hygiene checks, and static findings.
- Entries table: lists every permission, component, intent filter, network rule, Gradle property, or ProGuard directive with scope, value, posture, and finding status.
- Components & Intents view: maps exported activities, services, receivers, providers, deep-link URI schemes and intent-filter actions.
- Permissions & SDK view: summarizes dangerous permissions, `minSdkVersion` / `targetSdkVersion` targets, application security flags, and network trust anchors.
- Security Hygiene view: flags `android:debuggable="true"`, `android:usesCleartextTraffic="true"`, `android:allowBackup="true"`, unguarded `android:exported="true"` components, dangerous runtime permissions, user-CA trust anchors, hardcoded Gradle secrets, and `-dontobfuscate` rules.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown security audit for one file or a folder, compare two Android config files in Markdown, or export Markdown and CSV inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Long Android manifests and build property files bury exported components, cleartext overrides and hardcoded signing secrets across hundreds of lines. A local visual inspector puts the permission risk, intent-filter map and security findings on one screen.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-android-manifest-gradle-viewer/](https://vscode.zovo.one/extensions/zovo-android-manifest-gradle-viewer/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
