"""
mitigation_catalog.py

Knowledge base used by the Risk-Reduction Advisor (risk_reducer.py).
For every feature that CAN be fixed it says:
    * what an END USER can do      (user_action, revoke_type)
    * what the DEVELOPER should do (dev_action)

revoke_type
    "runtime" - dangerous runtime permission: user can revoke it in
                Settings -> Apps -> <app> -> Permissions (or `adb shell pm revoke`)
    "special" - special-access toggle in system settings (not pm-revokable)
    "none"    - normal/install-time permission, intent, API or code property:
                the user cannot switch it off; only restricting the app or
                uninstalling it helps
"""

from analyzer.feature_schema import (
    FEATURE_PERMISSIONS, FEATURE_INTENTS, FEATURE_API_CALLS, FEATURE_COMMANDS, friendly_name,
)

P = "android.permission."

RUNTIME_PERMISSIONS = {
    P + n for n in (
        "READ_SMS", "SEND_SMS", "RECEIVE_SMS", "READ_CONTACTS", "WRITE_CONTACTS",
        "CAMERA", "RECORD_AUDIO", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
        "ACCESS_BACKGROUND_LOCATION", "READ_CALL_LOG", "WRITE_CALL_LOG", "CALL_PHONE",
        "READ_PHONE_STATE", "READ_PHONE_NUMBERS", "PROCESS_OUTGOING_CALLS",
        "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "GET_ACCOUNTS",
        "READ_CALENDAR", "WRITE_CALENDAR",
    )
}

SPECIAL_ACCESS = {
    P + "SYSTEM_ALERT_WINDOW": "Settings -> Apps -> Special app access -> Display over other apps -> switch the app OFF",
    P + "BIND_ACCESSIBILITY_SERVICE": "Settings -> Accessibility -> Installed/Downloaded apps -> switch the app's service OFF",
    P + "BIND_DEVICE_ADMIN": "Settings -> Security -> Device admin apps -> deactivate the app",
    P + "REQUEST_INSTALL_PACKAGES": "Settings -> Apps -> Special app access -> Install unknown apps -> set the app to 'Not allowed'",
    P + "PACKAGE_USAGE_STATS": "Settings -> Apps -> Special app access -> Usage access -> switch the app OFF",
    P + "MANAGE_EXTERNAL_STORAGE": "Settings -> Apps -> Special app access -> All files access -> switch the app OFF",
}

# --- permission-specific developer advice (falls back to a generic sentence) ---
_PERM_DEV = {
    P + "READ_SMS": "Remove READ_SMS. Use the SMS User Consent / SMS Retriever API instead of reading the inbox.",
    P + "RECEIVE_SMS": "Remove RECEIVE_SMS. Use the SMS Retriever API for one-time-code verification.",
    P + "SEND_SMS": "Remove SEND_SMS; launch the user's SMS app with an ACTION_SENDTO intent so the user confirms the message.",
    P + "READ_CONTACTS": "Use the system contact picker (ACTION_PICK) instead of requesting blanket contact access.",
    P + "WRITE_CONTACTS": "Insert contacts via an ACTION_INSERT intent so the user approves each change.",
    P + "CAMERA": "Capture photos via an ACTION_IMAGE_CAPTURE intent if you do not need a live camera preview.",
    P + "RECORD_AUDIO": "Request microphone access only when a feature needs it, and drop it if audio is not core functionality.",
    P + "ACCESS_FINE_LOCATION": "Request ACCESS_COARSE_LOCATION only, unless turn-by-turn precision is essential.",
    P + "ACCESS_COARSE_LOCATION": "Request location only while a location feature is on screen.",
    P + "ACCESS_BACKGROUND_LOCATION": "Remove background location; use foreground-only access with a visible notification.",
    P + "READ_CALL_LOG": "Remove READ_CALL_LOG - Google Play restricts it to default dialer/assistant apps.",
    P + "WRITE_CALL_LOG": "Remove WRITE_CALL_LOG - restricted to default dialer apps.",
    P + "CALL_PHONE": "Use ACTION_DIAL so the user presses the call button.",
    P + "READ_PHONE_STATE": "Stop reading device identifiers; use a per-install random ID (UUID) instead.",
    P + "PROCESS_OUTGOING_CALLS": "Deprecated and abusable - remove it (use the CallRedirectionService role if truly needed).",
    P + "READ_EXTERNAL_STORAGE": "Use the Storage Access Framework / Photo Picker instead of broad storage access.",
    P + "WRITE_EXTERNAL_STORAGE": "Use scoped storage (MediaStore / app-specific directories) - no permission needed.",
    P + "MANAGE_EXTERNAL_STORAGE": "Remove 'All files access' unless the app is a file manager; use scoped storage.",
    P + "GET_ACCOUNTS": "Use Google Sign-In / AccountManager account chooser instead of listing accounts.",
    P + "SYSTEM_ALERT_WINDOW": "Remove overlay permission; use in-app UI or standard notifications.",
    P + "BIND_ACCESSIBILITY_SERVICE": "Only genuine accessibility tools should declare an AccessibilityService - remove it otherwise.",
    P + "BIND_DEVICE_ADMIN": "Remove the DeviceAdminReceiver unless the app is an enterprise (MDM) tool.",
    P + "REQUEST_INSTALL_PACKAGES": "Remove it; deliver updates through Google Play instead of side-loading APKs.",
    P + "PACKAGE_USAGE_STATS": "Remove usage-stats access unless it is the app's core feature (e.g. digital-wellbeing).",
    P + "RECEIVE_BOOT_COMPLETED": "Use WorkManager for deferred work instead of auto-starting at boot.",
    P + "WAKE_LOCK": "Prefer WorkManager / foreground services over holding wake locks.",
    P + "READ_CALENDAR": "Use a calendar insert/view intent instead of reading the whole calendar.",
    P + "WRITE_CALENDAR": "Use a calendar insert intent so the user confirms the event.",
}

# --- intent-specific advice ---
_INTENT = {
    "android.intent.action.BOOT_COMPLETED": (
        "Restrict the app's background activity (Settings -> Apps -> app -> Battery -> Restricted).",
        "Drop the BOOT_COMPLETED receiver; schedule work with WorkManager."),
    "android.intent.action.QUICKBOOT_POWERON": (
        "Restrict the app's background activity.", "Remove the QUICKBOOT_POWERON receiver."),
    "android.provider.Telephony.SMS_RECEIVED": (
        "Revoke the SMS permission for this app.", "Remove the SMS_RECEIVED receiver; use the SMS Retriever API."),
    "android.provider.Telephony.SMS_DELIVER": (
        "Do not make this app your default SMS app.", "Only default-SMS apps should register SMS_DELIVER."),
    "android.provider.Telephony.WAP_PUSH_RECEIVED": (
        "Do not make this app your default SMS/MMS app.", "Remove the WAP_PUSH receiver unless you are an MMS client."),
    "android.intent.action.NEW_OUTGOING_CALL": (
        "Revoke the phone permission for this app.", "Remove the outgoing-call receiver (deprecated)."),
    "android.intent.action.PHONE_STATE": (
        "Revoke the Phone permission for this app.", "Remove the phone-state receiver unless call-handling is core."),
    "android.intent.action.PACKAGE_ADDED": (
        "Restrict the app's background activity.", "Remove the PACKAGE_ADDED receiver - app-install monitoring is a malware pattern."),
    "android.intent.action.PACKAGE_REMOVED": (
        "Restrict the app's background activity.", "Remove the PACKAGE_REMOVED receiver."),
    "android.intent.action.USER_PRESENT": (
        "Restrict the app's background activity.", "Remove the USER_PRESENT receiver; it is used for unlock-triggered ads/payloads."),
    "android.intent.category.HOME": (
        "Check Settings -> Apps -> Default apps -> Home app: do not set this app as your launcher.",
        "Remove the HOME category unless the app really is a launcher."),
    "android.app.action.DEVICE_ADMIN_ENABLED": (
        "Deactivate it under Settings -> Security -> Device admin apps.",
        "Remove the device-admin receiver."),
    "android.accessibilityservice.AccessibilityService": (
        "Turn the service off under Settings -> Accessibility.", "Remove the AccessibilityService declaration."),
}

# --- API-specific advice ---
_API_DEV = {
    "SmsManager": "Remove programmatic SMS sending; open the SMS composer via an intent.",
    "Runtime;->exec": "Remove shell execution; use official Android APIs.",
    "ProcessBuilder": "Remove external process spawning.",
    "DexClassLoader": "Do not download/load code at runtime - ship all code in the APK (Play policy forbids dynamic code).",
    "Method;->invoke": "Reduce reflection; call APIs directly (also helps R8 shrinking).",
    "Class;->forName": "Avoid loading classes by string name.",
    "getDeviceId": "Stop reading IMEI; use a random per-install ID.",
    "getSubscriberId": "Stop reading IMSI; it is a persistent identifier.",
    "getLine1Number": "Do not read the phone number - ask the user to type it if needed.",
    "getLastKnownLocation": "Use the Fused Location Provider with coarse accuracy.",
    "MediaRecorder": "Make recording user-initiated and visible (foreground UI).",
    "Camera;->open": "Use CameraX with explicit user action.",
    "getInstalledPackages": "Remove app-inventory queries; use <queries> with specific packages (Android 11+).",
    "setComponentEnabledSetting": "Remove code that hides the app icon/components.",
    "abortBroadcast": "Remove broadcast aborting (used to hide incoming SMS).",
    "DevicePolicyManager": "Remove device-policy code unless building an MDM app.",
    "Base64;->decode": "Avoid decoding hidden payload strings at runtime; ship plain resources.",
    "Cipher": "Fine for legitimate encryption - review that it is not used to hide payloads.",
    "addJavascriptInterface": "Remove addJavascriptInterface or restrict WebView to trusted HTTPS content.",
    "WindowManager;->addView": "Remove overlay windows; use in-app UI.",
    "performGlobalAction": "Remove automated global actions unless the app is an accessibility tool.",
    "openConnection": "Use HTTPS only and a vetted networking library (OkHttp/Retrofit).",
}

# --- extra API advice for the Drebin-215 API / command features ---
_API_DEV.update({
    "Runtime.exec": "Remove shell execution; use official Android APIs.",
    "Process.start": "Remove external process spawning.",
    "Runtime.getRuntime": "Review why the runtime is accessed; avoid launching native processes.",
    "defineClass": "Do not define classes at runtime; ship all code in the APK.",
    "findClass": "Avoid custom class loading; ship all code in the APK.",
    "ClassLoader": "Avoid custom class loaders; ship all code in the APK.",
    "Runtime.load": "Do not load native code from arbitrary paths.",
    "loadLibrary": "Ship only the native libraries you truly need and keep them in the APK.",
    "forName": "Avoid loading classes by string name; call APIs directly.",
    "sendDataMessage": "Remove programmatic binary SMS sending.",
    "sendMultipartTextMessage": "Remove programmatic SMS sending; open the SMS composer via an intent.",
    "divideMessage": "Remove SMS-splitting code unless the app is a messaging client.",
    "TelephonyManager": "Stop reading telephony identifiers; use a random per-install ID.",
    "SecretKeySpec": "Fine for legitimate encryption - review that it is not used to hide payloads.",
    "HttpPost": "Use HTTPS only and a vetted networking library (OkHttp/Retrofit).",
    "HttpGet": "Use HTTPS only and a vetted networking library (OkHttp/Retrofit).",
    "Binder": "Review low-level Binder/IPC use; prefer documented AIDL/Messenger interfaces.",
    "transact": "Avoid raw Binder transactions; use documented AIDL interfaces.",
    "registerReceiver": "Register receivers only while needed and mark them not-exported.",
})

_COMMAND_DEV = {
    "chmod": "Remove chmod calls; apps should not change file permissions with shell commands.",
    "chown": "Remove chown calls; this needs root and is a malware pattern.",
    "mount": "Remove mount commands; they need root access.",
    "remount": "Remove remount commands; remounting /system needs root and is a malware pattern.",
    "/system/bin": "Do not call binaries in /system/bin directly; use official Android APIs.",
    "/system/app": "Do not touch /system/app; only system updates should write there.",
    "createSubprocess": "Remove subprocess creation; use official Android APIs.",
}

# --- structural features that can be fixed ---
_STRUCTURAL = {
    "is_debuggable": (
        "Do not use release apps that are debuggable - get an official build.",
        "Set android:debuggable=\"false\" (or omit it) in release builds."),
    "allow_backup": (
        "Nothing to do as a user.", "Set android:allowBackup=\"false\" (or use data-extraction rules) so app data cannot be pulled with adb backup."),
    "num_cleartext_http_urls": (
        "Prefer apps that use HTTPS only.", "Replace http:// endpoints with https:// and set usesCleartextTraffic=\"false\"."),
    "num_hardcoded_ip_urls": (
        "Be wary: apps talking to raw IP addresses often hide their servers.",
        "Use proper domain names with TLS instead of hard-coded IP addresses."),
    "num_exported_components": (
        "Nothing to do as a user.", "Set android:exported=\"false\" on components that other apps do not need, and protect the rest with permissions."),
    "targets_legacy_sdk": (
        "Prefer apps updated for recent Android versions.", "Raise targetSdkVersion to a current API level so modern permission rules apply."),
}

FIXABLE_STRUCTURAL = list(_STRUCTURAL)
# Only the features the classifier actually sees can change the score.
# Structural items are advice-only (see "hardening" in risk_reducer.py).
FIXABLE_FEATURES = (FEATURE_PERMISSIONS + FEATURE_INTENTS + FEATURE_API_CALLS
                    + FEATURE_COMMANDS)


def get_mitigation(feature: str, package: str = "<package>") -> dict:
    """Return {label, category, revoke_type, user_action, dev_action, adb}.
    Accepts a permission either as 'SEND_SMS' (Drebin feature name) or as
    'android.permission.SEND_SMS' (as found in the manifest)."""
    if feature.startswith(P):
        feature = feature[len(P):]
    label = friendly_name(feature)
    adb = None
    revoke_type = "none"

    if feature in FEATURE_PERMISSIONS:
        category = "Permission"
        full = P + feature
        dev = _PERM_DEV.get(full, f"Remove {feature} from AndroidManifest.xml if no feature needs it.")
        if full in RUNTIME_PERMISSIONS:
            revoke_type = "runtime"
            user = (f"Settings -> Apps -> (this app) -> Permissions -> set '{label}' to Don't allow.")
            adb = f"adb shell pm revoke {package} {full}"
        elif full in SPECIAL_ACCESS:
            revoke_type = "special"
            user = SPECIAL_ACCESS[full] + " (exact menu names vary by manufacturer)."
        else:
            user = ("This is an install-time permission and cannot be switched off. "
                    "Limit the app via Settings -> Apps -> (this app) -> Battery -> Restricted, or uninstall it.")
    elif feature in FEATURE_INTENTS:
        category = "Intent"
        user, dev = _INTENT.get(feature, (
            "Restrict the app's background activity or uninstall it.",
            f"Remove the '{feature.split('.')[-1]}' intent-filter if the app does not need it."))
    elif feature in FEATURE_API_CALLS:
        category = "API call"
        dev = next((v for k, v in _API_DEV.items() if k in feature),
                   "Remove or replace this API call with a safer alternative.")
        user = ("Cannot be disabled by the user - this behaviour is built into the app's code. "
                "Avoid the app or restrict it with the matching permission.")
    elif feature in FEATURE_COMMANDS:
        category = "Command / path"
        dev = _COMMAND_DEV.get(feature, "Remove this shell command / system-path access.")
        user = ("Cannot be disabled by the user - this behaviour is built into the app's code. "
                "Avoid the app, especially on a rooted device.")
    else:
        category = "Code / config"
        user, dev = _STRUCTURAL.get(feature, ("-", "-"))

    return {"label": label, "category": category, "revoke_type": revoke_type,
            "user_action": user, "dev_action": dev, "adb": adb}
