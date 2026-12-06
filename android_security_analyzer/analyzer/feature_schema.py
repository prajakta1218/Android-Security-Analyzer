"""
feature_schema.py

Single source of truth for every feature the ML classifier uses.

The classifier is trained on the real **Drebin-215** dataset (data/drebin.csv):
215 binary features pulled from Android apps, in four groups.  The exact column
order lives in data/drebin_features.json, and BOTH the training script and the
live APK extractor import this module, so the vector built at prediction time
always lines up with the vector the model was trained on.

Feature groups (SRS FR-4: "permissions, intents, API calls and other
security-related features"):

    1. PERMISSIONS   (115) - requested in AndroidManifest.xml, stored as the
                             short name, e.g. SEND_SMS
    2. INTENTS       (24)  - intent actions, e.g. BOOT_COMPLETED, NEW_OUTGOING_CALL
    3. API CALLS     (69)  - framework classes / methods used by the code,
                             e.g. TelephonyManager.getDeviceId, DexClassLoader
    4. COMMANDS      (7)   - shell commands and system paths found in the code,
                             e.g. chmod, mount, /system/bin

All 215 features are binary (0 = absent, 1 = present).
Properties such as "debuggable" or "exported components" are NOT part of
Drebin-215. The extractor still reports them (for context, in the report and
the hardening advice), but the classifier never sees them.
"""
import json
import os

_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "drebin_features.json")
with open(_PATH, encoding="utf-8") as _f:
    _RAW = json.load(_f)["features"]

ALL_FEATURES = [x["name"] for x in _RAW]
_GROUP_OF = {x["name"]: x["group"] for x in _RAW}

FEATURE_PERMISSIONS = [n for n in ALL_FEATURES if _GROUP_OF[n] == "Permissions"]
FEATURE_INTENTS = [n for n in ALL_FEATURES if _GROUP_OF[n] == "Intents"]
FEATURE_API_CALLS = [n for n in ALL_FEATURES if _GROUP_OF[n] == "API calls"]
FEATURE_COMMANDS = [n for n in ALL_FEATURES if _GROUP_OF[n] == "Commands & system strings"]

FEATURE_GROUPS = {
    "Permissions": FEATURE_PERMISSIONS,
    "Intents": FEATURE_INTENTS,
    "API calls": FEATURE_API_CALLS,
    "Commands & system strings": FEATURE_COMMANDS,
}

# Every Drebin feature is binary, so no numeric features exist any more.
NUMERIC_FEATURES = set()

PERM_PREFIX = "android.permission."


def short_permission_name(name: str) -> str:
    """'android.permission.SEND_SMS' / 'com.android.x.permission.Y' -> 'SEND_SMS' / 'Y'."""
    return name.rsplit(".", 1)[-1]


def full_permission_name(short: str) -> str:
    return PERM_PREFIX + short


# ---------------------------------------------------------------------------
# "Dangerous / suspicious" subsets (drive the report highlights only; the
# model learns its own weighting from the data)
# ---------------------------------------------------------------------------
DANGEROUS_PERMISSIONS = {p for p in (
    "SEND_SMS", "RECEIVE_SMS", "READ_SMS", "WRITE_SMS", "RECEIVE_MMS", "RECEIVE_WAP_PUSH",
    "BROADCAST_SMS", "READ_CONTACTS", "WRITE_CONTACTS", "CAMERA", "RECORD_AUDIO",
    "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "READ_CALL_LOG", "WRITE_CALL_LOG",
    "CALL_PHONE", "CALL_PRIVILEGED", "PROCESS_OUTGOING_CALLS", "READ_PHONE_STATE",
    "MODIFY_PHONE_STATE", "GET_ACCOUNTS", "READ_CALENDAR", "WRITE_CALENDAR",
    "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "INSTALL_PACKAGES",
    "DELETE_PACKAGES", "SYSTEM_ALERT_WINDOW", "WRITE_SECURE_SETTINGS", "READ_LOGS",
    "MOUNT_UNMOUNT_FILESYSTEMS", "MOUNT_FORMAT_FILESYSTEMS", "MASTER_CLEAR", "REBOOT",
    "BIND_DEVICE_ADMIN", "BIND_ACCESSIBILITY_SERVICE", "READ_HISTORY_BOOKMARKS",
    "WRITE_HISTORY_BOOKMARKS", "USE_CREDENTIALS", "CHANGE_COMPONENT_ENABLED_STATE",
    "RESTART_PACKAGES", "KILL_BACKGROUND_PROCESSES", "DISABLE_KEYGUARD", "READ_PROFILE",
    "READ_SOCIAL_STREAM", "ADD_VOICEMAIL", "WRITE_APN_SETTINGS",
) if p in FEATURE_PERMISSIONS}

SUSPICIOUS_INTENTS = {i for i in (
    "android.intent.action.BOOT_COMPLETED", "android.intent.action.NEW_OUTGOING_CALL",
    "android.intent.action.PACKAGE_ADDED", "android.intent.action.PACKAGE_REMOVED",
    "android.intent.action.PACKAGE_REPLACED", "android.intent.action.PACKAGE_DATA_CLEARED",
    "android.intent.action.PACKAGE_RESTARTED", "android.intent.action.CALL",
    "android.intent.action.CALL_BUTTON", "android.intent.action.ACTION_SHUTDOWN",
    "intent.action.RUN",
) if i in FEATURE_INTENTS}

SUSPICIOUS_APIS = {a for a in (
    "Runtime.exec", "Process.start", "ProcessBuilder", "DexClassLoader", "PathClassLoader",
    "URLClassLoader", "defineClass", "findClass", "Runtime.load", "Runtime.loadLibrary",
    "System.loadLibrary", "android.telephony.SmsManager", "android.telephony.gsm.SmsManager",
    "sendDataMessage", "sendMultipartTextMessage", "divideMessage", "abortBroadcast",
    "TelephonyManager.getDeviceId", "TelephonyManager.getSubscriberId",
    "TelephonyManager.getLine1Number", "TelephonyManager.getSimSerialNumber",
    "Ljava.lang.Class.forName", "Ljavax.crypto.Cipher", "Ljavax.crypto.spec.SecretKeySpec",
    "PackageInstaller", "android.content.pm.Signature",
) if a in FEATURE_API_CALLS}

SUSPICIOUS_COMMANDS = set(FEATURE_COMMANDS)


def group_of(feature: str) -> str:
    return _GROUP_OF.get(feature, "Other")


def empty_feature_dict():
    """Return a dict with every feature initialised to 0."""
    return {f: 0 for f in ALL_FEATURES}


def add_derived(fd: dict) -> dict:
    """Kept for compatibility with older modules. Drebin-215 has no derived
    features, so there is nothing to recompute."""
    return fd


def feature_dict_to_vector(feature_dict):
    """Convert a {feature_name: value} dict into an ordered list matching ALL_FEATURES."""
    return [feature_dict.get(f, 0) for f in ALL_FEATURES]


# ---------------------------------------------------------------------------
# Human-readable names (used by SHAP explanations, remediation plan, reports)
# ---------------------------------------------------------------------------
_PERM_LABELS = {
    "SEND_SMS": "Send SMS messages", "RECEIVE_SMS": "Receive SMS messages", "READ_SMS": "Read SMS messages",
    "WRITE_SMS": "Modify SMS messages", "RECEIVE_MMS": "Receive MMS messages",
    "RECEIVE_WAP_PUSH": "Receive WAP-push messages", "BROADCAST_SMS": "Broadcast SMS events",
    "BROADCAST_WAP_PUSH": "Broadcast WAP-push events", "READ_PHONE_STATE": "Read phone status/identity",
    "GET_ACCOUNTS": "List accounts on the device", "USE_CREDENTIALS": "Use stored account credentials",
    "MANAGE_ACCOUNTS": "Add/remove accounts", "AUTHENTICATE_ACCOUNTS": "Act as an account authenticator",
    "ACCOUNT_MANAGER": "Act as the account manager", "INSTALL_PACKAGES": "Install apps silently",
    "DELETE_PACKAGES": "Uninstall apps", "CAMERA": "Access camera", "RECORD_AUDIO": "Record audio",
    "INTERNET": "Internet access", "ACCESS_FINE_LOCATION": "Access precise location",
    "ACCESS_COARSE_LOCATION": "Access approximate location",
    "ACCESS_MOCK_LOCATION": "Create mock locations", "READ_CONTACTS": "Read contacts",
    "WRITE_CONTACTS": "Modify contacts", "READ_CALENDAR": "Read calendar", "WRITE_CALENDAR": "Modify calendar",
    "READ_CALL_LOG": "Read call history", "WRITE_CALL_LOG": "Modify call history",
    "CALL_PHONE": "Make phone calls directly", "CALL_PRIVILEGED": "Call any number (incl. emergency)",
    "PROCESS_OUTGOING_CALLS": "Monitor/redirect outgoing calls", "MODIFY_PHONE_STATE": "Change phone state",
    "READ_EXTERNAL_STORAGE": "Read shared storage", "WRITE_EXTERNAL_STORAGE": "Write shared storage",
    "RECEIVE_BOOT_COMPLETED": "Start automatically at boot", "WAKE_LOCK": "Keep the device awake",
    "SYSTEM_ALERT_WINDOW": "Draw over other apps", "BIND_DEVICE_ADMIN": "Device Administrator access",
    "BIND_ACCESSIBILITY_SERVICE": "Use Accessibility Service", "READ_LOGS": "Read system logs",
    "WRITE_SECURE_SETTINGS": "Change secure system settings", "WRITE_SETTINGS": "Change system settings",
    "MOUNT_UNMOUNT_FILESYSTEMS": "Mount/unmount file systems", "MOUNT_FORMAT_FILESYSTEMS": "Format storage",
    "MASTER_CLEAR": "Factory-reset the device", "REBOOT": "Reboot the device",
    "CHANGE_COMPONENT_ENABLED_STATE": "Enable/disable app components", "RESTART_PACKAGES": "Restart other apps",
    "KILL_BACKGROUND_PROCESSES": "Kill background apps", "GET_TASKS": "See running apps",
    "DISABLE_KEYGUARD": "Disable the lock screen", "READ_HISTORY_BOOKMARKS": "Read browser history",
    "WRITE_HISTORY_BOOKMARKS": "Modify browser history", "READ_PROFILE": "Read the owner's profile",
    "WRITE_PROFILE": "Modify the owner's profile", "READ_SOCIAL_STREAM": "Read social-stream data",
    "WRITE_SOCIAL_STREAM": "Modify social-stream data", "ADD_VOICEMAIL": "Add voicemail",
    "WRITE_APN_SETTINGS": "Change mobile-network (APN) settings", "NFC": "Use NFC",
    "BLUETOOTH": "Use Bluetooth", "BLUETOOTH_ADMIN": "Manage Bluetooth", "VIBRATE": "Control vibration",
    "DUMP": "Dump system state", "REORDER_TASKS": "Reorder running apps", "SET_TIME": "Set the system time",
    "STATUS_BAR": "Control the status bar", "EXPAND_STATUS_BAR": "Expand the status bar",
    "INSTALL_LOCATION_PROVIDER": "Install a location provider", "BIND_VPN_SERVICE": "Act as a VPN service",
    "CLEAR_APP_USER_DATA": "Clear other apps' data", "CLEAR_APP_CACHE": "Clear all app caches",
    "DELETE_CACHE_FILES": "Delete other apps' cache", "HARDWARE_TEST": "Access hardware-test functions",
}
_INTENT_LABELS = {
    "android.intent.action.BOOT_COMPLETED": "Intent: runs when the phone boots",
    "android.intent.action.NEW_OUTGOING_CALL": "Intent: watches outgoing calls",
    "android.intent.action.PACKAGE_ADDED": "Intent: watches app installs",
    "android.intent.action.PACKAGE_REMOVED": "Intent: watches app removals",
    "android.intent.action.PACKAGE_REPLACED": "Intent: watches app updates",
    "android.intent.action.PACKAGE_CHANGED": "Intent: watches app changes",
    "android.intent.action.PACKAGE_DATA_CLEARED": "Intent: watches when app data is cleared",
    "android.intent.action.PACKAGE_RESTARTED": "Intent: watches app restarts",
    "android.intent.action.SEND": "Intent: handles content sharing", "android.intent.action.SENDTO": "Intent: handles send-to requests",
    "android.intent.action.SEND_MULTIPLE": "Intent: handles multi-item sharing",
    "android.intent.action.CALL": "Intent: places phone calls", "android.intent.action.CALL_BUTTON": "Intent: reacts to the call button",
    "android.intent.action.SCREEN_ON": "Intent: runs when the screen turns on",
    "android.intent.action.SCREEN_OFF": "Intent: runs when the screen turns off",
    "android.intent.action.ACTION_SHUTDOWN": "Intent: runs when the phone shuts down",
    "android.intent.action.ACTION_POWER_CONNECTED": "Intent: watches charger connection",
    "android.intent.action.ACTION_POWER_DISCONNECTED": "Intent: watches charger removal",
    "android.intent.action.BATTERY_LOW": "Intent: watches low battery", "android.intent.action.BATTERY_OKAY": "Intent: watches battery recovery",
    "android.intent.action.TIME_SET": "Intent: watches clock changes", "android.intent.action.TIMEZONE_CHANGED": "Intent: watches time-zone changes",
    "android.intent.action.SET_WALLPAPER": "Intent: sets the wallpaper", "intent.action.RUN": "Intent: custom RUN action",
}
_API_LABELS = {
    "Runtime.exec": "API: executes shell commands", "Process.start": "API: spawns external processes",
    "ProcessBuilder": "API: spawns external processes (ProcessBuilder)", "Runtime.getRuntime": "API: gets the runtime (often before exec)",
    "DexClassLoader": "API: loads extra code at runtime (DexClassLoader)", "PathClassLoader": "API: custom class loader (PathClassLoader)",
    "URLClassLoader": "API: loads code from a URL (URLClassLoader)", "ClassLoader": "API: uses class loaders",
    "defineClass": "API: defines classes at runtime", "findClass": "API: custom class lookup",
    "Runtime.load": "API: loads a native library by path", "Runtime.loadLibrary": "API: loads a native library",
    "System.loadLibrary": "API: loads native code", "Ljava.lang.Class.forName": "API: loads a class by name (reflection)",
    "android.telephony.SmsManager": "API: uses SMS manager", "android.telephony.gsm.SmsManager": "API: uses the legacy GSM SMS manager",
    "sendDataMessage": "API: sends binary SMS", "sendMultipartTextMessage": "API: sends multipart SMS from code",
    "divideMessage": "API: splits text for SMS sending", "abortBroadcast": "API: blocks broadcasts (e.g. hides SMS)",
    "TelephonyManager.getDeviceId": "API: reads IMEI/device ID", "TelephonyManager.getSubscriberId": "API: reads IMSI/subscriber ID",
    "TelephonyManager.getLine1Number": "API: reads own phone number", "TelephonyManager.getSimSerialNumber": "API: reads SIM serial number",
    "TelephonyManager.getSimOperator": "API: reads SIM operator", "TelephonyManager.getSimCountryIso": "API: reads SIM country",
    "TelephonyManager.getNetworkOperator": "API: reads network operator", "TelephonyManager.getCallState": "API: reads call state",
    "TelephonyManager.isNetworkRoaming": "API: checks roaming status", "Ljavax.crypto.Cipher": "API: uses encryption (Cipher)",
    "Ljavax.crypto.spec.SecretKeySpec": "API: builds encryption keys", "SecretKey": "API: handles secret keys", "KeySpec": "API: handles key specs",
    "PackageInstaller": "API: installs packages from code", "android.content.pm.Signature": "API: reads app signatures",
    "android.content.pm.PackageInfo": "API: reads package information", "HttpGet.init": "API: makes HTTP GET requests",
    "HttpPost.init": "API: makes HTTP POST requests", "HttpUriRequest": "API: makes HTTP requests",
    "Ljava.net.URLDecoder": "API: decodes URLs", "bindService": "API: binds to services", "Context.bindService": "API: binds to services",
    "onServiceConnected": "API: connects to bound services", "ServiceConnection": "API: uses service connections",
    "onBind": "API: exposes a bound service", "transact": "API: low-level Binder (IPC) transactions",
    "attachInterface": "API: low-level Binder interface", "getBinder": "API: gets Binder objects", "Binder": "API: uses Binder IPC",
    "android.os.Binder": "API: uses Binder IPC", "IBinder": "API: uses IBinder", "android.os.IBinder": "API: uses IBinder",
    "getCallingUid": "API: checks the caller's UID", "getCallingPid": "API: checks the caller's PID",
    "MessengerService": "API: messenger-based service", "IRemoteService": "API: remote (AIDL) service",
    "Landroid.content.Context.registerReceiver": "API: registers a receiver in code",
    "Landroid.content.Context.unregisterReceiver": "API: unregisters a receiver",
}
_COMMAND_LABELS = {
    "chmod": "Command: changes file permissions (chmod)", "chown": "Command: changes file ownership (chown)",
    "mount": "Command: mounts file systems", "remount": "Command: remounts file systems (e.g. /system)",
    "/system/bin": "Path: accesses /system/bin", "/system/app": "Path: accesses /system/app",
    "createSubprocess": "Command: creates a subprocess",
}

FRIENDLY_NAMES = {**_PERM_LABELS, **_INTENT_LABELS, **_API_LABELS, **_COMMAND_LABELS}


def friendly_name(feature: str) -> str:
    if feature.startswith(("android.permission.", "com.android.")):
        feature = short_permission_name(feature)
    if feature in FRIENDLY_NAMES:
        return FRIENDLY_NAMES[feature]
    g = _GROUP_OF.get(feature)
    if g == "Permissions":
        return feature.replace("_", " ").title()
    if g == "API calls":
        parts = feature.split(".")
        pretty = ".".join(parts[-2:]) if len(parts) > 1 else feature
        return f"API: {pretty}"
    return feature
