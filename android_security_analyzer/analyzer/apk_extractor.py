"""
apk_extractor.py

Parses an APK (Androguard for the manifest/ZIP, a small built-in DEX reader
for the bytecode) and extracts FOUR groups of security-related features:

    1. Permissions            (AndroidManifest <uses-permission> + component-bound ones)
    2. Intents                (<intent-filter> actions & categories)
    3. API calls              (sensitive framework methods in the DEX method table)
    4. Structural properties  (components, exported, native code, debuggable,
                               hard-coded URLs / IPs, obfuscation, target SDK)

Satisfies:
    FR-3: decompile the APK and extract manifest/code structure
    FR-4: extract permissions, declared intents, API calls and other
          security-related features

Why a custom DEX reader?  In a DEX file the class name and the method name of
a call are stored as SEPARATE strings, so searching the raw bytes for
"Landroid/telephony/SmsManager;->sendTextMessage" never matches.  Reading the
real method table (method_ids -> class + name) is exact, needs no
decompilation, and is fast (well within NFR-1).
"""

import os
import re
import struct

# Androguard logs very verbosely; silence it before importing.
try:
    from loguru import logger as _loguru_logger
    _loguru_logger.remove()
    _loguru_logger.add(lambda msg: None)
except ImportError:
    pass

from androguard.core.apk import APK

from analyzer.feature_schema import (
    FEATURE_PERMISSIONS, FEATURE_INTENTS, FEATURE_API_CALLS, FEATURE_COMMANDS,
    DANGEROUS_PERMISSIONS, SUSPICIOUS_INTENTS, SUSPICIOUS_APIS,
    ALL_FEATURES, empty_feature_dict, friendly_name, short_permission_name,
)

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

CATEGORY_KEYWORDS = {
    "calculator": ["calc", "calculator"],
    "flashlight": ["flash", "torch", "light"],
    "photo_editor": ["photo", "camera", "edit", "gallery", "picture"],
    "messaging": ["sms", "message", "chat", "messenger"],
    "social": ["social", "friend", "share", "connect"],
    "finance": ["bank", "wallet", "pay", "upi", "finance", "loan"],
    "navigation": ["map", "gps", "navigat", "route"],
    "game": ["game", "play", "puzzle", "arcade"],
    "utility": ["tool", "util", "clean", "booster", "manager"],
}


def guess_category(app_name: str, package_name: str) -> str:
    text = f"{app_name} {package_name}".lower()
    for category, keywords in CATEGORY_KEYWORDS.items():
        if any(kw in text for kw in keywords):
            return category
    return "unknown"


class APKAnalysisError(Exception):
    """Raised when an uploaded file cannot be parsed as a valid APK (FR-2)."""
    pass


# ---------------------------------------------------------------------------
# Minimal DEX reader (header -> string_ids / type_ids / method_ids)
# ---------------------------------------------------------------------------
_FRAMEWORK_PREFIXES = ("Landroid/", "Ljava/", "Ljavax/", "Ldalvik/", "Lorg/apache/",
                       "Lorg/json/", "Lkotlin/", "Landroidx/", "Lcom/google/android/",
                       "Lcom/google/firebase/", "Lcom/android/")

_URL_RE = re.compile(r"https?://[^\s\"'<>\\]{3,}")
_IP_URL_RE = re.compile(r"^https?://(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d+)?(?:/|$)")
_URL_IGNORE = ("schemas.android.com", "www.w3.org", "xmlpull.org", "ns.adobe.com",
               "www.apache.org", "java.sun.com", "apache.org/xml", "xml.org",
               "localhost", "127.0.0.1", "0.0.0.0", "example.com", "www.google.com/schemas",
               "developer.android.com", "developers.google.com", "github.com",
               "creativecommons.org", "www.gnu.org", "www.opensource.org")


def _read_uleb128(buf: bytes, pos: int):
    result, shift = 0, 0
    while True:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, pos
        shift += 7


def parse_dex(dex: bytes) -> dict:
    """
    Returns {"pairs": set((class_descriptor, method_name)), "types": set(str),
             "app_class_names": [str], "strings": [str]}  for ONE dex file.
    Returns empty collections if the bytes are not a valid DEX (never raises).
    """
    out = {"pairs": set(), "types": set(), "app_class_names": [], "strings": []}
    try:
        if len(dex) < 0x70 or dex[:4] != b"dex\n":
            return out
        s_size, s_off = struct.unpack_from("<II", dex, 0x38)
        t_size, t_off = struct.unpack_from("<II", dex, 0x40)
        m_size, m_off = struct.unpack_from("<II", dex, 0x58)
        strings = []
        for (data_off,) in struct.iter_unpack("<I", dex[s_off:s_off + 4 * s_size]):
            _, pos = _read_uleb128(dex, data_off)
            end = dex.find(b"\x00", pos)
            strings.append(dex[pos:end].decode("utf-8", errors="ignore"))
        types = [strings[i] for (i,) in struct.iter_unpack("<I", dex[t_off:t_off + 4 * t_size])
                 if i < len(strings)]
        pairs = set()
        for class_idx, _proto, name_idx in struct.iter_unpack("<HHI", dex[m_off:m_off + 8 * m_size]):
            if class_idx < len(types) and name_idx < len(strings):
                pairs.add((types[class_idx], strings[name_idx]))
        out["pairs"] = pairs
        out["types"] = set(types)
        out["app_class_names"] = [t for t in types
                                  if t.startswith("L") and not t.startswith(_FRAMEWORK_PREFIXES)]
        out["strings"] = strings
    except Exception:
        pass
    return out


class DexIndex:
    """Everything the Drebin matchers need, merged over all classes*.dex files."""

    _CMD_WORDS = re.compile(r"(?<![A-Za-z0-9_])(chmod|chown|mount|remount)(?![A-Za-z0-9_])")

    def __init__(self, parsed_list):
        self.pairs, self.types, self.strings, self.app_classes = set(), set(), set(), []
        for p in parsed_list:
            self.pairs |= p["pairs"]
            self.types |= p["types"]
            self.strings.update(p["strings"])
            self.app_classes += p["app_class_names"]
        self.method_names = {n for _, n in self.pairs}
        self.simple_types = set()
        for t in self.types:
            if t.startswith("L") and t.endswith(";"):
                simple = t[1:-1].split("/")[-1]
                self.simple_types.add(simple)
                self.simple_types.add(simple.split("$")[0])
        self.simple_pairs = {(c[1:-1].split("/")[-1], n) for c, n in self.pairs if c.startswith("L")}
        blob = "\n".join(x for x in self.strings if len(x) < 300)
        self.cmd_words = set(self._CMD_WORDS.findall(blob))
        self.blob = blob

    # --- Drebin API feature matching ---------------------------------
    def has_api(self, name: str) -> bool:
        if name.startswith("L") and "." in name and name[1].islower():
            head, last = name.rsplit(".", 1)
            cls = head.replace(".", "/") + ";"
            if last[0].isupper():                       # class-level, e.g. Ljavax.crypto.Cipher
                return (head + "." + last).replace(".", "/") + ";" in self.types
            return (cls, last) in self.pairs            # method-level, e.g. Ljava.lang.Class.forName
        if "." in name and name[0].islower():           # dotted class, e.g. android.os.Binder
            return "L" + name.replace(".", "/") + ";" in self.types
        if "." in name:                                 # Simple.method, e.g. Runtime.exec
            simple, meth = name.split(".", 1)
            return (simple, "<init>" if meth == "init" else meth) in self.simple_pairs
        return name in self.simple_types or name in self.method_names   # DexClassLoader, transact ...

    def has_command(self, name: str) -> bool:
        if name.startswith("/"):
            return name in self.blob
        if name in self.cmd_words:
            return True
        return name in self.method_names                # e.g. createSubprocess


def _obfuscation_ratio(class_names: list) -> float:
    """Fraction of app classes whose simple name is <=2 chars (a, b, aa ...)."""
    if len(class_names) < 10:
        return 0.0
    short = 0
    for c in class_names:
        simple = c.rstrip(";").split("/")[-1].split("$")[0]
        if len(simple) <= 2:
            short += 1
    return round(short / len(class_names), 2)


def _analyze_manifest(apk) -> dict:
    """Walk AndroidManifest.xml once; returns components, intents and flags."""
    info = {
        "activities": 0, "services": 0, "receivers": 0, "providers": 0,
        "exported": 0, "intent_actions": set(), "intent_categories": set(),
        "component_permissions": set(), "debuggable": False, "allow_backup": True,
        "exported_names": [],
    }
    xml = apk.get_android_manifest_xml()
    app = xml.find("application") if xml is not None else None
    if app is None:
        return info

    info["debuggable"] = str(app.get(ANDROID_NS + "debuggable", "false")).lower() == "true"
    info["allow_backup"] = str(app.get(ANDROID_NS + "allowBackup", "true")).lower() != "false"

    tag_to_key = {"activity": "activities", "activity-alias": "activities",
                  "service": "services", "receiver": "receivers", "provider": "providers"}
    for tag, key in tag_to_key.items():
        for comp in app.findall(tag):
            info[key] += 1
            filters = comp.findall("intent-filter")
            for flt in filters:
                for a in flt.findall("action"):
                    n = a.get(ANDROID_NS + "name")
                    if n:
                        info["intent_actions"].add(n)
                for c in flt.findall("category"):
                    n = c.get(ANDROID_NS + "name")
                    if n:
                        info["intent_categories"].add(n)
            perm = comp.get(ANDROID_NS + "permission")
            if perm:
                info["component_permissions"].add(perm)
            exp_attr = comp.get(ANDROID_NS + "exported")
            if exp_attr is not None:
                exported = str(exp_attr).lower() == "true"
            else:
                exported = bool(filters)   # legacy default: exported iff it has an intent-filter
            # The main LAUNCHER activity must be exported - not a real exposure.
            is_launcher = any(
                c.get(ANDROID_NS + "name") == "android.intent.category.LAUNCHER"
                for f in filters for c in f.findall("category")
            )
            if exported and not is_launcher:
                info["exported"] += 1
                info["exported_names"].append(comp.get(ANDROID_NS + "name") or "?")
    return info


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------
def extract_apk_info(apk_path: str) -> dict:
    """
    Parses the APK and returns a dict with
        app_name, package_name, category (guessed), permissions,
        feature_dict / feature_vector (aligned to ALL_FEATURES),
        extracted: grouped, human-readable view of everything found
    Raises APKAnalysisError if the file is not a valid APK (FR-2).
    """
    if not os.path.exists(apk_path):
        raise APKAnalysisError(f"File not found: {apk_path}")

    try:
        apk = APK(apk_path)
        if not apk.is_valid_APK():
            raise APKAnalysisError("The uploaded file could not be recognized as a valid Android APK.")
    except APKAnalysisError:
        raise
    except Exception as e:
        raise APKAnalysisError(f"Failed to parse APK: {e}")

    package_name = apk.get_package() or "unknown.package"
    app_name = apk.get_app_name() or package_name

    features = empty_feature_dict()
    permissions = list(apk.get_permissions())

    try:
        manifest = _analyze_manifest(apk)
    except Exception:
        manifest = {"activities": 0, "services": 0, "receivers": 0, "providers": 0,
                    "exported": 0, "intent_actions": set(), "intent_categories": set(),
                    "component_permissions": set(), "debuggable": False,
                    "allow_backup": True, "exported_names": []}

    # ---- 1. PERMISSIONS (115) -------------------------------------------
    component_bound = [p for p in manifest["component_permissions"] if p not in permissions]
    all_perms = permissions + component_bound
    perm_shorts = {short_permission_name(p) for p in all_perms}
    for perm in FEATURE_PERMISSIONS:
        if perm in perm_shorts:
            features[perm] = 1

    # ---- DEX index for groups 2-4 (best-effort: NFR-5) --------------------
    try:
        ix = DexIndex([parse_dex(d) for d in apk.get_all_dex()])
    except Exception:
        ix = DexIndex([])

    # ---- 2. INTENTS (24): manifest actions OR the same constant in the code ----
    declared_intents = sorted(manifest["intent_actions"] | manifest["intent_categories"])
    for it in FEATURE_INTENTS:
        if it in manifest["intent_actions"] or it in ix.strings:
            features[it] = 1

    # ---- 3. API CALLS (69) ------------------------------------------------
    detected_apis = [a for a in FEATURE_API_CALLS if ix.has_api(a)]
    for a in detected_apis:
        features[a] = 1

    # ---- 4. COMMANDS & SYSTEM STRINGS (7) ---------------------------------
    detected_cmds = [c for c in FEATURE_COMMANDS if ix.has_command(c)]
    for c in detected_cmds:
        features[c] = 1

    # ---- structural properties: REPORT ONLY (not classifier inputs) ---------
    urls = set()
    for st in ix.strings:
        if "http" in st:
            for u in _URL_RE.findall(st):
                if not any(ig in u for ig in _URL_IGNORE):
                    urls.add(u)
    cleartext = [u for u in urls if u.startswith("http://")]
    ip_urls = [u for u in urls if _IP_URL_RE.match(u)]
    try:
        files = apk.get_files()
    except Exception:
        files = []
    has_native = any(f.startswith("lib/") and f.endswith(".so") for f in files)
    target_sdk = apk.get_target_sdk_version()
    try:
        legacy = 1 if (target_sdk is None or int(target_sdk) < 23) else 0
    except (TypeError, ValueError):
        legacy = 0
    obf = _obfuscation_ratio(ix.app_classes)

    # Extra keys (NOT in ALL_FEATURES, so the model never sees them) feed the
    # hardening advice in risk_reducer.py.
    features.update({
        "is_debuggable": int(manifest["debuggable"]), "allow_backup": int(manifest["allow_backup"]),
        "num_cleartext_http_urls": len(cleartext), "num_hardcoded_ip_urls": len(ip_urls),
        "num_exported_components": manifest["exported"], "targets_legacy_sdk": legacy,
    })

    category = guess_category(app_name, package_name)
    dangerous_found = sorted(p for p in all_perms if short_permission_name(p) in DANGEROUS_PERMISSIONS)
    matched_intents = [i for i in FEATURE_INTENTS if features[i]]
    suspicious_intents = sorted(set(i for i in matched_intents if i in SUSPICIOUS_INTENTS)
                                | set(i for i in declared_intents if i in SUSPICIOUS_INTENTS))
    extracted = {
        "permissions": {
            "requested": all_perms,
            "dangerous": dangerous_found,
            "component_bound": component_bound,
            "total": len(all_perms),
            "in_model": sum(1 for p in FEATURE_PERMISSIONS if features[p]),
        },
        "intents": {
            "all": declared_intents,
            "matched": matched_intents,
            "suspicious": suspicious_intents,
            "total": len(declared_intents),
        },
        "api_calls": {
            "detected": [{"api": a, "label": friendly_name(a),
                          "suspicious": a in SUSPICIOUS_APIS} for a in detected_apis],
            "framework_methods_scanned": len(ix.pairs),
            "total": len(detected_apis),
        },
        "commands": {
            "detected": [{"name": c, "label": friendly_name(c)} for c in detected_cmds],
            "total": len(detected_cmds),
        },
        "structural": {
            "activities": manifest["activities"],
            "services": manifest["services"],
            "receivers": manifest["receivers"],
            "providers": manifest["providers"],
            "exported_components": manifest["exported"],
            "exported_names": manifest["exported_names"][:8],
            "native_code": bool(has_native),
            "debuggable": bool(manifest["debuggable"]),
            "allow_backup": bool(manifest["allow_backup"]),
            "hardcoded_urls": len(urls),
            "cleartext_urls": len(cleartext),
            "ip_urls": len(ip_urls),
            "sample_urls": sorted(urls)[:6],
            "obfuscation_ratio": obf,
            "min_sdk": apk.get_min_sdk_version(),
            "target_sdk": target_sdk,
            "legacy_target": bool(legacy),
        },
    }

    return {
        "app_name": app_name,
        "package_name": package_name,
        "category": category,
        "permissions": all_perms,
        "feature_dict": features,
        "feature_vector": [features[f] for f in ALL_FEATURES],
        "extracted": extracted,
    }
