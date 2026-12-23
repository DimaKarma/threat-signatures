#!/usr/bin/env python3
"""
Compile the vendor registries used by ThreatScan.

Outputs (compact JSON, UTF-8, non-ASCII written as-is, never \\u escapes):

  signatures/threat_signatures_light.json
      Curated threat hints. Every vendor name ("v") is taken from the IEEE
      or Bluetooth SIG registry at build time; the curated tables below only
      supply the device role ("t") and the risk level ("r").

  signatures/registry_full.json
      ouis_m     IEEE MA-M (28-bit) blocks, 7 hex digits -> organisation
      ouis_s     IEEE MA-S (36-bit) blocks, 9 hex digits -> organisation
      ouis       IEEE MA-L (24-bit) blocks, 6 hex digits -> organisation
      companies  Bluetooth SIG company identifiers, 4 hex digits -> name

      Key order matters: the ThreatScan parser (FullRegistryManager) reads
      "ouis" up to the text '},"companies":' and "companies" up to the last
      '}' in the file, so "ouis" must be immediately followed by "companies"
      and "companies" must be the last key. New keys go before "ouis".

The script exits non-zero and writes nothing if any source cannot be
downloaded, returns fewer rows than expected, the generated files fail
validation (including a re-parse with a port of the app's own parsers), or the
new files lose too much compared with the last published ones (compare()).

Usage:
  python scripts/compile_registries.py          download, build, validate, compare, write
  python scripts/compile_registries.py --check  validate and compare the files already in signatures/
  --base REF   git commit that holds the last published files (default HEAD)

A curated entry that is dropped on purpose goes into scripts/reviewed_removals.json,
a new registered name of the same company into scripts/reviewed_aliases.json.
"""

import argparse
import csv
import html
import io
import json
import os
import re
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUTPUT_DIR = os.path.join(ROOT, "signatures")
LIGHT_OUTPUT = os.path.join(OUTPUT_DIR, "threat_signatures_light.json")
FULL_OUTPUT = os.path.join(OUTPUT_DIR, "registry_full.json")
REVIEWED_REMOVALS = os.path.join(ROOT, "scripts", "reviewed_removals.json")
REVIEWED_ALIASES = os.path.join(ROOT, "scripts", "reviewed_aliases.json")

IEEE_MAL_URL = "https://standards-oui.ieee.org/oui/oui.csv"
IEEE_MAM_URL = "https://standards-oui.ieee.org/oui28/mam.csv"
IEEE_MAS_URL = "https://standards-oui.ieee.org/oui36/oui36.csv"
BT_YAML_URL = "https://bitbucket.org/bluetooth-SIG/public/raw/main/assigned_numbers/company_identifiers/company_identifiers.yaml"
BT_MEMBER_UUID_URL = "https://bitbucket.org/bluetooth-SIG/public/raw/main/assigned_numbers/uuids/member_uuids.yaml"

# IEEE rejects some non-browser User-Agents, so send an ordinary one.
USER_AGENT = "Mozilla/5.0 (compatible; threat-signatures-compiler/5.0; +https://github.com/DimaKarma/threat-signatures)"

# A source that returns fewer rows than this is treated as a failed download.
MIN_MAL = 35000
MIN_MAM = 5000
MIN_MAS = 5000
MIN_SIG = 3000
MIN_MEMBER_UUIDS = 500
MIN_LIGHT_OUIS = 40
MIN_LIGHT_COMPANIES = 15

# Compared with the last published files: more removed rows than this in one
# table stops the build. Renamed makers give a warning first, then stop it.
MAX_REMOVED_SHARE = 0.02
WARN_RENAMED_SHARE = 0.02
MAX_RENAMED_SHARE = 0.10
# A fresh build is dated with the runner's clock. It must agree with the clock
# of the servers the data came from.
MAX_VERSION_DRIFT = timedelta(days=1)

SEPARATORS = (",", ":")
# ---------------------------------------------------------------------------
# Curated threat hints.
#
# "expect" is a case-insensitive substring that must appear in the IEEE / SIG
# registered name. If the prefix is not assigned, or the registered name does
# not contain it (for example after a reassignment), the entry is dropped with
# a warning. The published vendor name always comes from the registry.
#
# "k" is the device kind: "camera" or "tracker". It is left out when the maker
# or ID covers other devices too. "r" stays the risk level, so an app does not
# have to guess the kind from the risk.
#
# Only IEEE MA-L prefixes belong here. Randomised Bluetooth / Wi-Fi addresses
# (locally administered or multicast bit set, BLE random addresses) are not
# vendor prefixes and must not be listed.
# ---------------------------------------------------------------------------
CURATED_OUIS = {
    # CCTV and surveillance hardware
    "4419B6": {"expect": "Hikvision", "t": "CCTV Surveillance Camera", "r": 2, "k": "camera"},
    "54C415": {"expect": "Hikvision", "t": "CCTV Surveillance Camera", "r": 2, "k": "camera"},
    "A41437": {"expect": "Hikvision", "t": "CCTV Surveillance Camera", "r": 2, "k": "camera"},
    "2857BE": {"expect": "Hikvision", "t": "CCTV Surveillance Camera", "r": 2, "k": "camera"},
    "E0508B": {"expect": "Dahua", "t": "CCTV Surveillance Camera", "r": 2, "k": "camera"},
    "9002A9": {"expect": "Dahua", "t": "CCTV Surveillance Camera", "r": 2, "k": "camera"},
    "3CEF8C": {"expect": "Dahua", "t": "CCTV Surveillance Camera", "r": 2, "k": "camera"},
    "C0395A": {"expect": "Dahua", "t": "CCTV Surveillance Camera", "r": 2, "k": "camera"},
    "48EA63": {"expect": "Uniview", "t": "Surveillance Camera System", "r": 2, "k": "camera"},
    "EC71DB": {"expect": "Reolink", "t": "IP Camera System", "r": 2, "k": "camera"},
    "00408C": {"expect": "Axis Communications", "t": "Network Camera / Surveillance", "r": 2, "k": "camera"},
    "ACCC8E": {"expect": "Axis Communications", "t": "Network Camera / Surveillance", "r": 2, "k": "camera"},
    "B8A44F": {"expect": "Axis Communications", "t": "Network Camera / Surveillance", "r": 2, "k": "camera"},
    "E4AAEC": {"expect": "Hualai", "t": "Smart Security Camera (Wyze ODM)", "r": 2, "k": "camera"},
    "641666": {"expect": "Nest Labs", "t": "Google Nest Camera / Doorbell / Thermostat", "r": 1},

    # Tuya smart IoT modules
    "FC3CD7": {"expect": "Tuya", "t": "Tuya Smart IoT (Module / Spy Cam / Plug)", "r": 1},
    "508A06": {"expect": "Tuya", "t": "Tuya Smart IoT Module", "r": 1},
    "1C90FF": {"expect": "Tuya", "t": "Tuya Smart IoT Module", "r": 1},
    "68572D": {"expect": "Tuya", "t": "Tuya Smart IoT Module", "r": 1},
    "7CF666": {"expect": "Tuya", "t": "Tuya Smart IoT Module", "r": 1},
    "A09208": {"expect": "Tuya", "t": "Tuya Smart IoT Module", "r": 1},

    # Espressif ESP32 / ESP8266 (DIY cameras and bugs, also many appliances)
    "3C71BF": {"expect": "Espressif", "t": "ESP32/ESP8266 IoT Module (can be a DIY camera)", "r": 1},
    "A4CF12": {"expect": "Espressif", "t": "ESP32/ESP8266 IoT Chipset", "r": 1},
    "246F28": {"expect": "Espressif", "t": "ESP32/ESP8266 IoT Chipset", "r": 1},
    "70039F": {"expect": "Espressif", "t": "ESP32/ESP8266 IoT Chipset", "r": 1},
    "D8F15B": {"expect": "Espressif", "t": "ESP32/ESP8266 IoT Chipset", "r": 1},
    "30AEA4": {"expect": "Espressif", "t": "ESP32/ESP8266 IoT Chipset", "r": 1},
    "240AC4": {"expect": "Espressif", "t": "ESP32/ESP8266 IoT Chipset", "r": 1},
    "84CCA8": {"expect": "Espressif", "t": "ESP32/ESP8266 IoT Chipset", "r": 1},
    "84F3EB": {"expect": "Espressif", "t": "ESP32/ESP8266 IoT Chipset", "r": 1},
    "A47B9D": {"expect": "Espressif", "t": "ESP32/ESP8266 IoT Chipset", "r": 1},
    "CC50E3": {"expect": "Espressif", "t": "ESP32/ESP8266 IoT Chipset", "r": 1},
    "840D8E": {"expect": "Espressif", "t": "ESP32/ESP8266 IoT Chipset", "r": 1},
    "B4E62D": {"expect": "Espressif", "t": "ESP32/ESP8266 IoT Chipset", "r": 1},
    "30C922": {"expect": "Espressif", "t": "ESP32/ESP8266 IoT Chipset (e.g. Nespresso Vertuo)", "r": 1},
    "78EE4C": {"expect": "Espressif", "t": "ESP32/ESP8266 IoT Chipset (e.g. Levoit humidifier)", "r": 1},
    "C05D89": {"expect": "Espressif", "t": "ESP32/ESP8266 IoT Chipset (e.g. TCL appliance)", "r": 1},

    # Silicon Labs radio modules (smart locks, sensors, medical devices)
    "70AC08": {"expect": "Silicon Laboratories", "t": "IoT Radio Module (Smart Lock / Sensor)", "r": 0},
    "DC8E95": {"expect": "Silicon Laboratories", "t": "IoT Radio Module (Smart Lock / Sensor)", "r": 0},
    "A46DD4": {"expect": "Silicon Laboratories", "t": "IoT Radio Module (e.g. ResMed CPAP)", "r": 0},

    # Routers, mesh nodes, virtual adapters
    "C8B82F": {"expect": "eero", "t": "Wi-Fi Router Gateway", "r": 0},
    "B4B9E6": {"expect": "eero", "t": "Wi-Fi Mesh Repeater", "r": 0},
    "00155D": {"expect": "Microsoft", "t": "Host Virtual Network Adapter (Hyper-V / WSL)", "r": 0},

    # Consumer devices
    "44650D": {"expect": "Amazon", "t": "Amazon Smart Hardware", "r": 0},
    "6837E9": {"expect": "Amazon", "t": "Amazon Smart Hardware", "r": 0},
    "D41368": {"expect": "Intellirocks", "t": "Govee Smart Sensor / Light", "r": 0},
    "98B8BC": {"expect": "Samsung", "t": "Samsung Consumer Device", "r": 0},
    "30CDA7": {"expect": "Samsung", "t": "Samsung Network Printer / Device", "r": 0},
    "84C0EF": {"expect": "Samsung", "t": "Samsung Consumer Device", "r": 0},
    "70AED5": {"expect": "Apple", "t": "Apple iPhone / Mac / Audio", "r": 0},
    "840F4C": {"expect": "Apple", "t": "Apple iPhone / Mac / Audio", "r": 0},
    "F01898": {"expect": "Apple", "t": "Apple iPhone / Mac / Audio", "r": 0},
    "ACBC32": {"expect": "Apple", "t": "Apple iPhone / Mac / Audio", "r": 0},
    "BCD074": {"expect": "Apple", "t": "Apple iPhone / Mac / Audio", "r": 0},
    "C0B883": {"expect": "Intel", "t": "Intel Network Adapter", "r": 0},
    "F4B301": {"expect": "Intel", "t": "Intel Network Adapter", "r": 0},
    "A4C138": {"expect": "Telink", "t": "Smart Sensor / IoT Chipset", "r": 0},
    "001788": {"expect": "Philips Lighting", "t": "Smart Lighting Gateway (Hue)", "r": 0},
    "DCA632": {"expect": "Raspberry Pi", "t": "Single Board Computer", "r": 1},
    "B827EB": {"expect": "Raspberry Pi", "t": "Single Board Computer", "r": 1},
}

# Camera makers. Every MA-L prefix whose registered name contains the words is
# published as a camera, unless CURATED_OUIS already has the prefix. Matched on
# whole words: a plain "ring llc" would also hit "Align Engineering LLC".
# Public sources for the names: docs/DETECTION-SOURCES.md in the app repository.
CAMERA_MAKERS = [
    ("Hikvision", "CCTV Surveillance Camera"),
    ("Dahua", "CCTV Surveillance Camera"),
    ("Uniview", "Surveillance Camera System"),
    ("Tiandy", "Surveillance Camera System"),
    ("TVT Co", "Surveillance Camera System"),
    ("Jovision", "Surveillance Camera System"),
    ("Milesight", "Network Camera / Sensor"),
    ("Hanwha Vision", "Network Camera / Surveillance"),
    ("Samsung Techwin", "Network Camera / Surveillance"),
    ("Axis Communications", "Network Camera / Surveillance"),
    ("Vivotek", "Network Camera / Surveillance"),
    ("GeoVision", "Network Camera / Surveillance"),
    ("Mobotix", "Network Camera / Surveillance"),
    ("Reolink", "IP Camera System"),
    ("EZVIZ", "Smart Security Camera"),
    ("Amcrest", "IP Camera System"),
    ("Lorex", "IP Camera System"),
    ("Swann", "IP Camera System"),
    ("Gwelltimes", "Smart Security Camera"),
    ("Hualai", "Smart Security Camera (Wyze ODM)"),
    ("Xiaoyi", "Smart Security Camera"),
    ("Netvue", "Smart Security Camera"),
    ("Blink by Amazon", "Smart Security Camera"),
    ("Arlo Technology", "Smart Security Camera"),
]

# Makers that sell cameras and many other devices. The maker alone gives
# "worth checking" (risk 1) and no kind.
MIXED_MAKERS = [
    ("Ring LLC", "Ring device (doorbell, camera, alarm or chime)"),
    ("Wyze Labs", "Wyze device (camera, plug, bulb or sensor)"),
]

# Bluetooth SIG company identifiers (manufacturer data), 4 hex digits.
CURATED_COMPANIES = {
    "0006": {"expect": "Microsoft", "t": "Windows Device", "r": 0},
    "004C": {"expect": "Apple", "t": "Apple Device", "r": 0},
    "0057": {"expect": "Harman", "t": "Bluetooth Audio Endpoint (JBL / AKG)", "r": 0},
    "0059": {"expect": "Nordic Semiconductor", "t": "IoT Beacon / Sensor", "r": 0},
    "0075": {"expect": "Samsung", "t": "Samsung Device", "r": 0},
    "009E": {"expect": "Bose", "t": "Bose Bluetooth Audio", "r": 0},
    "00E0": {"expect": "Google", "t": "Google Device", "r": 0},
    "018E": {"expect": "Google", "t": "Google Device", "r": 0},
    "012E": {"expect": "ASSA ABLOY", "t": "VingCard Commercial Hotel Lock", "r": 0},
    "013B": {"expect": "Allegion", "t": "Schlage Commercial Door Lock", "r": 0},
    "0157": {"expect": "Huami", "t": "Amazfit / Mi Band Wearable", "r": 0},
    "0171": {"expect": "Amazon", "t": "Amazon Smart Hardware", "r": 0},
    "0199": {"expect": "SALTO", "t": "Salto Electronic Hotel Lock", "r": 0},
    "01B5": {"expect": "Nest Labs", "t": "Google Nest Smart Device", "r": 1},
    "0211": {"expect": "Telink", "t": "Smart Sensor Chipset", "r": 0},
    "0225": {"expect": "Nespresso", "t": "Nespresso Vertuo Smart Coffee Machine", "r": 0},
    "027D": {"expect": "HUAWEI", "t": "Huawei Smart Device", "r": 0},
    "038D": {"expect": "Resmed", "t": "ResMed CPAP Medical Device", "r": 0},
    "038F": {"expect": "Xiaomi", "t": "Xiaomi Smart Device", "r": 0},
    "05A7": {"expect": "Sonos", "t": "Smart Audio Speaker", "r": 0},
    "067C": {"expect": "Tile", "t": "Tile Tracking Beacon", "r": 2, "k": "tracker"},
    "07D0": {"expect": "Tuya", "t": "Tuya Smart IoT (Module / Spy Cam / Plug)", "r": 1},
    "0870": {"expect": "Wyze Labs", "t": "Wyze device (camera, plug, bulb or sensor)", "r": 1},
    "0C19": {"expect": "Arlo", "t": "Arlo Security Camera", "r": 2, "k": "camera"},
    "0C64": {"expect": "dormakaba", "t": "Saflok Commercial Hotel Lock", "r": 0},
    "0CC2": {"expect": "Anker", "t": "Anker Device (Eufy Security Camera / Soundcore)", "r": 1},
}

# Bluetooth SIG member 16-bit service UUIDs (advertised service data, not
# company identifiers). The name comes from member_uuids.yaml.
CURATED_SERVICE_UUIDS = {
    "FEED": {"expect": "Tile", "t": "Tile Tracking Beacon", "r": 2, "k": "tracker"},
    "FEEC": {"expect": "Tile", "t": "Tile Tracking Beacon", "r": 2, "k": "tracker"},
    "FD84": {"expect": "Tile", "t": "Tile Tracking Beacon", "r": 2, "k": "tracker"},
    "FD5A": {"expect": "Samsung", "t": "Samsung SmartTag", "r": 1, "k": "tracker"},
    "FD59": {"expect": "Samsung", "t": "Samsung SmartTag (not set up)", "r": 1, "k": "tracker"},
}

# These need the payload to tell a tracker from something else, so the apps
# decode them in code: FEAA is also Eddystone, FCB2 names no maker.
FORBIDDEN_SERVICE_UUIDS = {"FEAA", "FCB2"}

# Advertised-name rules, first match wins. A pattern is matched as whole words,
# ignoring case: the characters before and after it must not be letters. Digits
# and "_" are fine, so "GVH" matches "GVH5075" and "TY" does not match "Tyler".
CURATED_NAME_RULES = [
    {"pattern": "Echo", "v": "Amazon Technologies, Inc.", "t": "Smart Speaker / Active Mic", "r": 1},
    {"pattern": "Alexa", "v": "Amazon Technologies, Inc.", "t": "Smart Speaker / Active Mic", "r": 1},
    {"pattern": "Google Home", "v": "Google LLC", "t": "Smart Speaker / Active Mic", "r": 1},
    {"pattern": "Nest", "v": "Google LLC", "t": "Smart Speaker / Active Mic", "r": 1},
    {"pattern": "Bose", "v": "Bose Corporation", "t": "Bose Bluetooth Audio / Speaker", "r": 0},
    {"pattern": "Vertuo", "v": "Nespresso (Nestle Nespresso S.A.)", "t": "Nespresso Vertuo Smart Coffee Machine", "r": 0},
    {"pattern": "Nespresso", "v": "Nespresso (Nestle Nespresso S.A.)", "t": "Nespresso Vertuo Smart Coffee Machine", "r": 0},
    {"pattern": "ResMed", "v": "ResMed Corp", "t": "ResMed CPAP / Sleep Apnea Medical Device", "r": 0},
    {"pattern": "classic300s", "v": "Levoit (VeSync Corp)", "t": "Levoit Smart Ultrasonic Humidifier", "r": 0},
    {"pattern": "Levoit", "v": "Levoit (VeSync Corp)", "t": "Levoit Smart Ultrasonic Humidifier", "r": 0},
    {"pattern": "NARWAL", "v": "Narwal Robotics", "t": "Narwal Robot Vacuum Cleaner", "r": 0},
    {"pattern": "GVH", "v": "Govee (Shenzhen Intellirocks)", "t": "Govee Smart Sensor / Light", "r": 0},
    {"pattern": "Govee", "v": "Govee (Shenzhen Intellirocks)", "t": "Govee Smart Sensor / Light", "r": 0},
    {"pattern": "T_CL", "v": "TCL Electronics", "t": "TCL Smart TV / Screen", "r": 0},
    {"pattern": "TCL", "v": "TCL Electronics", "t": "TCL Smart TV / Screen", "r": 0},
    {"pattern": "Suite", "v": "Allegion (Schlage Commercial)", "t": "Allegion / Schlage Smart Door Lock", "r": 0},
    {"pattern": "Schlage", "v": "Allegion (Schlage Commercial)", "t": "Allegion / Schlage Smart Door Lock", "r": 0},
    {"pattern": "VingCard", "v": "ASSA ABLOY Hospitality (VingCard)", "t": "VingCard Commercial Hotel Door Lock", "r": 0},
    {"pattern": "Salto", "v": "Salto Systems", "t": "Salto Electronic Hotel Door Lock", "r": 0},
    {"pattern": "Dormakaba", "v": "Dormakaba (Saflok Commercial)", "t": "Dormakaba / Saflok Hotel Door Lock", "r": 0},
    {"pattern": "Saflok", "v": "Dormakaba (Saflok Commercial)", "t": "Dormakaba / Saflok Hotel Door Lock", "r": 0},
    {"pattern": "AZW", "v": "Shenzhen AZW Technology (Beelink / IoT)", "t": "AZW Smart IoT / Media Hub", "r": 0},
    {"pattern": "Beelink", "v": "Shenzhen AZW Technology (Beelink / IoT)", "t": "AZW Smart IoT / Media Hub", "r": 0},
    {"pattern": "PR BT", "v": "Zebra / Rongta Portable Printer", "t": "Portable Bluetooth Printer", "r": 0},
    {"pattern": "TY", "v": "Tuya Smart Inc.", "t": "Tuya Smart IoT Module", "r": 1},
    {"pattern": "Hikvision", "v": "Hikvision", "t": "CCTV Surveillance Camera", "r": 2, "k": "camera"},
    {"pattern": "Dahua", "v": "Dahua", "t": "CCTV Surveillance Camera", "r": 2, "k": "camera"},
    {"pattern": "Reolink", "v": "Reolink", "t": "IP Camera System", "r": 2, "k": "camera"},
    {"pattern": "EZVIZ", "v": "EZVIZ", "t": "Smart Security Camera", "r": 2, "k": "camera"},
    {"pattern": "Amcrest", "v": "Amcrest", "t": "IP Camera System", "r": 2, "k": "camera"},
    {"pattern": "Foscam", "v": "Foscam", "t": "IP Camera System", "r": 2, "k": "camera"},
    {"pattern": "VStarcam", "v": "VStarcam", "t": "IP Camera System", "r": 2, "k": "camera"},
    {"pattern": "Imou", "v": "Imou", "t": "Smart Security Camera", "r": 2, "k": "camera"},
]

# Shorter patterns match too many names; each one here was reviewed.
MIN_PATTERN_LENGTH = 3
REVIEWED_SHORT_PATTERNS = {"TY"}

# Spot checks run on every build: prefix -> substring of the expected name.
SPOT_OUIS = {
    "F0D1A9": "Apple",
    "4419B6": "Hikvision",
    "3CEF8C": "Dahua",
    "E0508B": "Dahua",
    "240AC4": "Espressif",
    "B827EB": "Raspberry Pi",
}
SPOT_COMPANIES = {"004C": "Apple", "067C": "Tile", "0075": "Samsung"}

HEX = re.compile(r"[0-9A-F]+")
KINDS = ("camera", "tracker")


class BuildError(Exception):
    pass


def _no_duplicates(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise BuildError(f"JSON key {key!r} is listed twice")
        out[key] = value
    return out


def loads(text):
    """json.loads that rejects duplicate keys; json keeps the last one, another parser may keep the first."""
    return json.loads(text, object_pairs_hook=_no_duplicates)


def warn(msg):
    # Shows up as an annotation in GitHub Actions, plain text elsewhere.
    prefix = "::warning::" if os.environ.get("GITHUB_ACTIONS") else "WARNING: "
    print(prefix + msg)


def fetch(url, server_dates=None):
    last = None
    for attempt in range(1, 4):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=90) as resp:
                if resp.status != 200:
                    raise BuildError(f"HTTP {resp.status}")
                if server_dates is not None and resp.headers.get("Date"):
                    server_dates.append(parsedate_to_datetime(resp.headers["Date"]))
                return resp.read().decode("utf-8-sig")
        except Exception as e:  # retried, then re-raised as BuildError
            last = e
            print(f"  attempt {attempt}/3 failed for {url}: {e}", file=sys.stderr)
            if attempt < 3:
                time.sleep(10 * attempt)
    raise BuildError(f"download failed after 3 attempts: {url}: {last}")


def clean_name(s):
    """Decode HTML entities (&amp; etc.) and collapse all whitespace."""
    return " ".join(html.unescape(s).split())


def parse_ieee_csv(text, registry, key_len):
    reader = csv.reader(io.StringIO(text))
    header = next(reader, None)
    if not header or [h.strip() for h in header[:3]] != ["Registry", "Assignment", "Organization Name"]:
        raise BuildError(f"unexpected IEEE {registry} CSV header: {header}")
    out = {}
    for row in reader:
        if len(row) < 3 or row[0].strip() != registry:
            continue
        key = row[1].strip().upper()
        name = clean_name(row[2])
        if len(key) == key_len and HEX.fullmatch(key) and name:
            out.setdefault(key, name)
    return out


def _yaml_scalar(s):
    if len(s) >= 2 and s[0] == s[-1] == "'":
        return s[1:-1].replace("''", "'")
    if len(s) >= 2 and s[0] == s[-1] == '"':
        try:
            return json.loads(s)
        except ValueError as e:
            raise BuildError(f"cannot decode YAML string {s!r}: {e}")
    return s


def parse_sig_yaml(text):
    """Parse company_identifiers.yaml or member_uuids.yaml without a YAML dependency.

    The files are flat lists of entries of the form
        - value: 0x004C        (or "- uuid: 0xFD5A")
          name: 'Apple, Inc.'
    """
    out = {}
    value = None
    for line in text.splitlines():
        m = re.match(r"^\s*-\s*(?:value|uuid):\s*0x([0-9A-Fa-f]{1,4})\s*$", line)
        if m:
            value = m.group(1).upper().zfill(4)
            continue
        m = re.match(r"^\s*name:\s*(.+?)\s*$", line)
        if m and value is not None:
            name = clean_name(_yaml_scalar(m.group(1)))
            if name:
                out.setdefault(value, name)
            value = None
    return out


def require(label, data, minimum):
    print(f"  {label}: {len(data)} entries")
    if len(data) < minimum:
        raise BuildError(f"{label}: only {len(data)} entries, expected at least {minimum}; refusing to write")


def curate(table, registry, kind):
    out = {}
    for key, c in table.items():
        name = registry.get(key)
        if name is None:
            warn(f"curated {kind} {key} dropped: not assigned in the registry")
            continue
        if c["expect"].lower() not in name.lower():
            warn(f"curated {kind} {key} dropped: registry says {name!r}, curated entry expects {c['expect']!r}")
            continue
        out[key] = hint(name, c)
    return out


def hint(name, c):
    # "v" must stay the first key: released apps look for it right after the ID.
    e = {"v": name, "t": c["t"], "r": c["r"]}
    if "k" in c:
        e["k"] = c["k"]
    return e


def add_makers(light_ouis, mal):
    """Add every MA-L prefix of CAMERA_MAKERS and MIXED_MAKERS that light_ouis does not have yet."""
    makers = [(words, {"t": t, "r": 2, "k": "camera"}) for words, t in CAMERA_MAKERS]
    makers += [(words, {"t": t, "r": 1}) for words, t in MIXED_MAKERS]
    for words, c in makers:
        pattern = re.compile(r"(?<![^\W_])" + re.escape(words) + r"(?![^\W_])", re.I)
        found = {k: n for k, n in sorted(mal.items()) if pattern.search(n)}
        if not found:
            warn(f"maker {words!r} not found in the IEEE registry")
        for key, name in found.items():
            light_ouis.setdefault(key, hint(name, c))
    return light_ouis


def keep_renamed(table, old, registry, aliases):
    """Keep a published entry whose company only got a new registered name.

    The new name must be a reviewed alias, or differ from the published name in
    spelling only. Anything else is left out, and compare() stops the build.
    """
    for key, e in old.items():
        name = registry.get(key)
        if key in table or name is None:
            continue
        # An unchanged name that no longer matches means the tables above were edited.
        known = aliases.get(key, []) + ([e["v"]] if name != e["v"] else [])
        if any(_same_name(name, k) for k in known):
            print(f"  kept {key}: {e['v']!r} is now {name!r}")
            table[key] = hint(name, e)
    return table


# ---------------------------------------------------------------------------
# Ports of the ThreatScan parsers (DimaKarma/threat-scan src/Program.cs:
# RegistrySyncService.FastParseLightOuis and FullRegistryManager.ParseFullJsonFile).
# Validation re-reads the generated text with these and requires the result to
# equal the data that was meant to be written.
# ---------------------------------------------------------------------------
def app_parse_light(js):
    out = {}
    o = js.find('"ouis":')
    if o < 0:
        return out
    brace = js.find("{", o)
    if brace < 0:
        return out
    i = brace + 1
    while i < len(js):
        ks = js.find('"', i)
        if ks < 0:
            break
        ke = js.find('"', ks + 1)
        if ke < 0:
            break
        oui = js[ks + 1:ke].strip()
        if len(oui) == 6:
            vt = js.find('"v":"', ke)
            if 0 <= vt < ke + 50:
                vs = vt + 5
                ve = js.find('"', vs)
                if ve > vs:
                    out[oui] = js[vs:ve]
        nxt = js.find("}", ke)
        if nxt < 0:
            break
        i = nxt + 1
        if js[i - 1] == "}" and i < len(js) and js[i] == "}":
            break
    return out


def _app_kv(js, i, end, d):
    while i < end:
        ks = js.find('"', i)
        if ks < 0 or ks >= end:
            break
        ke = js.find('"', ks + 1)
        if ke < 0 or ke >= end:
            break
        key = js[ks + 1:ke]
        vs = js.find('"', ke + 1)
        if vs < 0 or vs >= end:
            break
        ve = js.find('"', vs + 1)
        while ve > 0 and js[ve - 1] == "\\":
            ve = js.find('"', ve + 1)
        if ve < 0 or ve >= end:
            break
        d[key] = js[vs + 1:ve].replace('\\"', '"').replace("\\\\", "\\")
        i = ve + 1


def app_parse_full(js):
    ouis, companies = {}, {}
    o = js.find('"ouis":{')
    if o >= 0:
        start = o + 8
        end = js.find('},"companies":', start)
        if end < 0:
            end = js.find("}", start)
        if end > start:
            _app_kv(js, start, end, ouis)
    c = js.find('"companies":{')
    if c >= 0:
        start = c + 13
        end = js.rfind("}")
        if end > start:
            _app_kv(js, start, end, companies)
    return ouis, companies

def validate(light_text, full_text):
    errors = []

    def check(cond, msg):
        if not cond:
            errors.append(msg)

    try:
        light = loads(light_text)
        full = loads(full_text)
    except ValueError as e:
        raise BuildError(f"generated JSON does not parse: {e}")

    keys = list(full)
    check(keys[-2:] == ["ouis", "companies"], f"registry_full.json key order must end with ouis, companies (got {keys})")

    ouis, ouis_m, ouis_s, companies = (full.get(k, {}) for k in ("ouis", "ouis_m", "ouis_s", "companies"))
    check(len(ouis) >= MIN_MAL, f"ouis: {len(ouis)} < {MIN_MAL}")
    check(len(ouis_m) >= MIN_MAM, f"ouis_m: {len(ouis_m)} < {MIN_MAM}")
    check(len(ouis_s) >= MIN_MAS, f"ouis_s: {len(ouis_s)} < {MIN_MAS}")
    check(len(companies) >= MIN_SIG, f"companies: {len(companies)} < {MIN_SIG}")
    for label, table, n in (("ouis", ouis, 6), ("ouis_m", ouis_m, 7), ("ouis_s", ouis_s, 9), ("companies", companies, 4)):
        bad = [k for k, v in table.items() if len(k) != n or not HEX.fullmatch(k) or not isinstance(v, str) or not v]
        check(not bad, f"{label}: {len(bad)} malformed entries, e.g. {bad[:5]}")
        ents = [k for k, v in table.items() if isinstance(v, str) and re.search(r"&(amp|lt|gt|quot|#\d+|#x[0-9a-fA-F]+);", v)]
        check(not ents, f"{label}: undecoded HTML entities in {ents[:5]}")

    for k, want in SPOT_OUIS.items():
        check(want.lower() in ouis.get(k, "").lower(), f"spot check OUI {k}: expected {want!r}, got {ouis.get(k)!r}; if that is right, edit SPOT_OUIS in scripts/compile_registries.py")
    for k, want in SPOT_COMPANIES.items():
        check(want.lower() in companies.get(k, "").lower(), f"spot check company 0x{k}: expected {want!r}, got {companies.get(k)!r}; if that is right, edit SPOT_COMPANIES in scripts/compile_registries.py")

    l_ouis = light.get("ouis", {})
    l_comp = light.get("companies", {})
    check(len(l_ouis) >= MIN_LIGHT_OUIS, f"light ouis: {len(l_ouis)} < {MIN_LIGHT_OUIS}")
    check(len(l_comp) >= MIN_LIGHT_COMPANIES, f"light companies: {len(l_comp)} < {MIN_LIGHT_COMPANIES}")
    for k, e in l_ouis.items():
        check(ouis.get(k) == e.get("v"), f"light OUI {k}: name {e.get('v')!r} differs from IEEE {ouis.get(k)!r}")
        check(e.get("r") in (0, 1, 2), f"light OUI {k}: bad risk {e.get('r')!r}")
    for k, e in l_comp.items():
        check(companies.get(k) == e.get("v"), f"light company {k}: name {e.get('v')!r} differs from SIG {companies.get(k)!r}")
        check(e.get("r") in (0, 1, 2), f"light company {k}: bad risk {e.get('r')!r}")

    l_uuid = light.get("service_uuids", {})
    for k in sorted(FORBIDDEN_SERVICE_UUIDS & {u.upper() for u in l_uuid}):
        check(False, f"service UUID {k} must be decoded by the apps, not listed")
    for table, n in (("ouis", 6), ("companies", 4), ("service_uuids", 4)):
        for k, e in light.get(table, {}).items():
            where = f"light {table} {k}"
            check(len(k) == n and HEX.fullmatch(k), f"{where}: malformed key")
            check(next(iter(e), None) == "v", f'{where}: "v" must be the first key')
            check(set(e) <= {"v", "t", "r", "k"} and e.get("v") and e.get("t"), f"{where}: bad fields {sorted(e)}")
            check(e.get("r") in (0, 1, 2), f"{where}: bad risk {e.get('r')!r}")
            check("k" not in e or e["k"] in KINDS, f"{where}: bad kind {e.get('k')!r}")
    seen = set()
    for e in light.get("name_rules", []):
        p = e.get("pattern", "")
        check(p and p[0].isalnum() and p[-1].isalnum(), f"name rule {p!r}: must start and end with a letter or digit")
        check(len(p) >= MIN_PATTERN_LENGTH or p in REVIEWED_SHORT_PATTERNS,
              f"name rule {p!r}: shorter than {MIN_PATTERN_LENGTH} characters and not in REVIEWED_SHORT_PATTERNS")
        check(p.lower() not in seen, f"name rule {p!r}: listed twice")
        seen.add(p.lower())
        check(e.get("v") and e.get("t") and e.get("r") in (0, 1, 2), f"name rule {p!r}: bad fields")
        check("k" not in e or e["k"] in KINDS, f"name rule {p!r}: bad kind {e.get('k')!r}")

    for label, text in (("light", light_text), ("full", full_text)):
        check("\\u" not in text, f"{label}: contains \\u escapes")
        check("\n" not in text, f"{label}: not compact (contains newlines)")
    check('"v":"' in light_text and '"v": "' not in light_text, 'light: must use "v":"" with no space (app parser)')

    # Re-read with the app's own parsing logic.
    app_light = app_parse_light(light_text)
    want_light = {k: e["v"] for k, e in l_ouis.items()}
    check(app_light == want_light, f"app light parser reads {len(app_light)} OUIs, expected {len(want_light)} identical entries")
    app_ouis, app_comp = app_parse_full(full_text)
    check(app_ouis == ouis, f"app full parser reads {len(app_ouis)} ouis, expected {len(ouis)} identical entries")
    check(app_comp == companies, f"app full parser reads {len(app_comp)} companies, expected {len(companies)} identical entries")

    if errors:
        raise BuildError("validation failed:\n  - " + "\n  - ".join(errors))
    print(f"[OK] validation passed: ouis={len(ouis)} ouis_m={len(ouis_m)} ouis_s={len(ouis_s)} "
          f"companies={len(companies)} light_ouis={len(l_ouis)} light_companies={len(l_comp)}")


# ---------------------------------------------------------------------------
# Comparison with the last published files. The apps download these files from
# the default branch, so a build that lost data must not replace a good one.
# ---------------------------------------------------------------------------
def published_text(ref, path):
    """Content of a published file at a git commit."""
    rel = os.path.relpath(path, ROOT).replace(os.sep, "/")
    r = subprocess.run(["git", "-C", ROOT, "show", f"{ref}:{rel}"], capture_output=True)
    if r.returncode != 0:
        raise BuildError(f"cannot read the last published {rel} at {ref}: {r.stderr.decode(errors='replace').strip()}")
    return r.stdout.decode("utf-8")


def load_reviewed(path=REVIEWED_REMOVALS):
    """{table: {key: {"base": version, "reason": text}}}"""
    with open(path, encoding="utf-8") as f:
        data = loads(f.read())
    for table, entries in data.items():
        for key, e in entries.items():
            if not isinstance(e, dict) or set(e) != {"base", "reason"} or not str(e["reason"]).strip():
                raise BuildError(f"reviewed removal {table} {key!r} needs a \"base\" version and a \"reason\"")
            parse_version(e["base"])
    return data


def load_aliases(path=REVIEWED_ALIASES):
    """{table: {key: [registered name, ...]}}"""
    with open(path, encoding="utf-8") as f:
        data = loads(f.read())
    for table, entries in data.items():
        for key, names in entries.items():
            if not isinstance(names, list) or not names or not all(isinstance(n, str) and n.strip() for n in names):
                raise BuildError(f"reviewed alias {table} {key!r} must be a list of registered names")
    return data


def _by_pattern(light):
    return {e["pattern"].lower(): e for e in light.get("name_rules", [])}


def _same_name(a, b):
    return re.sub(r"\W", "", a).casefold() == re.sub(r"\W", "", b).casefold()


def compare(old_light, old_full, new_light, new_full, reviewed):
    """Raise BuildError if the new files lose data that the published ones have."""
    errors = []
    for table in ("ouis_m", "ouis_s", "ouis", "companies"):
        old, new = old_full.get(table, {}), new_full.get(table, {})
        if not old:
            continue
        removed = [k for k in old if k not in new]
        share = len(removed) / len(old)
        if share > MAX_REMOVED_SHARE:
            errors.append(f"{table}: {len(removed)} of {len(old)} published rows are gone ({share:.1%}, "
                          f"limit {MAX_REMOVED_SHARE:.0%}), e.g. {removed[:5]}")
        renamed = [k for k in old if k in new and not _same_name(old[k], new[k])]
        share = len(renamed) / len(old)
        if share > MAX_RENAMED_SHARE:
            errors.append(f"{table}: {len(renamed)} of {len(old)} makers were renamed ({share:.1%}, "
                          f"limit {MAX_RENAMED_SHARE:.0%}), e.g. {renamed[:5]}")
        elif share > WARN_RENAMED_SHARE:
            warn(f"{table}: {len(renamed)} of {len(old)} makers were renamed, e.g. "
                 + "; ".join(f"{k}: {old[k]!r} -> {new[k]!r}" for k in renamed[:3]))

    tables = [(t, old_light.get(t, {}), new_light.get(t, {})) for t in ("ouis", "companies", "service_uuids")]
    tables.append(("name_rules", _by_pattern(old_light), _by_pattern(new_light)))
    base = old_light.get("version")
    for table, old, new in tables:
        # A review covers one step: from the published version it names to the next one.
        allowed = {k.lower() for k, e in reviewed.get(table, {}).items() if e["base"] == base}
        for key, e in old.items():
            if key.lower() in allowed:
                continue
            what = f"curated {table} {key} ({e.get('v')}, risk {e.get('r')})"
            name = e.get("pattern", key)
            fix = (f"If this is right, add {json.dumps(name)}: {{\"base\": \"{base}\", \"reason\": \"...\"}} "
                   f"under \"{table}\" in scripts/reviewed_removals.json")
            if key not in new:
                now = new_full.get(table, {}).get(key)
                if now and now != e.get("v"):
                    errors.append(f"{what} is gone: the registry now says {now!r}. If it is the same company, add "
                                  f"{json.dumps(key)}: [{json.dumps(now, ensure_ascii=False)}] under \"{table}\" in "
                                  f"scripts/reviewed_aliases.json. {fix}")
                else:
                    errors.append(f"{what} is gone. {fix}")
            elif new[key].get("r", 0) < e.get("r", 0):
                errors.append(f"{what} drops to risk {new[key].get('r')}. {fix}")
            elif e.get("k") and new[key].get("k") != e["k"]:
                errors.append(f"{what} is no longer marked {e['k']}. {fix}")
            else:
                if new[key].get("r", 0) > e.get("r", 0):
                    warn(f"{what} rises to risk {new[key].get('r')}")
                if new[key].get("t") != e.get("t"):
                    warn(f"{what}: type {e.get('t')!r} is now {new[key].get('t')!r}")
    if errors:
        more = f"\n  - ... and {len(errors) - 20} more" if len(errors) > 20 else ""
        raise BuildError("comparison with the published files failed:\n  - " + "\n  - ".join(errors[:20]) + more)
    print("[OK] nothing important lost compared with the published files")


def parse_version(version):
    try:
        day = datetime.strptime(version, "%Y.%m.%d").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        day = None
    # strptime also takes "2027.1.5", which would sort wrongly.
    if day is None or day.strftime("%Y.%m.%d") != version:
        raise BuildError(f"version {version!r} is not a date like 2027.01.31")
    return day


def check_versions(light, full, old_light, old_full, now):
    """Versions of finished files: a real date, the same in both, not older than published, not in the future."""
    version = light.get("version")
    day = parse_version(version)
    if full.get("version") != version:
        raise BuildError(f"the light file has version {version}, the full registry {full.get('version')}")
    for old in (old_light, old_full):
        if version < old.get("version", ""):
            raise BuildError(f"version {version} is older than the published {old['version']}")
    if day > now + MAX_VERSION_DRIFT:
        raise BuildError(f"version {version} is in the future")


def check_fresh_version(version, old_version, server_dates):
    """The version of a new build must be a date near the source servers' clock, and not go back."""
    day = parse_version(version)
    if not server_dates:
        raise BuildError("no source sent its date, so the version cannot be checked")
    for d in server_dates:
        if not day - MAX_VERSION_DRIFT <= d < day + timedelta(days=1) + MAX_VERSION_DRIFT:
            raise BuildError(f"version {version} is not near the date of the data source ({d:%Y-%m-%d %H:%M} UTC)")
    # Apps keep the copy with the higher version, so a lower one would never be used.
    if version < old_version:
        raise BuildError(f"version {version} is older than the published {old_version}")


def dumps(obj):
    return json.dumps(obj, ensure_ascii=False, separators=SEPARATORS)


def write_atomic(path, text):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="") as f:
        f.write(text)
    os.replace(tmp, path)


def build(base):
    now = datetime.now(timezone.utc)
    version = now.strftime("%Y.%m.%d")
    generated_at = now.strftime("%Y-%m-%dT%H:%M:%SZ")

    old_light = loads(published_text(base, LIGHT_OUTPUT))
    old_full = loads(published_text(base, FULL_OUTPUT))
    aliases = load_aliases()
    dates = []

    print("Downloading sources...")
    mal = parse_ieee_csv(fetch(IEEE_MAL_URL, dates), "MA-L", 6)
    require("IEEE MA-L", mal, MIN_MAL)
    mam = parse_ieee_csv(fetch(IEEE_MAM_URL, dates), "MA-M", 7)
    require("IEEE MA-M", mam, MIN_MAM)
    mas = parse_ieee_csv(fetch(IEEE_MAS_URL, dates), "MA-S", 9)
    require("IEEE MA-S", mas, MIN_MAS)
    sig = parse_sig_yaml(fetch(BT_YAML_URL, dates))
    require("Bluetooth SIG companies", sig, MIN_SIG)
    member = parse_sig_yaml(fetch(BT_MEMBER_UUID_URL, dates))
    require("Bluetooth SIG member UUIDs", member, MIN_MEMBER_UUIDS)
    check_fresh_version(version, old_full.get("version", ""), dates)

    def curated(table, entries, registry):
        return keep_renamed(entries, old_light.get(table, {}), registry, aliases.get(table, {}))

    light_db = {
        "version": version,
        "generated_at": generated_at,
        "ouis": curated("ouis", add_makers(curate(CURATED_OUIS, mal, "OUI"), mal), mal),
        "companies": curated("companies", curate(CURATED_COMPANIES, sig, "company"), sig),
        "service_uuids": curated("service_uuids", curate(CURATED_SERVICE_UUIDS, member, "service UUID"), member),
        "name_rules": CURATED_NAME_RULES,
    }

    def by_key(d):
        return dict(sorted(d.items()))

    # "ouis" must be immediately followed by "companies", and "companies" must
    # be the last key (see module docstring).
    full_db = {
        "version": version,
        "generated_at": generated_at,
        "ouis_m": by_key(mam),
        "ouis_s": by_key(mas),
        "ouis": by_key(mal),
        "companies": by_key(sig),
    }

    light_text = dumps(light_db)
    full_text = dumps(full_db)
    validate(light_text, full_text)
    compare(old_light, old_full, light_db, full_db, load_reviewed())

    os.makedirs(OUTPUT_DIR, exist_ok=True)
    write_atomic(LIGHT_OUTPUT, light_text)
    write_atomic(FULL_OUTPUT, full_text)
    for p in (LIGHT_OUTPUT, FULL_OUTPUT):
        print(f"[OK] wrote {os.path.relpath(p, ROOT)} ({os.path.getsize(p) / 1024:.1f} KB)")


def check_existing(base):
    with open(LIGHT_OUTPUT, encoding="utf-8") as f:
        light_text = f.read()
    with open(FULL_OUTPUT, encoding="utf-8") as f:
        full_text = f.read()
    validate(light_text, full_text)
    light, full = loads(light_text), loads(full_text)
    old_light, old_full = loads(published_text(base, LIGHT_OUTPUT)), loads(published_text(base, FULL_OUTPUT))
    check_versions(light, full, old_light, old_full, datetime.now(timezone.utc))
    load_aliases()
    compare(old_light, old_full, light, full, load_reviewed())


def main(argv):
    ap = argparse.ArgumentParser(description="Build or check the ThreatScan signature files.")
    ap.add_argument("--check", action="store_true", help="check the files in signatures/ instead of building")
    ap.add_argument("--base", default="HEAD", help="git commit with the last published files (default HEAD)")
    args = ap.parse_args(argv)
    try:
        (check_existing if args.check else build)(args.base)
    except BuildError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
