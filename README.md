# Threat Signatures & Hardware Vendor Registry

Public data files used by the ThreatScan Windows app: a small curated list of
threat hints and a full hardware vendor registry built from the IEEE and
Bluetooth SIG public registries. A GitHub Actions workflow rebuilds both files
on the 1st of every month.

ThreatScan downloads both files from the default branch via
`raw.githubusercontent.com`.

---

## Datasets

Both files are compact JSON (no whitespace between tokens), UTF-8, with
non-ASCII characters written as-is (no `\uXXXX` escapes) and HTML entities in
vendor names decoded.

### 1. `signatures/threat_signatures_light.json`

Curated threat hints for surveillance cameras, IoT modules that can hide a
camera or microphone, trackers, smart locks and common benign devices.

| Key | Content |
|---|---|
| `ouis` | 6-hex-digit IEEE MA-L prefix -> `{v, t, r}` |
| `companies` | 4-hex-digit Bluetooth SIG company identifier -> `{v, t, r}` |
| `service_uuids` | 4-hex-digit Bluetooth SIG member service UUID (e.g. Tile `FEED`) -> `{v, t, r}` |
| `name_rules` | list of `{pattern, v, t, r}` matched against advertised device names |

Fields:
- `v`: vendor name. For `ouis` and `companies` it is copied from the IEEE /
  Bluetooth SIG registry at build time, never typed by hand.
- `t`: device category / role (curated hint).
- `r`: risk level (2 = critical threat, 1 = suspicious, 0 = likely benign).

A curated OUI or company ID is published only if the registry assigns it to
the expected vendor; otherwise the build drops it with a warning. Randomised
Bluetooth / Wi-Fi addresses (locally administered or multicast bit set, BLE
random addresses) are not vendor prefixes and are not listed.

### 2. `signatures/registry_full.json`

| Key | Source | Key format | Value |
|---|---|---|---|
| `version`, `generated_at` | build date | | string |
| `ouis_m` | IEEE MA-M (`oui28/mam.csv`) | 7 hex digits | organisation name |
| `ouis_s` | IEEE MA-S (`oui36/oui36.csv`) | 9 hex digits | organisation name |
| `ouis` | IEEE MA-L (`oui/oui.csv`) | 6 hex digits | organisation name |
| `companies` | Bluetooth SIG `company_identifiers.yaml` | 4 hex digits | company name |

To resolve a MAC address, try the 9-digit prefix in `ouis_s`, then the 7-digit
prefix in `ouis_m`, then the 6-digit prefix in `ouis`. MA-L blocks that IEEE
has split into MA-M / MA-S blocks appear in `ouis` as
`IEEE Registration Authority`.

The key order is fixed: `ouis` is immediately followed by `companies`, and
`companies` is the last key. The current ThreatScan parser relies on this.

---

## Automated maintenance

`.github/workflows/update_vendor_db.yml` runs at 00:00 UTC on the 1st of each
month (and on manual dispatch):

1. `python scripts/compile_registries.py` downloads the IEEE MA-L, MA-M and
   MA-S CSV files and the Bluetooth SIG company identifiers, builds both
   files, validates them and only then writes them.
2. `python scripts/compile_registries.py --check` validates the written files
   again.
3. The files are committed only if both steps succeed and something changed.

The build fails (non-zero exit, nothing written, nothing committed) if a source
cannot be downloaded, if IEEE MA-L returns fewer than 35,000 rows, MA-M or MA-S
fewer than 5,000, or Bluetooth SIG fewer than 3,000, or if validation fails.
Validation covers counts, key formats, spot checks (for example Apple
`F0D1A9`, Hikvision `4419B6`, Dahua `3CEF8C`, Espressif `240AC4`, Raspberry
Pi `B827EB`, Apple `0x004C`, Tile `0x067C`), compact formatting, and a
re-parse of both files with a port of the ThreatScan app's own parsers.

The curated tables live in `scripts/compile_registries.py`.

---

## Privacy policy

`docs/privacy.html` is the ThreatScan privacy policy. Once GitHub Pages is
enabled for this repository (Settings -> Pages -> Deploy from a branch ->
default branch, folder `/docs`), it is served at
<https://dimakarma.github.io/threat-signatures/privacy.html>.

---

## License

This dataset is distributed under the MIT License.
The underlying assignments are public data published by the IEEE Registration
Authority and the Bluetooth SIG.