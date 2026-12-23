# Threat Signatures & Hardware Vendor Registry

Public data files used by the ThreatScan apps for Windows and iPhone: a curated
list of threat hints and a full hardware vendor registry built from the IEEE
and Bluetooth SIG public registries. A GitHub Actions workflow rebuilds both
files on the 1st of every month.

The Windows app downloads both files from the default branch via
`raw.githubusercontent.com`. The iPhone app has a copy built in and downloads
nothing.

---

## Datasets

Both files are compact JSON (no whitespace between tokens), UTF-8, with
non-ASCII characters written as-is (no `\uXXXX` escapes) and HTML entities in
vendor names decoded.

### 1. `signatures/threat_signatures_light.json`

Curated hints for cameras, trackers, smart home modules, smart locks and common
harmless devices.

| Key | Content |
|---|---|
| `ouis` | 6-hex-digit IEEE MA-L prefix -> `{v, t, r, k}` |
| `companies` | 4-hex-digit Bluetooth SIG company identifier -> `{v, t, r, k}` |
| `service_uuids` | 4-hex-digit Bluetooth SIG member service UUID (e.g. Tile `FEED`) -> `{v, t, r, k}` |
| `name_rules` | list of `{pattern, v, t, r, k}` matched against advertised device names |

Fields:
- `v`: vendor name. For `ouis`, `companies` and `service_uuids` it comes from
  the IEEE / Bluetooth SIG registry at build time, never typed by hand.
- `t`: device category / role (curated hint). Where a company makes many kinds
  of device it says only that: `0x0075` is "Samsung Device", not a SmartTag.
- `r`: risk level (2 = high, 1 = worth checking, 0 = likely harmless).
- `k`: `camera` or `tracker`. Left out when the maker alone does not say which
  kind of device it is.

`ouis` holds hand-picked prefixes plus every MA-L prefix that IEEE has assigned
to a maker in two tables of the generator. `CAMERA_MAKERS` gives risk 2 and
`k: camera`. `MIXED_MAKERS` (Ring, Wyze) gives risk 1 and no `k`, because these
makers sell many devices without a camera. Both match whole words, so "Ring
LLC" does not match "Some Engineering LLC".

A `name_rules` pattern is a whole word: the characters next to it must not be
letters. Digits and `_` are allowed, so `Dahua_1234` matches `Dahua`. Patterns
shorter than 3 characters must be listed in `REVIEWED_SHORT_PATTERNS`.

A curated entry is published only if the registry assigns it to the expected
vendor; otherwise the build drops it with a warning, and the comparison with
the published file (below) then stops the build. Randomised Bluetooth / Wi-Fi
addresses are not vendor prefixes and are not listed.

`FEAA` (Google) and `FCB2` (the shared unwanted-tracking format) are never
listed under `service_uuids`: the UUID alone does not show a tracker, the apps
have to read the frame that follows it.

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
`companies` is the last key. Older ThreatScan versions rely on this.

---

## Automated maintenance

`.github/workflows/update_vendor_db.yml` runs at 00:00 UTC on the 1st of each
month (and on manual dispatch):

1. The unit tests run.
2. `python scripts/compile_registries.py` downloads the IEEE MA-L, MA-M and
   MA-S CSV files and the Bluetooth SIG company identifiers and member UUIDs,
   builds both files, validates them, compares them with the published ones and
   only then writes them.
3. `python scripts/compile_registries.py --check` checks the written files
   again.
4. The files are committed only if every step succeeds and something changed.

The build fails (non-zero exit, nothing written, nothing committed) if:

- a source cannot be downloaded or returns too few rows: 35,000 for IEEE MA-L,
  5,000 for MA-M and for MA-S, 3,000 company identifiers, 500 member UUIDs;
- validation fails: key formats, duplicate keys, fields, spot checks of well-known entries,
  compact formatting, a re-parse with a port of the app's own parsers;
- the new files lost too much compared with the last commit: more than 2% of
  the rows of a table, or any curated entry, or a lower risk level or a missing
  kind on one;
- more than 10% of the makers in a table were renamed (from 2% there is a
  warning; a higher risk level or a changed type on a curated entry also warns);
- the version is not today's date by the clock of the source servers (one day
  of tolerance), or is older than the published version.

Two files record reviewed exceptions; the error message says what to add:

- `scripts/reviewed_removals.json`: a curated entry that is removed or lowered
  on purpose, with a reason and the published version it was reviewed against
  (`base`). It stops applying once a newer version is published.
- `scripts/reviewed_aliases.json`: a new registered name of the same company,
  when IEEE or the Bluetooth SIG renamed it and the known words are gone. The
  entry then stays with its category, kind and risk level.

`.github/workflows/tests.yml` runs the unit tests and the same comparison on
every pull request and on every push to `main`. `--check` also requires the same
valid date as version in both files, not older than the published one and at most
one day ahead. To run them locally (Python
3.11, no packages needed):

```
python -m unittest discover -s tests
python scripts/compile_registries.py --check --base HEAD
```

The curated tables live in `scripts/compile_registries.py`.

---

## Privacy policy

`docs/privacy.html` is the ThreatScan privacy policy for both apps, served by
GitHub Pages at <https://dimakarma.com/threat-signatures/privacy.html>.
Do not edit it here: it is generated from `PRIVACY.md` in the app repository,
and a check there compares the two copies byte for byte.

---

## License

The code, the documentation and the curated hints are under the MIT License
(see [LICENSE](LICENSE)). The registry data comes from the IEEE Registration
Authority and the Bluetooth SIG and is not covered by it: see
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).