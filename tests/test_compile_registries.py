"""Tests for scripts/compile_registries.py. No network. Run: python -m unittest discover -s tests"""

import contextlib
import copy
import csv
import io
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))
import compile_registries as cr  # noqa: E402

NONE_REVIEWED = {}


def read(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def quiet(fn, *args):
    """Run fn and return what it printed."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        fn(*args)
    return out.getvalue()


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.light = read(cr.LIGHT_OUTPUT)
        cls.full = read(cr.FULL_OUTPUT)

    def without_cameras(self):
        """Audit copy 1: every high-risk camera prefix removed."""
        light = copy.deepcopy(self.light)
        light["ouis"] = {k: e for k, e in light["ouis"].items() if e["r"] < 2}
        return light

    def without_5600_rows(self):
        """Audit copy 2: 5,600 vendor rows deleted, none of them a curated or spot-check one."""
        full = copy.deepcopy(self.full)
        keep = set(self.light["ouis"]) | set(cr.SPOT_OUIS)
        for k in [k for k in full["ouis"] if k not in keep][:5600]:
            del full["ouis"][k]
        return full


class PublishedFiles(Base):
    def test_files_are_valid(self):
        quiet(cr.validate, cr.dumps(self.light), cr.dumps(self.full))

    def test_released_windows_parser_reads_every_prefix(self):
        got = cr.app_parse_light(cr.dumps(self.light))
        self.assertEqual(got, {k: e["v"] for k, e in self.light["ouis"].items()})

    def test_v_is_first_everywhere(self):
        for table in ("ouis", "companies", "service_uuids"):
            for key, e in self.light[table].items():
                self.assertEqual(next(iter(e)), "v", f"{table} {key}")

    def test_smarttag_service_ids(self):
        for key in ("FD5A", "FD59"):
            e = self.light["service_uuids"][key]
            self.assertEqual((e["r"], e["k"]), (1, "tracker"))
            self.assertIn("Samsung", e["v"])

    def test_samsung_company_id_is_not_called_smarttag(self):
        self.assertNotIn("smarttag", self.light["companies"]["0075"]["t"].lower())

    def test_code_decoded_ids_are_not_listed(self):
        self.assertFalse(cr.FORBIDDEN_SERVICE_UUIDS & set(self.light["service_uuids"]))

    def test_camera_and_tracker_kinds(self):
        self.assertEqual(self.light["companies"]["0C19"]["k"], "camera")
        self.assertEqual(self.light["companies"]["067C"]["k"], "tracker")
        self.assertTrue(all(e.get("k") == "camera" for e in self.light["ouis"].values() if e["r"] == 2))

    def test_new_camera_makers_are_covered(self):
        names = " | ".join(e["v"] for e in self.light["ouis"].values() if e.get("k") == "camera").lower()
        for maker in ("blink by amazon", "arlo tech", "lorex", "swann", "geovision",
                      "mobotix", "xiaoyi", "netvue"):
            self.assertIn(maker, names)

    def test_ring_and_wyze_are_worth_checking_only(self):
        self.assertIn("Wyze", self.light["ouis"]["2CAA8E"]["v"])
        for maker, words in (("Ring LLC", "Ring device"), ("Wyze Labs Inc", "Wyze device")):
            keys = [k for k, n in self.full["ouis"].items() if n == maker]
            self.assertGreater(len(keys), 1)
            for k in keys:
                e = self.light["ouis"][k]
                self.assertEqual((e["r"], e.get("k")), (1, None), k)
                self.assertTrue(e["t"].startswith(words), e["t"])
        wyze = self.light["companies"]["0870"]
        self.assertEqual((wyze["r"], wyze.get("k")), (1, None))


class Tampered(Base):
    def test_lost_camera_prefixes_stop_the_build(self):
        light = self.without_cameras()
        quiet(cr.validate, cr.dumps(light), cr.dumps(self.full))  # the old checks let this copy through
        with self.assertRaisesRegex(cr.BuildError, "4419B6.*is gone"):
            quiet(cr.compare, self.light, self.full, light, self.full, NONE_REVIEWED)

    def test_5600_deleted_rows_stop_the_build(self):
        full = self.without_5600_rows()
        quiet(cr.validate, cr.dumps(self.light), cr.dumps(full))  # the old checks let this copy through
        with self.assertRaisesRegex(cr.BuildError, "ouis: 5600 of"):
            quiet(cr.compare, self.light, self.full, self.light, full, NONE_REVIEWED)

    def test_each_table_has_its_own_limit(self):
        # 300 rows are little of all rows together, but 4% of MA-S.
        full = copy.deepcopy(self.full)
        for k in list(full["ouis_s"])[:300]:
            del full["ouis_s"][k]
        with self.assertRaisesRegex(cr.BuildError, "ouis_s: 300 of"):
            quiet(cr.compare, self.light, self.full, self.light, full, NONE_REVIEWED)

    def test_normal_churn_passes(self):
        full = copy.deepcopy(self.full)
        for k in [k for k in full["ouis"] if k not in self.light["ouis"]][:50]:
            del full["ouis"][k]
        full["ouis"]["FFFFFE"] = "New Maker"
        quiet(cr.compare, self.light, self.full, self.light, full, NONE_REVIEWED)

    def test_one_lost_entry_in_any_curated_table(self):
        for table, key in (("ouis", "EC71DB"), ("companies", "0C19"), ("service_uuids", "FD5A")):
            light = copy.deepcopy(self.light)
            del light[table][key]
            with self.subTest(table), self.assertRaisesRegex(cr.BuildError, key):
                quiet(cr.compare, self.light, self.full, light, self.full, NONE_REVIEWED)
        light = copy.deepcopy(self.light)
        light["name_rules"] = [e for e in light["name_rules"] if e["pattern"] != "Echo"]
        with self.assertRaisesRegex(cr.BuildError, "name_rules echo"):
            quiet(cr.compare, self.light, self.full, light, self.full, NONE_REVIEWED)

    def test_lower_risk_or_lost_kind(self):
        for field, value in (("r", 0), ("k", None)):
            light = copy.deepcopy(self.light)
            light["ouis"]["EC71DB"][field] = value
            with self.subTest(field), self.assertRaisesRegex(cr.BuildError, "EC71DB"):
                quiet(cr.compare, self.light, self.full, light, self.full, NONE_REVIEWED)

    def test_reviewed_removal_passes(self):
        light = copy.deepcopy(self.light)
        del light["ouis"]["EC71DB"]
        review = {"base": self.light["version"], "reason": "reassigned"}
        quiet(cr.compare, self.light, self.full, light, self.full, {"ouis": {"EC71DB": review}})
        # The same review against a later published version no longer counts.
        later = dict(self.light, version="2099.01.01")
        with self.assertRaisesRegex(cr.BuildError, "EC71DB"):
            quiet(cr.compare, later, self.full, light, self.full, {"ouis": {"EC71DB": review}})

    def test_review_files_are_checked(self):
        bad = [(cr.load_reviewed, {"ouis": {"EC71DB": e}}) for e in
               ("reassigned", {"base": "2026.12.04", "reason": " "}, {"base": "soon", "reason": "x"}, {"reason": "x"})]
        bad += [(cr.load_aliases, {"ouis": {"EC71DB": e}}) for e in ("Name", [], [" "])]
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "r.json")
            for load, data in bad:
                with open(p, "w", encoding="utf-8") as f:
                    json.dump(data, f)
                with self.subTest(data), self.assertRaises(cr.BuildError):
                    load(p)
        cr.load_reviewed()  # the committed lists are fine
        cr.load_aliases()

    def test_many_renamed_makers_only_warn(self):
        full = copy.deepcopy(self.full)
        for k in list(full["ouis"])[:2000]:
            full["ouis"][k] = "Someone Else"
        out = quiet(cr.compare, self.light, self.full, self.light, full, NONE_REVIEWED)
        self.assertRegex(out, r"makers were renamed")

    def test_too_many_renamed_makers_stop_the_build(self):
        full = copy.deepcopy(self.full)
        for k in list(full["ouis"])[:5000]:
            full["ouis"][k] = "Someone Else"
        with self.assertRaisesRegex(cr.BuildError, "ouis: .* makers were renamed"):
            quiet(cr.compare, self.light, self.full, self.light, full, NONE_REVIEWED)

    def test_raised_risk_and_changed_type_warn(self):
        light = copy.deepcopy(self.light)
        light["ouis"]["B827EB"].update(r=2, t="Something new")
        out = quiet(cr.compare, self.light, self.full, light, self.full, NONE_REVIEWED)
        self.assertIn("rises to risk 2", out)
        self.assertIn("is now 'Something new'", out)

    def test_spelling_changes_are_not_renames(self):
        full = copy.deepcopy(self.full)
        full["ouis"] = {k: v.upper().replace(",", ", ") for k, v in full["ouis"].items()}
        out = quiet(cr.compare, self.light, self.full, self.light, full, NONE_REVIEWED)
        self.assertNotIn("renamed", out)


class EndToEnd(Base):
    """main() with fake sources and a temporary output folder."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.light_path = os.path.join(tmp.name, "light.json")
        self.full_path = os.path.join(tmp.name, "full.json")
        old = {self.light_path: cr.dumps(self.light), self.full_path: cr.dumps(self.full)}
        for target, value in (("LIGHT_OUTPUT", self.light_path), ("FULL_OUTPUT", self.full_path),
                              ("OUTPUT_DIR", tmp.name), ("ROOT", tmp.name),
                              ("published_text", lambda ref, path: old[path])):
            p = mock.patch.object(cr, target, value)
            p.start()
            self.addCleanup(p.stop)

    def run_build(self, full, server_time=None, aliases=None):
        def ieee(table, registry):
            out = io.StringIO()
            w = csv.writer(out)
            w.writerow(["Registry", "Assignment", "Organization Name", "Organization Address"])
            w.writerows([registry, k, v, ""] for k, v in full[table].items())
            return out.getvalue()

        def sig(rows, field):
            return "".join(f"  - {field}: 0x{k}\n    name: {json.dumps(v)}\n" for k, v in rows.items())

        members = {f"{i:04X}": "Someone" for i in range(0xE000, 0xE400)}
        members.update({k: "Tile, Inc." for k in ("FEED", "FEEC", "FD84")})
        members.update({k: "Samsung Electronics Co., Ltd." for k in ("FD5A", "FD59")})
        pages = {cr.IEEE_MAL_URL: ieee("ouis", "MA-L"), cr.IEEE_MAM_URL: ieee("ouis_m", "MA-M"),
                 cr.IEEE_MAS_URL: ieee("ouis_s", "MA-S"), cr.BT_YAML_URL: sig(full["companies"], "value"),
                 cr.BT_MEMBER_UUID_URL: sig(members, "uuid")}

        def fetch(url, dates):
            dates.append(server_time or datetime.now(timezone.utc))
            return pages[url]

        out = io.StringIO()
        with mock.patch.object(cr, "fetch", fetch), \
                mock.patch.object(cr, "load_aliases", lambda: aliases or {}), contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            return cr.main([]), out.getvalue()

    def test_good_sources_are_written(self):
        code, out = self.run_build(self.full)
        self.assertEqual(code, 0, out)
        self.assertEqual(read(self.light_path)["ouis"], self.light["ouis"])
        self.assertEqual(read(self.light_path)["service_uuids"], self.light["service_uuids"])

    def test_short_source_writes_nothing(self):
        code, out = self.run_build(self.without_5600_rows())
        self.assertEqual(code, 1, out)
        self.assertFalse(os.path.exists(self.light_path) or os.path.exists(self.full_path))

    def test_reassigned_camera_prefix_writes_nothing(self):
        full = copy.deepcopy(self.full)
        full["ouis"]["EC71DB"] = "Someone Else"
        code, out = self.run_build(full)
        self.assertEqual(code, 1, out)
        self.assertIn("EC71DB", out)
        self.assertFalse(os.path.exists(self.light_path))

    def renamed(self, key, name):
        full = copy.deepcopy(self.full)
        full["ouis"][key] = name
        return full

    def test_rename_without_the_brand_says_what_to_edit(self):
        code, out = self.run_build(self.renamed("AC9572", "JV Smart Tech Co., Ltd."))
        self.assertEqual(code, 1, out)
        self.assertIn('add "AC9572": ["JV Smart Tech Co., Ltd."] under "ouis" in scripts/reviewed_aliases.json', out)
        self.assertIn(f'"AC9572": {{"base": "{self.light["version"]}", "reason": "..."}}', out)

    def test_reviewed_alias_keeps_the_entry(self):
        for key, name in (("AC9572", "JV Smart Tech Co., Ltd."), ("EC71DB", "RL Innovation")):
            code, out = self.run_build(self.renamed(key, name), aliases={"ouis": {key: [name]}})
            self.assertEqual(code, 0, out)
            self.assertEqual(read(self.light_path)["ouis"][key], dict(self.light["ouis"][key], v=name))

    def test_alias_does_not_cover_another_company(self):
        code, out = self.run_build(self.renamed("AC9572", "Someone Else"), aliases={"ouis": {"AC9572": ["JV Smart"]}})
        self.assertEqual(code, 1, out)

    def test_new_spelling_of_the_same_name_is_kept(self):
        code, out = self.run_build(self.renamed("AC9572", "JovisionTechnology Co Ltd"))
        self.assertEqual(code, 0, out)
        self.assertEqual(read(self.light_path)["ouis"]["AC9572"]["r"], 2)

    def test_check_looks_at_versions(self):
        today = datetime.now(timezone.utc)
        ahead = (today + timedelta(days=3)).strftime("%Y.%m.%d")
        for light_v, full_v, want in ((None, None, ""), ("2027.1.5", "2027.1.5", "not a date"),
                                      ("2020.01.01", "2020.01.01", "older"), (ahead, ahead, "future"),
                                      (self.light["version"], "2020.01.01", "the full registry")):
            for path, data, v in ((self.light_path, self.light, light_v), (self.full_path, self.full, full_v)):
                with open(path, "w", encoding="utf-8", newline="") as f:
                    f.write(cr.dumps(dict(data, version=v) if v else data))
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                code = cr.main(["--check"])
            with self.subTest(want or "good"):
                self.assertEqual(code, 1 if want else 0, out.getvalue())
                self.assertIn(want, out.getvalue())

    def test_wrong_clock_writes_nothing(self):
        code, out = self.run_build(self.full, datetime.now(timezone.utc) - timedelta(days=30))
        self.assertEqual(code, 1, out)
        self.assertFalse(os.path.exists(self.light_path))

    def test_check_finds_tampered_files(self):
        for light, full, want in ((self.light, self.full, 0), (self.without_cameras(), self.full, 1),
                                  (self.light, self.without_5600_rows(), 1)):
            for path, data in ((self.light_path, light), (self.full_path, full)):
                with open(path, "w", encoding="utf-8", newline="") as f:
                    f.write(cr.dumps(data))
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                code = cr.main(["--check"])
            self.assertEqual(code, want, out.getvalue())


class Version(unittest.TestCase):
    NOW = datetime(2027, 1, 1, 0, 5, tzinfo=timezone.utc)

    def check(self, version, old="2026.12.23", dates=None):
        cr.check_fresh_version(version, old, [self.NOW] if dates is None else dates)

    def test_today_and_a_day_around_midnight(self):
        for v in ("2027.01.01", "2026.12.31", "2027.01.02"):
            self.check(v)

    def test_bad_versions(self):
        for v in ("2026.12.28", "2027.02.01", "2099.01.01", "1.2.3", "", "2027-01-01"):
            with self.subTest(v), self.assertRaises(cr.BuildError):
                self.check(v)

    def test_must_not_go_back(self):
        with self.assertRaisesRegex(cr.BuildError, "older than"):
            self.check("2027.01.01", old="2027.01.02")

    def test_needs_a_server_date(self):
        with self.assertRaises(cr.BuildError):
            self.check("2027.01.01", dates=[])


class Rules(Base):
    def test_makers_match_whole_words(self):
        mal = {"000001": "Ring LLC", "000002": "Align Engineering LLC", "000003": "TVT CO.,LTD",
               "000004": "Hangzhou Hikvision Digital Technology Co.,Ltd."}
        got = {}
        quiet(cr.add_makers, got, mal)
        self.assertEqual(sorted(got), ["000001", "000003", "000004"])

    def test_curated_entry_wins(self):
        got = {"000001": {"v": "Ring LLC", "t": "own", "r": 1}}
        quiet(cr.add_makers, got, {"000001": "Ring LLC"})
        self.assertEqual(got["000001"]["t"], "own")

    def assert_invalid(self, light, message):
        with self.assertRaisesRegex(cr.BuildError, message):
            quiet(cr.validate, cr.dumps(light), cr.dumps(self.full))

    def test_bad_light_files_are_rejected(self):
        for uuid in ("FEAA", "FCB2"):
            light = copy.deepcopy(self.light)
            light["service_uuids"][uuid] = {"v": "X", "t": "Y", "r": 1}
            self.assert_invalid(light, uuid)
        light = copy.deepcopy(self.light)
        light["service_uuids"]["FD5A"] = {"t": "Y", "v": "X", "r": 1}
        self.assert_invalid(light, '"v" must be the first key')
        light = copy.deepcopy(self.light)
        light["ouis"]["EC71DB"]["k"] = "spy"
        self.assert_invalid(light, "bad kind")
        light = copy.deepcopy(self.light)
        light["name_rules"][0]["pattern"] = "Suite "
        self.assert_invalid(light, "must start and end")
        light = copy.deepcopy(self.light)
        light["name_rules"][0]["pattern"] = "HD"
        self.assert_invalid(light, "shorter than 3")

    def test_duplicate_json_keys_are_rejected(self):
        text = cr.dumps(self.light)
        doubled = text.replace('"EC71DB":', '"EC71DB":{"v":"X","t":"Y","r":0},"EC71DB":', 1)
        self.assertEqual(json.loads(doubled), self.light)  # plain json does not notice
        with self.assertRaisesRegex(cr.BuildError, "'EC71DB' is listed twice"):
            quiet(cr.validate, doubled, cr.dumps(self.full))

    def test_member_uuid_yaml(self):
        text = "uuids:\n  - uuid: 0xFD5A\n    name: \"Samsung Electronics Co., Ltd.\"\n  - uuid: 0xFEED\n    name: Tile\n"
        self.assertEqual(cr.parse_sig_yaml(text), {"FD5A": "Samsung Electronics Co., Ltd.", "FEED": "Tile"})


if __name__ == "__main__":
    unittest.main()
