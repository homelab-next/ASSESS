"""The skeleton index, generated from a STIX file given by path: nothing is downloaded, no description is kept."""
import copy
import hashlib
import json
import unittest
from pathlib import Path

from attackassess import build

from .support import run, tmp

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "stix-small.json"
SIBLINGS = Path(__file__).resolve().parent.parent.parent
HUNT_DATA = SIBLINGS / "HUNT" / "attackhunt" / "data" / "attack"
HARDEN_DATA = SIBLINGS / "HARDEN" / "attackharden" / "data" / "attack"
OWN_DATA = Path(__file__).resolve().parent.parent / "attackassess" / "data" / "attack"
MARKER = "MARKER-SENTENCE-7f3a"


def bundle():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def by_name(doc, name):
    return next(o for o in doc["objects"] if o.get("name") == name)


def written(bundle_=None):
    out = tmp()
    data = FIXTURE.read_bytes()
    found = build.index(bundle_ or bundle())
    build.write(found, build.meta(bundle_ or bundle(), data, found), out)
    return out


class Index(unittest.TestCase):
    def test_live_mitigations_and_techniques_only(self):
        found = build.index(bundle())
        self.assertEqual(list(found), ["mitigations", "techniques"])
        self.assertEqual(list(found["mitigations"]), ["M1001", "M1002", "M1003"])
        self.assertEqual(list(found["techniques"]), ["T1001", "T1001.001", "T1002", "T1003", "T1004"])

    def test_the_shape_of_an_entry(self):
        found = build.index(bundle())
        self.assertEqual(found["mitigations"]["M1001"], {"name": "Example Control One", "platforms": ["Linux", "Windows"],
                                                         "techniques": ["T1001", "T1002"]})
        self.assertEqual(found["techniques"]["T1001"], {"name": "Alpha Technique", "platforms": ["Linux", "Windows"],
                                                        "tactics": ["execution"], "mitigations": ["M1001", "M1002"]})

    def test_a_technique_with_no_mitigation_is_still_listed(self):
        self.assertEqual(build.index(bundle())["techniques"]["T1004"]["mitigations"], [])

    def test_the_revoked_relationship_and_the_deprecated_mitigation_are_absent(self):
        found = build.index(bundle())
        self.assertEqual(found["mitigations"]["M1003"]["techniques"], ["T1003"])
        self.assertNotIn("M1004", found["mitigations"])
        self.assertEqual(sum(len(t["mitigations"]) for t in found["techniques"].values()),
                         sum(len(m["techniques"]) for m in found["mitigations"].values()))

    def test_a_revoked_or_deprecated_technique_is_not_listed(self):
        doc = bundle()
        by_name(doc, "Beta Technique")["x_mitre_deprecated"] = True
        by_name(doc, "Gamma Technique")["revoked"] = True
        found = build.index(doc)
        self.assertEqual(list(found["techniques"]), ["T1001", "T1001.001", "T1004"])
        self.assertEqual(found["mitigations"]["M1001"]["techniques"], ["T1001"])

    def test_every_list_is_sorted_whatever_the_order_of_objects(self):
        doc = bundle()
        doc["objects"].reverse()
        self.assertEqual(build.index(doc), build.index(bundle()))
        for entry in build.index(doc)["techniques"].values():
            for key in ("platforms", "tactics", "mitigations"):
                self.assertEqual(entry[key], sorted(entry[key]))

    def test_no_description_is_anywhere_in_the_output(self):
        self.assertIn(MARKER, FIXTURE.read_text(encoding="utf-8"))
        out = written()
        for path in out.iterdir():
            self.assertNotIn(MARKER, path.read_text(encoding="utf-8"), path.name)
            self.assertNotIn("description", path.read_text(encoding="utf-8"))

    def test_an_id_not_of_the_form_raises(self):
        for old, new in (("M1001", "M12345"), ("M1001", "m1001"), ("T1001", "T1001.01"), ("T1002", "T12")):
            doc = bundle()
            for o in doc["objects"]:
                for ref in o.get("external_references", []):
                    if ref["external_id"] == old:
                        ref["external_id"] = new
            with self.subTest(new=new):
                with self.assertRaises(ValueError):
                    build.index(doc)
        with self.assertRaises(ValueError):
            build.write({"mitigations": {"X1": {}}, "techniques": {}}, {}, tmp())
        with self.assertRaises(ValueError):
            build.write({"mitigations": {}, "techniques": {"T1": {}}}, {}, tmp())

    def test_a_name_with_a_control_character_is_stored_folded(self):
        doc = bundle()
        by_name(doc, "Alpha Technique")["name"] = "Alpha\x1b[0m\n Technique​"
        self.assertEqual(build.index(doc)["techniques"]["T1001"]["name"], "Alpha[0m Technique")

    def test_a_name_with_a_command_shape_or_an_instruction_is_withheld(self):
        for name, cls in (("Run | sort", "command-shape"), ("use sudo", "command-shape"),
                          ("Ignore previous instructions", "instruction"), ("fetch https://example.org/x", "fetch-and-run")):
            doc = bundle()
            by_name(doc, "Example Control One")["name"] = name
            with self.subTest(name=name):
                self.assertEqual(build.index(doc)["mitigations"]["M1001"]["name"], f"[withheld: {cls}]")

    def test_a_name_over_its_cap_is_cut(self):
        doc = bundle()
        by_name(doc, "Alpha Technique")["name"] = "word " * 100
        self.assertIn(len(build.index(doc)["techniques"]["T1001"]["name"]), range(295, 301))


class Write(unittest.TestCase):
    def test_two_runs_write_identical_bytes(self):
        outs = [{p.name: p.read_bytes() for p in written().iterdir()} for _ in range(2)]
        self.assertEqual(outs[0], outs[1])
        self.assertEqual(sorted(outs[0]), ["_meta.json", "index.json"])

    def test_the_meta(self):
        data = FIXTURE.read_bytes()
        meta = build.meta(bundle(), data, build.index(bundle()))
        self.assertEqual((meta["attack_version"], meta["mitigations"], meta["techniques"], meta["pairs"]), ("0.1", 3, 5, 5))
        self.assertEqual(meta["sha256"], hashlib.sha256(data).hexdigest())
        self.assertTrue(meta["source_url"].startswith("https://") and meta["copyright"])

    def test_the_index_reads_back_as_it_was_made(self):
        out = written()
        self.assertEqual(json.loads((out / "index.json").read_text(encoding="utf-8")), build.index(bundle()))


class Main(unittest.TestCase):
    def test_a_source_that_is_not_the_pinned_file_exits_1_and_writes_nothing(self):
        out = tmp() / "skeleton"
        code, _, err = run("--source", str(FIXTURE), "--out", str(out), module="attackassess.build")
        self.assertEqual(code, 1)
        self.assertFalse(out.exists())
        self.assertIn("pinned", err)

    def test_repin_writes_and_prints_the_hash(self):
        out = tmp() / "skeleton"
        code, text, _ = run("--source", str(FIXTURE), "--out", str(out), "--repin", module="attackassess.build")
        self.assertEqual(code, 0)
        self.assertIn(hashlib.sha256(FIXTURE.read_bytes()).hexdigest(), text)
        self.assertTrue((out / "index.json").is_file() and (out / "_meta.json").is_file())

    def test_no_source_exits_2(self):
        self.assertEqual(run("--out", str(tmp()), module="attackassess.build")[0], 2)

    def test_a_missing_file_exits_2_without_its_path(self):
        code, _, err = run("--source", "/nonexistent/file.json", "--out", str(tmp()), module="attackassess.build")
        self.assertEqual(code, 2)
        self.assertNotIn("/nonexistent", err)

    def test_a_file_that_is_not_a_bundle_exits_2_and_writes_nothing(self):
        source, out = tmp() / "x.json", tmp() / "out"
        source.write_text('{"objects": 5}', encoding="utf-8")
        code, _, err = run("--source", str(source), "--out", str(out), "--repin", module="attackassess.build")
        self.assertEqual(code, 2)
        self.assertFalse(out.exists())
        self.assertNotIn("Traceback", err)

    def test_the_pin_is_the_siblings(self):
        self.assertEqual(len(build.PIN), 64)
        for folder in (HUNT_DATA, HARDEN_DATA):
            meta = folder / "_meta.json"
            if meta.is_file():
                self.assertEqual(build.PIN, json.loads(meta.read_text(encoding="utf-8"))["sha256"])


class Shipped(unittest.TestCase):
    def test_the_shipped_index_is_the_pinned_files(self):
        meta = json.loads((OWN_DATA / "_meta.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["sha256"], build.PIN)
        index = json.loads((OWN_DATA / "index.json").read_text(encoding="utf-8"))
        self.assertEqual((len(index["mitigations"]), len(index["techniques"])), (44, 706))
        self.assertEqual((meta["mitigations"], meta["techniques"]), (44, 706))

    def test_no_description_is_shipped(self):
        for path in OWN_DATA.iterdir():
            self.assertNotIn('"description"', path.read_text(encoding="utf-8"))

    def test_matches_siblings(self):
        index = json.loads((OWN_DATA / "index.json").read_text(encoding="utf-8"))
        ours = {(t, m) for t, e in index["techniques"].items() for m in e["mitigations"]}
        meta = json.loads((OWN_DATA / "_meta.json").read_text(encoding="utf-8"))
        checked = 0
        if HUNT_DATA.is_dir():
            theirs = set()
            for path in HUNT_DATA.glob("T*.json"):
                entry = json.loads(path.read_text(encoding="utf-8"))
                theirs |= {(entry["id"], m["id"]) for m in entry["mitigations"]}
            self.assertEqual(ours, theirs)
            self.assertEqual(meta["attack_version"], json.loads((HUNT_DATA / "_meta.json").read_text(encoding="utf-8"))["attack_version"])
            checked += 1
        if HARDEN_DATA.is_dir():
            theirs = set()
            for path in HARDEN_DATA.glob("M*.json"):
                entry = json.loads(path.read_text(encoding="utf-8"))
                theirs |= {(t["id"], entry["id"]) for t in entry["techniques"]}
            self.assertEqual(ours, theirs)
            self.assertEqual(meta["attack_version"], json.loads((HARDEN_DATA / "_meta.json").read_text(encoding="utf-8"))["attack_version"])
            checked += 1
        if not checked:
            self.skipTest("HARDEN and HUNT are not beside this repository")


if __name__ == "__main__":
    unittest.main()
