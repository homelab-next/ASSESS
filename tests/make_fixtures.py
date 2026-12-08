"""Regenerate the stored sibling fixtures (tests/fixtures/clear and tests/fixtures/harden) from CLEAR and HARDEN as they are now.

    python3 -B -m tests.make_fixtures [--check]

For each scenario CLEAR ships and has a stored plan for here: CLEAR's plan (`plan SCENARIO --person-authored --json`, no
`--as-of`), then HARDEN's plan made from that file (`plan --from FILE --format json`, no `--as-of`), the two commands
tests/test_round_trip.py compares. The siblings are run as subprocesses with bytecode off and are never written; the output goes
to a temporary folder first, which is removed. The invented scenarios hold no private data. The output is byte-stable.
The same two files are copied into the shipped scenario folders (`attackassess/data/scenarios/NAME/clear-plan.json`,
`harden-plan.json`), and the ASSESS plan of the small scenario (`tests/fixtures/plans/hunt-outcome-only.plan.json`, from the
two, `--as-of 2026-12-07`) is made again. With `--check` nothing is written and the exit is 1 where a stored file differs. tests/fixtures/handover/pairs.json is cut by
hand from these plans and is not made here."""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
CLEAR = REPO.parent / "CLEAR"
HARDEN = REPO.parent / "HARDEN"
SMALL = "hunt-outcome-only"


def sibling(folder, module, *argv):
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(folder)}
    env.pop("FAMILY_PRIVATE_DIR", None)
    done = subprocess.run([sys.executable, "-B", "-m", module, *argv], capture_output=True, cwd=str(folder), env=env, timeout=300)
    if done.returncode != 0:
        raise SystemExit(f"{module} {' '.join(argv)} exited {done.returncode}")
    return done.stdout


def main(argv):
    check = "--check" in argv
    names = sorted(p.stem for p in (HERE / "fixtures" / "clear").glob("*.json"))
    work = Path(tempfile.mkdtemp(prefix="assess-fixtures-"))
    differs = []
    try:
        for name in names:
            clear = sibling(CLEAR, "attackclear", "plan", f"attackclear/data/scenarios/{name}", "--person-authored", "--json")
            clear_file = work / f"{name}.clear.json"
            clear_file.write_bytes(clear)
            harden = sibling(HARDEN, "attackharden", "plan", "--from", str(clear_file), "--format", "json")
            (work / f"{name}.harden.json").write_bytes(harden)
            for kind, data in (("clear", clear), ("harden", harden)):
                shipped = REPO / "attackassess" / "data" / "scenarios" / name / f"{kind}-plan.json"
                for target in (HERE / "fixtures" / kind / f"{name}.json", shipped):
                    if target.parent.is_dir() and (not target.is_file() or target.read_bytes() != data):
                        differs.append(str(target.relative_to(REPO)))
                        if not check:
                            target.write_bytes(data)
            if name == SMALL:
                env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
                done = subprocess.run([sys.executable, "-B", "-m", "attackassess", "plan", "--from", str(clear_file), "--harden",
                                       str(work / f"{name}.harden.json"), "--as-of", "2026-12-07", "--json"],
                                      capture_output=True, cwd=str(REPO), env=env, timeout=300)
                target = HERE / "fixtures" / "plans" / f"{name}.plan.json"
                if done.returncode not in (0, 3):
                    raise SystemExit("attackassess plan failed")
                if not target.is_file() or target.read_bytes() != done.stdout:
                    differs.append(str(target.relative_to(REPO)))
                    if not check:
                        target.write_bytes(done.stdout)
    finally:
        shutil.rmtree(work)
    print("differs: " + (", ".join(differs) if differs else "none"))
    return 1 if check and differs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
