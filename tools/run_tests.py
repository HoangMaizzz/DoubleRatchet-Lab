"""Run the starter's participant-side tests with a timeout on Windows."""
import inspect
from pathlib import Path
import signal
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
BASE_IDS = ("01", "02", "03", "04", "06", "07", "08", "09", "10", "11", "12", "13", "14", "15")
ROUTE_IDS = ("17", "18")


def load_suite():
    sys.path.insert(0, str(ROOT / "project2" / "tests"))
    from test_messenger import TestFramework

    return TestFramework


def main(args):
    suite = load_suite()
    names = {
        name.split("_")[1]: name
        for name in unittest.defaultTestLoader.getTestCaseNames(suite)
    }
    if args and args[0] == "--one":
        name = names[args[1]]
        if not hasattr(signal, "SIGALRM"):
            setattr(suite, name, inspect.unwrap(getattr(suite, name)))
        result = unittest.TextTestRunner(verbosity=2).run(suite(name))
        return int(not result.wasSuccessful())

    selected = args or BASE_IDS + ROUTE_IDS
    for number in selected:
        if number not in BASE_IDS + ROUTE_IDS:
            raise SystemExit(f"Test ID outside the participant-side suite: {number}")

    print("Starter tests, 10-second timeout per test; participant-side suite.", flush=True)
    failures = 0
    for number in selected:
        print(f"\n=== {number} {names[number]} ===", flush=True)
        try:
            result = subprocess.run(
                [sys.executable, "-B", __file__, "--one", number],
                timeout=10,
            )
        except subprocess.TimeoutExpired:
            print(f"{number}: TIMEOUT", flush=True)
            failures += 1
        else:
            failures += result.returncode != 0
    print(f"\n{len(selected) - failures}/{len(selected)} passed", flush=True)
    return int(failures > 0)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
