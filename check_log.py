"""Compare archived pytest identifiers with functions in the source, without importing the app."""
from pathlib import Path
import ast
import re
from collections import Counter

root = Path(__file__).resolve().parent
names = []
for path in sorted((root / "secure/tests").glob("test_*.py")):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    cases = [n.name for n in tree.body
             if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test_")]
    print(f"{path.name}: {len(cases)}")
    names.extend("tests/" + path.name + "::" + case for case in cases)
log = (root / "evidence/tests/pytest_fixed.txt").read_text(encoding="utf-8")
passed = re.findall(r"^(tests/\S+::\S+)\s+PASSED\b", log, re.M)
if len(set(names)) != 25 or len(names) != 25 or Counter(names) != Counter(passed):
    raise SystemExit(f"Mismatch: source only {Counter(names)-Counter(passed)}, log only {Counter(passed)-Counter(names)}")
print("25/25 identifiers match the archived PASSED entries. No tests were executed.")
