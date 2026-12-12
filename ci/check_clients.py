"""Independent, non-embedded reference client inventory."""
from pathlib import Path

root = Path(__file__).resolve().parents[1] / "clients"
allowed = {"desk.py", "hub.py", "actions.py", "portal.py", "index.html", "desk.css", "desk.js"}
files = {p.relative_to(root).as_posix(): p for p in root.rglob("*")
         if p.is_file() and "__pycache__" not in p.parts}
assert set(files) == allowed and not any(p.is_symlink() for p in files.values())
lines = sum(len(p.read_text().splitlines()) for p in files.values())
assert lines <= 2000, lines
for p in files.values():
    src = p.read_text()
    for forbidden in ("sqlite3", "innerHTML", "outerHTML", "document.write", "eval("):
        assert forbidden not in src, (p, forbidden)
print(f"Reference clients: {lines}/2000 lines")
