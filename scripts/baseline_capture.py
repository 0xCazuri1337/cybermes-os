import os, hashlib, sqlite3, json, datetime
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
OUT = REPO / "reporting" / "integrity_verification" / "20261103-1930" / "baseline"
OUT.mkdir(parents=True, exist_ok=True)
RUN = "20261103-1930"

def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while True:
            b = f.read(1024 * 1024)
            if not b:
                break
            h.update(b)
    return h.hexdigest()[:16]

counts = {"md": 0, "py": 0, "json": 0, "db": 0, "sh": 0, "other": 0}
total = 0
db_tables = None
SKIP = {".git", "node_modules", "__pycache__"}
_CANONICAL_DB = REPO / "db" / "wks.db"  # the live knowledge DB (72 tables); other *.db files are
# supporting/mem-state dbs (see below). Do NOT fall through to an empty state stub.

for root, dirs, files in os.walk(REPO):
    dirs[:] = [d for d in dirs if d not in SKIP]
    for fn in files:
        full = Path(root) / fn
        rel = full.relative_to(REPO).as_posix()
        ext = full.suffix.lower().lstrip(".")
        counts[ext] = counts.get(ext, 0) + 1
        counts["other"] = counts.get("other", 0) + 1
        total += 1
        if fn == "wks.db" and full.resolve() == _CANONICAL_DB.resolve():
            db_tables = sqlite3.connect(full).execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()

counts["files"] = total

data = {
    "run_id": RUN,
    "collected_at": datetime.datetime.now().isoformat(),
    "canonical_root": str(REPO),
    "git_commit": os.popen("git -C " + str(REPO) + " rev-parse HEAD").read().strip(),
    "python": os.popen("python --version 2>&1").read().strip(),
    "file_counts_summary": counts,
    "total_files": total,
    "db_tables": [r[0] for r in db_tables],
}
(OUT / "baseline.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
(OUT / "baseline.md").write_text(
    "# Baseline — integrity_verification " + RUN + "\n\n"
    "canonical root: **" + str(REPO) + "**\n\n"
    "git commit: `" + data["git_commit"] + "`\n\n"
    "python: " + data["python"] + "\n\n"
    "## File counts\n\n"
    + json.dumps(counts, indent=2) + "\n\n"
    "## db tables\n\n"
    + "\n".join(" - " + t for t in data["db_tables"]) + "\n",
    encoding="utf-8",
)
(OUT / (RUN + ".summary")).write_text(
    "run_id: " + RUN + "\n"
    "root: " + str(REPO) + "\n"
    "git: " + data["git_commit"] + "\n"
    "python: " + data["python"] + "\n"
    "total_files: " + str(total) + "\n"
    "db_tables: " + str(len(db_tables)) + "\n",
    encoding="utf-8",
)
print("files:", total)
print("counts:", counts)
print("db_tables:", len(db_tables))
print("git_commit:", data["git_commit"][:10])
print("wrote baseline to", OUT)
