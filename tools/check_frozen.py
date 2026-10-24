"""Re-score every frozen run from committed normalised files; compare with committed score files. No Azure needed."""
import re
import subprocess
import sys
from pathlib import Path

ok = True
for score in sorted(Path("results").rglob("*_score.txt")):
    text = score.read_text()
    m = re.search(r"mapping (\S+) \(key: (\S+)\) \| protocol (\S+)", text.splitlines()[0])
    if not m:
        print(f"SKIP     {score} (unrecognised header)")
        continue
    norm = score.with_name(score.name.replace("_score.txt", "_normalized.csv"))
    cmd = [sys.executable, "tools/score.py", str(norm), f"evaluation/{m[1]}", m[2]]
    if "ext" in m[3]:
        cmd += ["--register", "groundtruth/register_ext.csv", "--protocol", m[3]]
    if "defender-policy" in score.name:
        cmd += ["--rules", "5.4"]
    out = subprocess.run(cmd, capture_output=True, text=True).stdout
    same = out.strip() == text.strip()
    ok = ok and same
    print(("OK       " if same else "DIFFERS  ") + str(score))
print("ALL MATCH" if ok else "MISMATCH FOUND")
sys.exit(0 if ok else 1)
