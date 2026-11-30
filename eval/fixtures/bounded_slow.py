"""Fixture child for eval/test_executor_bounded.py. Never imported by prod code."""
import pathlib
import subprocess
import sys
import time

mode = sys.argv[1]
if mode == "tree":
    marker = pathlib.Path(sys.argv[2])
    grandchild = subprocess.Popen(
        [sys.executable, "-c",
         "import sys,time,pathlib; time.sleep(20); "
         "pathlib.Path(sys.argv[1]).write_text('GRANDCHILD_SURVIVED')",
         str(marker)])
    (marker.parent / "grandchild.pid").write_text(str(grandchild.pid))
    print("TREE_STARTED", flush=True)
    time.sleep(20)
else:
    print("PARTIAL_OUTPUT_MARKER", flush=True)
    sys.stderr.write("PARTIAL_STDERR_MARKER\n")
    sys.stderr.flush()
    time.sleep(20)
