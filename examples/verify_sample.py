"""Check only the packaged public sample. Use an independent key and pin for real reviews."""
import os
import sys
from pathlib import Path
import tracepaper as tp

root=Path(__file__).resolve().parents[1]
sample=root/"sample"
exe=root/"tools"/("triton-cli.exe" if os.name=="nt" else "triton-cli")
r=tp.review(sample/"score.trace",trust=sample/"trust.json")
rid,=r.m["runs"]
result=r.verify_print(rid,cli=exe,expected_start=(sample/"start.txt").read_text().strip(),
                      expected_source=(sample/"score.py").read_bytes(),
                      expected_stdout=(sample/"stdout.txt").read_bytes())
print(result)
if len(sys.argv)==2:
    r.html(Path(sys.argv[1]))

