"""Uso: python3 -m esaa_dlp  (executa a suíte de cenários)."""
import runpy
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[2]
sys.argv = [str(root / "tests" / "run_suite.py")] + sys.argv[1:]
runpy.run_path(str(root / "tests" / "run_suite.py"), run_name="__main__")
