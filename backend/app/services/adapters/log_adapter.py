import csv
from pathlib import Path
def parse_csv_log(path):
    # Add a dedicated parser after inspecting the chosen dataset's data dictionary.
    with Path(path).open(newline="",encoding="utf-8",errors="replace") as f:
        return list(csv.DictReader(f))
