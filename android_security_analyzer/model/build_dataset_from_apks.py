"""
build_dataset_from_apks.py  -  turn your own APK files into Drebin-format rows

Runs the project's own feature extractor over two folders of APKs and writes
data/own_apks.csv in the SAME layout as data/drebin.csv (the 215 feature
columns + a `class` column, S = malware, B = benign).

Two uses:
  1. EXTEND the training data: append these rows to data/drebin.csv, then run
     `python model/train_model.py`.
  2. CHECK the extractor: Drebin-215 ships only the 0/1 values, not the tool
     that produced them, so this project's extractor is an approximation.
     Scanning real APKs and training on / evaluating against them is the best
     way to measure how well the approximation matches.

Usage:
    python model/build_dataset_from_apks.py --benign path/to/benign_apks \
                                            --malware path/to/malware_apks

Where to get APKs (you must respect each source's licence / terms):
    benign : F-Droid (open-source apps), your own collection
    malware: AndroZoo (research access on request), VirusShare, Drebin/AMD
Handle malware APKs only inside an isolated machine/VM - this script never
executes them (static analysis only).
"""

import os
import sys
import argparse
import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from analyzer.apk_extractor import extract_apk_info, APKAnalysisError
from analyzer.feature_schema import ALL_FEATURES


def collect(folder, label):
    rows, failed = [], 0
    apks = [os.path.join(dp, f) for dp, _, fs in os.walk(folder) for f in fs if f.lower().endswith(".apk")]
    for i, path in enumerate(apks, 1):
        try:
            info = extract_apk_info(path)
            row = dict(info["feature_dict"])
            row["class"] = "S" if label == 1 else "B"
            rows.append(row)
        except (APKAnalysisError, Exception) as e:
            failed += 1
            print(f"  [skip] {os.path.basename(path)}: {e}")
        if i % 25 == 0:
            print(f"  ... {i}/{len(apks)}")
    print(f"{folder}: {len(rows)} extracted, {failed} failed")
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--benign", required=True)
    ap.add_argument("--malware", required=True)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    data_dir = os.path.join(os.path.dirname(__file__), "..", "data")
    out = os.path.abspath(args.out or os.path.join(data_dir, "own_apks.csv"))
    rows = collect(args.benign, 0) + collect(args.malware, 1)
    if not rows:
        sys.exit("No APKs could be processed.")
    df = pd.DataFrame(rows)[ALL_FEATURES + ["class"]]
    df.to_csv(out, index=False)
    print(f"Wrote {len(df)} rows -> {out}")
    print("To train on them too, append them to data/drebin.csv and run: python model/train_model.py")


if __name__ == "__main__":
    main()
