"""Compare prebuilt Windows GC images on shared and unique object graphs."""

import argparse
from pathlib import Path
import re
import statistics
import subprocess


def sample(image: Path, mode: str) -> float:
    args = [str(image)] + (["unique"] if mode == "unique" else [])
    result = subprocess.run(args, capture_output=True, text=True, timeout=60, check=True)
    match = re.fullmatch(r"GC_MARK mode=(shared|unique) ticks=(\d+) frequency=(\d+)\s*", result.stdout)
    if not match or match[1] != mode or int(match[3]) == 0:
        raise AssertionError((args, result.stdout, result.stderr))
    return int(match[2]) * 1000 / int(match[3])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("--runs", type=int, default=11)
    args = parser.parse_args()
    if args.runs < 3:
        parser.error("At least three runs are required")
    images = {"before": args.before.resolve(), "after": args.after.resolve()}
    samples = {(name, mode): [] for name in images for mode in ("shared", "unique")}
    for mode in ("shared", "unique"):
        for name, image in images.items():
            sample(image, mode)
        for run in range(args.runs):
            for name in (("before", "after") if run % 2 == 0 else ("after", "before")):
                samples[(name, mode)].append(sample(images[name], mode))
        before = statistics.median(samples[("before", mode)])
        after = statistics.median(samples[("after", mode)])
        print(f"{mode}: before={before:.3f} ms after={after:.3f} ms change={(after / before - 1) * 100:+.1f}%")


if __name__ == "__main__":
    main()
