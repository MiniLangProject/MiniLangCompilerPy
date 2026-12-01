"""Compare prebuilt Windows images for overlapping native byte copies."""

import argparse
from pathlib import Path
import re
import statistics
import subprocess


CASES = (("forward", "small", 256), ("forward", "kib", 1024),
         ("forward", "large", 65536), ("forward", "mega", 1048576),
         ("backward", "large", 65536), ("array", "large", 65536))


def sample(image: Path, direction: str, mode: str, size: int) -> float:
    args = [str(image), direction]
    if mode != "large" and direction != "array":
        args.append(mode)
    result = subprocess.run(args, capture_output=True, text=True, timeout=60, check=True)
    match = re.fullmatch(
        r"COPY_OVERLAP direction=(forward|backward|array) size=(\d+) ticks=(\d+) frequency=(\d+)\s*",
        result.stdout,
    )
    if not match or match[1] != direction or int(match[2]) != size or int(match[4]) == 0:
        raise AssertionError((args, result.stdout, result.stderr))
    return int(match[3]) * 1000 / int(match[4])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("--runs", type=int, default=11)
    args = parser.parse_args()
    if args.runs < 3:
        parser.error("At least three runs are required")
    images = {"before": args.before.resolve(), "after": args.after.resolve()}
    for direction, mode, size in CASES:
        for image in images.values():
            sample(image, direction, mode, size)
        timings = {name: [] for name in images}
        for run in range(args.runs):
            for name in (("before", "after") if run % 2 == 0 else ("after", "before")):
                timings[name].append(sample(images[name], direction, mode, size))
        before = statistics.median(timings["before"])
        after = statistics.median(timings["after"])
        print(f"{direction} {size} bytes: before={before:.3f} ms after={after:.3f} ms "
              f"change={(after / before - 1) * 100:+.1f}%")


if __name__ == "__main__":
    main()
