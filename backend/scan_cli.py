import argparse
import json
from pathlib import Path

from app.scanner import scan_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Static checker for suspicious metadata and document features.")
    parser.add_argument("targets", nargs="+", help="Files or directories to scan")
    parser.add_argument("--json", action="store_true", help="Print JSON output")
    args = parser.parse_args()

    results = [scan_path(path) for target in args.targets for path in collect_files(Path(target))]

    if args.json:
        print(json.dumps(results, indent=2))
        return

    for result in results:
        print_result(result)


def collect_files(target: Path) -> list[Path]:
    if target.is_dir():
        return [path for path in target.rglob("*") if path.is_file()]
    return [target]


def print_result(result: dict) -> None:
    print(f"{result['risk'].upper():<8} {result['file']}")
    print(f"  type: {result['type']}")
    print(f"  score: {result['score']}")

    if result["metadata"]:
        print("  metadata:")
        for key, value in result["metadata"].items():
            print(f"    {key}: {value}")

    print("  findings:")
    if not result["findings"]:
        print("    none")
    for item in result["findings"]:
        print(f"    [{item['severity']}] {item['name']}: {item['detail']}")
    print()


if __name__ == "__main__":
    main()
