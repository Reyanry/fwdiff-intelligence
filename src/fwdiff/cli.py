"""
FWDiff Intelligence - Command Line Interface.
Main entry point for the FWDiff application.
"""

import argparse
import json
import subprocess
from pathlib import Path

from fwdiff.comparison.engine import compare_directories
from fwdiff.firmware.extract import extract_firmware
from fwdiff.firmware.identify import identify_file
from fwdiff.firmware.scan import scan_firmware
from fwdiff.intelligence.filesystems import analyze_filesystems
from fwdiff.intelligence.components import analyze_components
from fwdiff.intelligence.security import analyze_security
def main():
    """Start the FWDiff command-line application."""

    parser = argparse.ArgumentParser(
        prog="fwdiff",
        description="Evidence-driven firmware comparison and reverse engineering.",
    )

    parser.add_argument(
        "--version",
        action="version",
        version="FWDiff Intelligence 0.1.0",
    )

    subparsers = parser.add_subparsers(dest="command")

    compare_parser = subparsers.add_parser(
        "compare",
        help="Compare two firmware directories.",
    )
    compare_parser.add_argument("firmware_a", type=Path)
    compare_parser.add_argument("firmware_b", type=Path)
    compare_parser.add_argument(
        "--json",
        action="store_true",
        help="Output comparison results as JSON.",
    )

    identify_parser = subparsers.add_parser(
        "identify",
        help="Identify the type of a file.",
    )
    identify_parser.add_argument("file_path", type=Path)

    extract_parser = subparsers.add_parser(
        "extract",
        help="Extract files from a firmware image using Binwalk.",
    )
    extract_parser.add_argument("firmware_path", type=Path)
    extract_parser.add_argument("output_dir", type=Path)

    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan a firmware image with Binwalk.",
    )
    scan_parser.add_argument("firmware_path", type=Path)

    analyze_parser = subparsers.add_parser(
        "analyze",
        help="Analyze filesystem structures in a firmware image.",
    )
    analyze_parser.add_argument("firmware_path", type=Path)
    components_parser = subparsers.add_parser(
        "components",
        help="Analyze components in an extracted firmware directory.",
    )
    components_parser.add_argument("directory", type=Path)
    security_parser = subparsers.add_parser(
        "security",
        help="Analyze security indicators in extracted firmware.",
    )
    security_parser.add_argument("directory", type=Path)
    args = parser.parse_args()


    if args.command == "identify":
        try:
            file_type = identify_file(args.file_path)
        except (OSError, ValueError) as error:
            parser.error(str(error))

        print(f"{args.file_path}: {file_type}")
        return

    if args.command == "scan":
        try:
            results = scan_firmware(args.firmware_path)
        except (OSError, ValueError, subprocess.CalledProcessError) as error:
            parser.error(str(error))

        print(json.dumps(results, indent=4))
        return

    if args.command == "analyze":
        try:
            results = scan_firmware(args.firmware_path)
            report = analyze_filesystems(results)
        except (OSError, ValueError, subprocess.CalledProcessError) as error:
            parser.error(str(error))

        print(json.dumps(report, indent=4))
        return

    if args.command == "components":
        try:
            report = analyze_components(args.directory)
        except (OSError, ValueError) as error:
            parser.error(str(error))

        print(json.dumps(report, indent=4))
        return

    if args.command == "security":
        try:
            report = analyze_security(args.directory)
        except (OSError, ValueError) as error:
            parser.error(str(error))

        print(json.dumps(report, indent=4))
        return

    if args.command == "extract":
        try:
            output_dir = extract_firmware(
                args.firmware_path,
                args.output_dir,
            )
        except (OSError, ValueError, subprocess.CalledProcessError) as error:
            parser.error(str(error))

        print(f"Extraction completed: {output_dir}")
        return

    if args.command == "compare":
        try:
            result = compare_directories(
                args.firmware_a,
                args.firmware_b,
            )
        except (FileNotFoundError, NotADirectoryError) as error:
            parser.error(str(error))

        if args.json:
            report = {
                "summary": result.summary,
                "added": result.added,
                "deleted": result.deleted,
                "modified": result.modified,
                "unchanged": result.unchanged,
            }
            print(json.dumps(report, indent=4))
            return

        print("\nFWDiff Intelligence - Comparison Report")
        print("=" * 45)
        print("\nSummary:")

        for category, count in result.summary.items():
            print(f"  {category.capitalize()}: {count}")

        categories = {
            "Added Files": result.added,
            "Deleted Files": result.deleted,
            "Modified Files": result.modified,
            "Unchanged Files": result.unchanged,
        }

        for title, files in categories.items():
            print(f"\n{title}:")
            print("-" * 30)

            if files:
                for file_path in files:
                    print(f"  {file_path}")
            else:
                print("  None")

        return

    parser.print_help()


if __name__ == "__main__":
    main()
