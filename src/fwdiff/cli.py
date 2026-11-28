
"""
FWDiff Intelligence - Command Line Interface.
Main entry point for the FWDiff application.
"""

import argparse
import json
import subprocess
from pathlib import Path

from fwdiff.intelligence.ollama import analyze_with_ollama
from fwdiff.reverse.ghidra import analyze_with_ghidra
from fwdiff.reverse.compare import compare_binary_inventories
from fwdiff.reverse.inventory import analyze_binary_inventory
from fwdiff.reverse.binary import analyze_binary
from fwdiff.comparison.filesystems import compare_filesystems
from fwdiff.comparison.engine import compare_directories
from fwdiff.firmware.extract import extract_firmware
from fwdiff.firmware.identify import identify_file
from fwdiff.firmware.scan import scan_firmware
from fwdiff.intelligence.filesystems import analyze_filesystems
from fwdiff.intelligence.components import analyze_components
from fwdiff.intelligence.security import analyze_security
from fwdiff.intelligence.analysis_engine import analyze_evidence
from fwdiff.reports.generator import (
    generate_comparison_report,
    save_json_report,
)


def main():
    """Start the FWDiff command-line application."""

    parser = argparse.ArgumentParser(
        prog="fwdiff",
        description="Evidence-driven firmware comparison and reverse engineering.",
    )

    parser.add_argument(
        "--version",
        action="version",
        version="FWDiff Intelligence 0.4.0",
    )

    subparsers = parser.add_subparsers(dest="command")

    # Compare firmware directories
    compare_parser = subparsers.add_parser(
        "compare",
        help="Compare two firmware directories.",
    )
    compare_parser.add_argument("firmware_a", type=Path)
    compare_parser.add_argument("firmware_b", type=Path)
    compare_parser.add_argument("--json", action="store_true")
    compare_parser.add_argument("--output", type=Path)

    # Identify command
    identify_parser = subparsers.add_parser(
        "identify",
        help="Identify the type of a file.",
    )
    identify_parser.add_argument("file_path", type=Path)

    # Extract command
    extract_parser = subparsers.add_parser(
        "extract",
        help="Extract files from a firmware image using Binwalk.",
    )
    extract_parser.add_argument("firmware_path", type=Path)
    extract_parser.add_argument("output_dir", type=Path)

    # Binary analysis command
    binary_parser = subparsers.add_parser(
        "binary",
        help="Analyze basic metadata of an ELF binary.",
    )
    binary_parser.add_argument("file_path", type=Path)

       # Ghidra analysis command
    ghidra_parser = subparsers.add_parser(
        "ghidra",
        help="Perform advanced binary analysis using Ghidra.",
    )
    ghidra_parser.add_argument("file_path", type=Path)
    ghidra_parser.add_argument("--output", type=Path)


    # Binary inventory command
    inventory_parser = subparsers.add_parser(
        "binary-inventory",
        help="Discover and analyze ELF binaries in extracted firmware.",
    )
    inventory_parser.add_argument("directory", type=Path)

    # Compare binary inventories
    binary_compare_parser = subparsers.add_parser(
        "compare-binaries",
        help="Compare ELF binaries in two extracted firmware directories.",
    )
    binary_compare_parser.add_argument("directory_a", type=Path)
    binary_compare_parser.add_argument("directory_b", type=Path)

    # Scan command
    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan a firmware image with Binwalk.",
    )
    scan_parser.add_argument("firmware_path", type=Path)

    # Analyze filesystem command
    analyze_parser = subparsers.add_parser(
        "analyze",
        help="Analyze filesystem structures in a firmware image.",
    )
    analyze_parser.add_argument("firmware_path", type=Path)

    # Compare filesystem structures
    filesystem_compare_parser = subparsers.add_parser(
        "compare-filesystems",
        help="Compare filesystem structures in two firmware images.",
    )
    filesystem_compare_parser.add_argument("firmware_a", type=Path)
    filesystem_compare_parser.add_argument("firmware_b", type=Path)

    # Components command
    components_parser = subparsers.add_parser(
        "components",
        help="Analyze components in an extracted firmware directory.",
    )
    components_parser.add_argument("directory", type=Path)

    # Security command
    security_parser = subparsers.add_parser(
        "security",
        help="Analyze security indicators in extracted firmware.",
    )
    security_parser.add_argument("directory", type=Path)

    # Intelligence command
    intelligence_parser = subparsers.add_parser(
        "intelligence",
        help="Generate evidence-based firmware intelligence analysis.",
    )
    intelligence_parser.add_argument("directory", type=Path)
    intelligence_parser.add_argument("--output", type=Path)
    intelligence_parser.add_argument(
        "--ghidra",
        type=Path,
        help="Path to an existing Ghidra JSON analysis report.",
    )
    intelligence_parser.add_argument(
        "--ai",
        action="store_true",
        help="Enrich the evidence report using local Ollama AI.",
    )
    intelligence_parser.add_argument(
        "--model",
        default="qwen2.5:3b",
        help="Local Ollama model to use (default: qwen2.5:3b).",
    )

    args = parser.parse_args()
    # Ghidra analysis
    if args.command == "ghidra":
        try:
            report = analyze_with_ghidra(
                args.file_path,
                args.output,
            )
        except (OSError, ValueError, RuntimeError) as error:
            parser.error(str(error))

        print("\nFWDiff Intelligence - Ghidra Analysis")
        print("=" * 40)
        print(f"Binary:           {report['binary']}")
        print(f"Architecture:     {report['architecture']}")
        print(f"Compiler:         {report['compiler']}")
        print(f"Functions:        {report['function_count']}")
        print(f"External symbols: {report['external_symbol_count']}")

        if args.output:
            print(f"JSON report:      {args.output}")

        return

    # Binary analysis
    if args.command == "binary":
        try:
            report = analyze_binary(args.file_path)

        except (OSError, ValueError, RuntimeError) as error:

            parser.error(str(error))

        print(json.dumps(report, indent=4))
        return

    # Binary inventory
    if args.command == "binary-inventory":
        try:
            report = analyze_binary_inventory(args.directory)
        except (OSError, ValueError) as error:
            parser.error(str(error))

        print(json.dumps(report, indent=4))
        return

    # Compare binary inventories
    if args.command == "compare-binaries":
        try:
            report = compare_binary_inventories(
                args.directory_a,
                args.directory_b,
            )
        except (OSError, ValueError) as error:
            parser.error(str(error))

        print(json.dumps(report, indent=4))
        return

    # Identify
    if args.command == "identify":
        try:
            file_type = identify_file(args.file_path)
        except (OSError, ValueError) as error:
            parser.error(str(error))

        print(f"{args.file_path}: {file_type}")
        return

    # Scan
    if args.command == "scan":
        try:
            results = scan_firmware(args.firmware_path)
        except (OSError, ValueError, subprocess.CalledProcessError) as error:
            parser.error(str(error))

        print(json.dumps(results, indent=4))
        return

    # Analyze filesystems
    if args.command == "analyze":
        try:
            results = scan_firmware(args.firmware_path)
            report = analyze_filesystems(results)
        except (OSError, ValueError, subprocess.CalledProcessError) as error:
            parser.error(str(error))

        print(json.dumps(report, indent=4))
        return

    # Compare filesystem structures
    if args.command == "compare-filesystems":
        try:
            scan_a = scan_firmware(args.firmware_a)
            scan_b = scan_firmware(args.firmware_b)
            report = compare_filesystems(scan_a, scan_b)
        except (OSError, ValueError, subprocess.CalledProcessError) as error:
            parser.error(str(error))

        print(json.dumps(report, indent=4))
        return

    # Analyze components
    if args.command == "components":
        try:
            report = analyze_components(args.directory)
        except (OSError, ValueError) as error:
            parser.error(str(error))

        print(json.dumps(report, indent=4))
        return

    # Analyze security
    if args.command == "security":
        try:
            report = analyze_security(args.directory)
        except (OSError, ValueError) as error:
            parser.error(str(error))

        print(json.dumps(report, indent=4))
        return

    # Extract firmware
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

    # Compare firmware
    if args.command == "compare":
        try:
            result = compare_directories(
                args.firmware_a,
                args.firmware_b,
            )
        except (FileNotFoundError, NotADirectoryError) as error:
            parser.error(str(error))

        report = generate_comparison_report(result)

        if args.output:
            try:
                saved_path = save_json_report(report, args.output)
            except OSError as error:
                parser.error(str(error))

            print(f"Report saved: {saved_path}")
            return

        if args.json:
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


    # Evidence-based intelligence analysis
    if args.command == "intelligence":
        try:
            security_report = analyze_security(args.directory)
            component_report = analyze_components(args.directory)

            ghidra_report = None

            if args.ghidra:
                with args.ghidra.open("r", encoding="utf-8") as file:
                    ghidra_report = json.load(file)

            report = analyze_evidence(
                security_report,
                component_report,
                ghidra_report,
            )

            # Optional local AI enrichment
            if args.ai:
                print("Running local AI analysis with Ollama...")
                report = analyze_with_ollama(
                    report,
                    model=args.model,
                )

            if args.output:
                saved_path = save_json_report(report, args.output)
                print(f"Report saved: {saved_path}")
                return

            print(json.dumps(report, indent=4))

        except (OSError, ValueError, RuntimeError) as error:
            parser.error(str(error))

        return


if __name__ == "__main__":
    main()
