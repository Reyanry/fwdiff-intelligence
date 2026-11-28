
# FWDiff Intelligence

**Evidence-driven firmware comparison and reverse-engineering toolkit.**

FWDiff Intelligence is a Python command-line tool for inspecting, comparing, and analyzing firmware images and extracted firmware filesystems.

It helps identify firmware file types, detect filesystem structures, extract firmware contents, classify components, detect potential security indicators, and compare firmware versions.

## Features

### Firmware comparison
- Compare two extracted firmware directories.
- Detect added, deleted, modified, and unchanged files.
- Generate SHA-256 file manifests.
- Produce structured JSON comparison reports.
- Save comparison reports to disk.

### Firmware identification and extraction
- Identify file types using the system `file` utility.
- Scan firmware images using Binwalk.
- Detect supported filesystem signatures.
- Extract firmware images using Binwalk.
- Support direct SquashFS extraction using `unsquashfs`.

### Component intelligence
- Recursively inspect extracted firmware directories.
- Classify executables, scripts, configuration files, and other files.
- Generate component summaries.

### Security intelligence
- Detect possible hardcoded credentials.
- Identify private-key markers.
- Detect world-writable files.
- Detect SUID and SGID permission indicators.
- Generate structured security findings.

Security findings are indicators for further investigation, not proof of vulnerabilities.

### Binary intelligence and reverse engineering
- Analyze ELF binary metadata and architecture.
- Compare binary inventories using SHA-256 hashes.
- Run Ghidra headlessly to extract function and external symbol information.
- Correlate Ghidra results with firmware security and component findings.
- Generate structured evidence-based intelligence reports.

## Requirements

- Python 3.12 or newer
- Git
- `file`
- Binwalk
- `unsquashfs` (optional, for direct SquashFS extraction)
- pytest (for development and testing)

## Installation

Clone the repository:

```bash
git clone <your-repository-url>
cd fwdiff-intelligence
```

Create and activate a virtual environment:

```bash
python -m venv .venv
source .venv/bin/activate
```

Install FWDiff:

```bash
python -m pip install -e .
```

Verify installation:

```bash
fwdiff --version
```

## Usage

### 1. Identify a file

```bash
fwdiff identify firmware.bin
```

### 2. Scan firmware

```bash
fwdiff scan firmware.bin
```

### 3. Analyze filesystem structures

```bash
fwdiff analyze firmware.bin
```

### 4. Extract firmware

```bash
fwdiff extract firmware.bin extracted/
```

### 5. Analyze extracted components

```bash
fwdiff components extracted/
```

### 6. Analyze security indicators

```bash
fwdiff security extracted/
```

### 7. Compare firmware versions

Compare two extracted firmware directories:

```bash
fwdiff compare firmware_v1/ firmware_v2/
```

Output comparison results as JSON:

```bash
fwdiff compare firmware_v1/ firmware_v2/ --json
```

Save a JSON comparison report:

```bash
fwdiff compare firmware_v1/ firmware_v2/ --output reports/comparison.json
```

## Example Comparison Report

```json
{
    "tool": "FWDiff Intelligence",
    "report_type": "firmware_comparison",
    "summary": {
        "added": 1,
        "deleted": 1,
        "modified": 2,
        "unchanged": 10,
        "total": 14
    },
    "added": ["etc/new.conf"],
    "deleted": ["etc/old.conf"],
    "modified": ["etc/config.conf", "bin/service"],
    "unchanged": ["etc/banner"]
}
```

The values above are illustrative.

## Project Structure

```text
fwdiff-intelligence/
├── src/
│   └── fwdiff/
│       ├── comparison/
│       ├── firmware/
│       ├── intelligence/
│       ├── reports/
│       ├── reverse/
│       ├── cli.py
│       └── __init__.py
├── tests/
├── docs/
├── examples/
├── ghidra_scripts/
├── samples/
├── pyproject.toml
├── README.md
└── LICENSE
```

## Testing

Run the complete test suite:

```bash
python -m pytest -q
```

## Current Limitations

- Firmware comparison currently operates on extracted directories.
- Firmware extraction depends on available external tools.
- Direct SquashFS extraction supports whole-file SquashFS images; embedded filesystem offsets are not handled by that path.
- Security analysis uses heuristic indicators and may produce false positives or miss issues.
- Extracted filesystem permissions may not preserve original firmware permissions.
- Binary analysis currently focuses on ELF metadata and Ghidra-exported information.
- Ghidra integration requires a working Ghidra installation and Java runtime.
- Intelligence analysis uses local evidence-based rules; generative AI integration is not implemented.
- HTML reports are not implemented.
## Development Status

FWDiff Intelligence is an evolving firmware analysis project.

The current implementation focuses on reliable firmware inspection, filesystem analysis, component classification, security indicators, and version comparison.

## License

MIT License. See [LICENSE](LICENSE).
