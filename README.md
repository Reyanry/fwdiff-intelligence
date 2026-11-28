
# FWDiff Intelligence

**Evidence-driven firmware comparison and reverse-engineering toolkit.**

FWDiff Intelligence is a Python command-line toolkit for inspecting, comparing, and analyzing firmware images and extracted firmware filesystems.

It combines firmware identification, filesystem analysis, component classification, security indicators, ELF metadata analysis, Ghidra integration, and evidence-based reporting.

## Features

### 1. Firmware identification and extraction

- Identify file types using the system `file` utility.
- Scan firmware images using Binwalk.
- Detect supported filesystem signatures.
- Extract firmware images using Binwalk.
- Support direct SquashFS extraction using `unsquashfs`.

### 2. Firmware comparison

- Compare extracted firmware directories.
- Detect added, deleted, modified, and unchanged files.
- Generate SHA-256 file manifests.
- Produce structured JSON comparison reports.

### 3. Filesystem intelligence

- Identify supported filesystem structures.
- Compare filesystem entries between firmware versions.
- Report added, removed, changed, and unchanged filesystem structures.

### 4. Component intelligence

- Recursively inspect extracted firmware directories.
- Classify executables, scripts, configuration files, and other files.
- Generate component summaries.

### 5. Security intelligence

Detect potential security indicators:

| Finding | Rule ID |
|---|---|
| World-writable files | SEC-PERM-001 |
| SUID permissions | SEC-PERM-002 |
| SGID permissions | SEC-PERM-003 |
| Possible hardcoded credentials | SEC-CRED-001 |
| Private-key material | SEC-KEY-001 |

Security evidence includes file paths, line numbers where applicable, severity, and redacted credential excerpts.

**Important:** Security findings are indicators for investigation, not proof of exploitable vulnerabilities.

### 6. Binary analysis

- Inspect ELF binary metadata.
- Identify supported architectures.
- Inventory binaries in extracted firmware.
- Calculate SHA-256 hashes.
- Compare binary inventories between firmware versions.
- Detect added, removed, and modified binaries.

### 7. Ghidra integration

- Run Ghidra through its headless analyzer.
- Export function information.
- Extract architecture and compiler information.
- Identify external symbols and function names.
- Produce JSON analysis reports.

Requires a working Ghidra installation and Java runtime.

### 8. Evidence-based intelligence

- Correlate security findings with firmware components.
- Explain detected security indicators.
- Provide investigation recommendations.
- Preserve security rule IDs and redacted evidence.
- Incorporate Ghidra analysis results.
- Generate structured JSON intelligence reports.

The intelligence engine currently uses local evidence-based rules. Generative AI integration is not implemented.

## Requirements

- Python 3.12 or newer
- Git
- `file`
- Binwalk
- `unsquashfs` (optional)
- Ghidra and Java (for Ghidra analysis)
- pytest (for development and testing)

## Installation

Clone the repository:

```bash
git clone <your-repository-url>
cd fwdiff-intelligence
```

Create a virtual environment:

```bash
python -m venv .venv
```

Activate it:

```bash
source .venv/bin/activate
```

Install the project:

```bash
python -m pip install -e .
```

Verify:

```bash
fwdiff --version
```

## Usage

### Identify firmware

```bash
fwdiff identify firmware.bin
```

### Scan firmware

```bash
fwdiff scan firmware.bin
```

### Analyze filesystem structures

```bash
fwdiff analyze firmware.bin
```

### Extract firmware

```bash
fwdiff extract firmware.bin extracted/
```

### Analyze components

```bash
fwdiff components extracted/
```

### Analyze security indicators

```bash
fwdiff security extracted/
```

### Compare firmware versions

```bash
fwdiff compare firmware_v1/ firmware_v2/
```

Save a JSON report:

```bash
fwdiff compare firmware_v1/ firmware_v2/ --output reports/comparison.json
```

### Inventory firmware binaries

```bash
fwdiff binary-inventory extracted/
```

### Compare binary inventories

```bash
fwdiff compare-binaries firmware_v1/ firmware_v2/
```

### Analyze a binary using Ghidra

```bash
fwdiff ghidra /path/to/binary --output reports/ghidra.json
```

### Generate firmware intelligence

```bash
fwdiff intelligence extracted/ --output reports/intelligence.json
```

Include Ghidra results:

```bash
fwdiff intelligence extracted/ \
    --ghidra reports/ghidra.json \
    --output reports/intelligence.json
```

Use `fwdiff --help` and `fwdiff <command> --help` to inspect available options.

## Example Security Finding

```json
{
    "type": "possible_hardcoded_credential",
    "rule_id": "SEC-CRED-001",
    "severity": "high",
    "path": "etc/config.conf",
    "line": 12,
    "evidence": "Possible hardcoded credential detected",
    "evidence_excerpt": "password=[REDACTED]"
}
```

This is an illustrative example, not a scan result.

## Testing

Run the complete test suite:

```bash
python -m pytest -q
```

## Current Limitations

- Firmware comparison operates on extracted directories.
- Extraction depends on external tools and supported firmware formats.
- Direct SquashFS extraction does not handle every embedded filesystem layout.
- Security analysis uses heuristic indicators and can produce false positives or miss vulnerabilities.
- Extracted filesystem permissions may not preserve original firmware permissions.
- ELF analysis focuses on metadata; deeper reverse engineering uses Ghidra.
- Ghidra analysis requires a compatible installation and Java runtime.
- Intelligence analysis is rule-based, not generative AI.
- HTML reporting is not implemented.

## Development Status

**Current version: 0.3.0**

FWDiff Intelligence is an evolving firmware analysis project. Version 0.3.0 focuses on firmware comparison, filesystem intelligence, binary analysis, Ghidra integration, security evidence, and structured intelligence reports.

## License

MIT License. See [LICENSE](LICENSE).
