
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

The core intelligence engine uses local evidence-based rules. Optional generative AI enrichment is available through Ollama.

### 9. Local AI analysis

- Optional local AI enrichment using Ollama.
- Supports Qwen 2.5 3B by default.
- Generates explanations and recommendations for detected security findings.
- Preserves original rule-based findings and evidence.
- Adds an overall AI assessment to the JSON report.
- Runs locally without paid AI API services.
- Supports custom Ollama models through the CLI.
## Requirements

- Ollama (optional, for local AI analysis)
- A locally downloaded Ollama model, such as Qwen 2.5 3B (optional)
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
source .venv/bin/activate.fish
```

Install the project:

```bash
python -m pip install -e .
```

Verify:

```bash
fwdiff --version
```


Immediately after it, insert:

Paste:

```markdown
### Optional: Set up local AI with Ollama

FWDiff supports optional local AI analysis through Ollama.

1. Install Ollama by following the instructions at https://ollama.com/download.
2. Download the default model:

```bash
ollama pull qwen2.5:3b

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

### Generate AI-enriched firmware intelligence

Run firmware intelligence analysis with local Ollama AI:

```bash
fwdiff intelligence extracted/ --ai
```

Save the AI-enriched report:

```bash
fwdiff intelligence extracted/ --ai \
    --output reports/ai-intelligence.json
```

Include Ghidra results in AI analysis:

```bash
fwdiff intelligence extracted/ \
    --ghidra reports/ghidra.json \
    --ai \
    --output reports/ai-intelligence.json
```

Use a different Ollama model:

```bash
fwdiff intelligence extracted/ --ai --model llama3.2:3b
```

Download the alternative model before using it:

```bash
ollama pull llama3.2:3b
```

Without `--ai`, FWDiff uses its original evidence-based analysis without calling Ollama.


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
- The core intelligence engine is evidence-based, with optional generative AI enrichment through Ollama.
- AI-generated explanations and recommendations may contain inaccuracies and require analyst review.
- Local AI analysis requires Ollama and a downloaded compatible model.
- AI enriches existing findings; it does not independently verify vulnerabilities.
- AI performance depends on available system memory and hardware.
- HTML reporting is not implemented.

## Development Status

**Current version: 0.4.0**

FWDiff Intelligence is an evolving firmware analysis project. Version 0.4.0 focuses on firmware comparison, filesystem intelligence, binary analysis, Ghidra integration, security evidence, and structured intelligence reports.

## License

MIT License. See [LICENSE](LICENSE).
