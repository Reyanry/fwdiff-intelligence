# FWDiff Intelligence

**Evidence-driven firmware comparison and reverse-engineering prototype.**

FWDiff is a Python CLI for comparing firmware directories and performing basic firmware file identification, Binwalk scanning, and extraction.

## Current capabilities

- Compare two directories and report added, deleted, modified, and unchanged files.
- Build SHA-256 file manifests.
- Identify file types using the system `file` utility.
- Scan firmware images with Binwalk.
- Extract firmware images with Binwalk.
- Output directory comparison results as JSON.

This is an early MVP. Advanced binary analysis, Ghidra integration, AI-assisted analysis, and HTML reports are not implemented yet.

## Requirements

- Python 3.10 or newer
- `file`
- Binwalk
- Git

## Installation

Clone the repository, then enter the project directory:

```bash
git clone <your-repository-url>
cd fwdiff-intelligence
