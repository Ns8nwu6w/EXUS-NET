
# NEXUS-NET

A network discovery and diagnostics toolkit for authorized private networks.

## Features

- Private subnet discovery
- Basic TCP port connectivity checks
- Network diagnostics
- SHA-256 project signature verification
- Python CLI
- Native C and C++ utilities

## Requirements

- Python 3.10+
- C compiler
- C++ compiler

## Installation

```bash
python -m pip install .
```

## Usage

```bash
nexus --help
```

## Authorization

Use this toolkit only on networks you own or have explicit permission to test.

## Project Signature

The project signature identifier is stored as a SHA-256 digest. It is a one-way hash, not encryption.
