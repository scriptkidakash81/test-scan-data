# test-scan-data

A data analysis pipeline that scans large datasets for pattern matches using bloom filters and indexed lookups.

## Overview

This project processes a large TSV dataset, imports it into an indexed database with a bloom filter for fast O(1) membership testing, and runs a multi-process pattern scanner to find matches.

## Setup

```bash
pip install -r requirements.txt
```

## Usage

### Import Data

Convert a TSV file into an indexed database + bloom filter:

```bash
python import_data.py --tsv data.tsv --db records.db --bloom records.bloom
```

### Run Scanner

```bash
python scanner.py --attempts 10000 --threads 4
```

Options:
- `--attempts` — Number of sequences to generate and check
- `--threads` — Worker processes (default: CPU count - 1)
- `--deep` — Extended pattern derivation (120 per sequence instead of 4)
- `--words` — Sequence length: 12, 15, 18, 21, or 24

### Encrypt Results

```bash
python encrypt_results.py encrypt --key "your-key" --input results.csv --output results.enc
python encrypt_results.py decrypt --key "your-key" --input results.enc --output results.csv
```

## CI/CD

The included GitHub Actions workflow runs the pipeline on a schedule. Configure the following repository secrets:

| Secret | Description |
|---|---|
| `ENCRYPT_KEY` | Encryption key for result files |
| `TG_BOT_TOKEN` | Telegram bot token for notifications |
| `TG_CHAT_ID` | Telegram chat ID for notifications |

## Architecture

```
TSV Data → import_data.py → records.db (indexed) + records.bloom (filter)
                                ↓
                          scanner.py (multi-process)
                                ↓
                          results.csv → encrypt_results.py → results.enc
```

## License

MIT
