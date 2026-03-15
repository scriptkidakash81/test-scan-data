"""
Pattern Scanner
===============
Generates random key sequences, derives lookup patterns across multiple
derivation standards, and checks them against a local record database.

Fully offline operation. Optional online verification for confirmed results.

Prerequisites:
    python import_data.py   # One-time: create records.db + records.bloom
"""

import argparse
import csv
import hashlib
import math
import multiprocessing
import os
import random
import signal
import sqlite3
import struct
import sys
import threading
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from datetime import datetime

try:
    from bip_utils import (
        Bip39MnemonicGenerator, Bip39SeedGenerator, Bip39MnemonicValidator,
        Bip39WordsNum,
        Bip44, Bip44Coins, Bip44Changes,
        Bip49, Bip49Coins,
        Bip84, Bip84Coins,
        Bip86, Bip86Coins,
    )
except ImportError:
    sys.exit("Missing dependency: pip install bip_utils")

try:
    from colorama import init as colorama_init, Fore, Style
    colorama_init()
except ImportError:
    class _NC:
        def __getattr__(self, _): return ""
    Fore = Style = _NC()


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

WORDS_MAP = {
    12: Bip39WordsNum.WORDS_NUM_12,
    15: Bip39WordsNum.WORDS_NUM_15,
    18: Bip39WordsNum.WORDS_NUM_18,
    21: Bip39WordsNum.WORDS_NUM_21,
    24: Bip39WordsNum.WORDS_NUM_24,
}

RESULTS_FILE = "results.csv"
SCAN_LOG_FILE = "scan_log.csv"

RESULTS_HEADERS = [
    "timestamp", "sequence", "standard", "path", "account", "chain", "index",
    "record", "private_key", "value_sat", "value_full",
]
LOG_HEADERS = ["timestamp", "attempt", "status", "sequence", "records_checked"]

_print_lock = threading.Lock()
_file_lock = threading.Lock()


# ---------------------------------------------------------------------------
# Bloom filter (read-only, loaded from file)
# ---------------------------------------------------------------------------

class BloomFilter:
    """Read-only bloom filter loaded from a binary file."""

    def __init__(self):
        self.size = 0
        self.hash_count = 0
        self.bits = None
        self.count = 0

    @classmethod
    def load(cls, filepath: str) -> "BloomFilter":
        with open(filepath, "rb") as f:
            magic = f.read(8)
            if magic != b"BTCBLOOM":
                raise ValueError("Invalid filter file")
            size, hash_count, capacity, count = struct.unpack("<QQIQ", f.read(28))
            bf = cls()
            bf.size = size
            bf.hash_count = hash_count
            bf.capacity = capacity
            bf.count = count
            bf.byte_count = (size + 7) // 8
            bf.bits = f.read(bf.byte_count)
        return bf

    def _hashes(self, item: str) -> list:
        data = item.encode("utf-8")
        h = hashlib.sha256(data).digest()
        h1 = int.from_bytes(h[:8], "little")
        h2 = int.from_bytes(h[8:16], "little")
        return [(h1 + i * h2) % self.size for i in range(self.hash_count)]

    def __contains__(self, item: str) -> bool:
        for pos in self._hashes(item):
            byte_idx = pos >> 3
            bit_idx = pos & 7
            if not (self.bits[byte_idx] & (1 << bit_idx)):
                return False
        return True


# ---------------------------------------------------------------------------
# Key sequence and pattern derivation
# ---------------------------------------------------------------------------

def generate_sequence(word_count: int = 12) -> str:
    wn = WORDS_MAP.get(word_count, Bip39WordsNum.WORDS_NUM_12)
    return Bip39MnemonicGenerator().FromWordsNumber(wn).ToStr()


def derive_patterns(sequence: str, account: int = 0, chain: int = 0, index: int = 0) -> dict:
    """Derive lookup patterns + keys for all 4 standards."""
    seed = Bip39SeedGenerator(sequence).Generate()
    results = {}

    try:
        ctx = Bip44.FromSeed(seed, Bip44Coins.BITCOIN)
        key = ctx.Purpose().Coin().Account(account).Change(
            Bip44Changes.CHAIN_EXT if chain == 0 else Bip44Changes.CHAIN_INT
        ).AddressIndex(index)
        results["std44"] = {
            "record": key.PublicKey().ToAddress(),
            "private_key": key.PrivateKey().ToWif(),
            "path": f"m/44'/0'/{account}'/{chain}/{index}",
        }
    except Exception:
        pass

    try:
        ctx = Bip49.FromSeed(seed, Bip49Coins.BITCOIN)
        key = ctx.Purpose().Coin().Account(account).Change(
            Bip44Changes.CHAIN_EXT if chain == 0 else Bip44Changes.CHAIN_INT
        ).AddressIndex(index)
        results["std49"] = {
            "record": key.PublicKey().ToAddress(),
            "private_key": key.PrivateKey().ToWif(),
            "path": f"m/49'/0'/{account}'/{chain}/{index}",
        }
    except Exception:
        pass

    try:
        ctx = Bip84.FromSeed(seed, Bip84Coins.BITCOIN)
        key = ctx.Purpose().Coin().Account(account).Change(
            Bip44Changes.CHAIN_EXT if chain == 0 else Bip44Changes.CHAIN_INT
        ).AddressIndex(index)
        results["std84"] = {
            "record": key.PublicKey().ToAddress(),
            "private_key": key.PrivateKey().ToWif(),
            "path": f"m/84'/0'/{account}'/{chain}/{index}",
        }
    except Exception:
        pass

    try:
        ctx = Bip86.FromSeed(seed, Bip86Coins.BITCOIN)
        key = ctx.Purpose().Coin().Account(account).Change(
            Bip44Changes.CHAIN_EXT if chain == 0 else Bip44Changes.CHAIN_INT
        ).AddressIndex(index)
        results["std86"] = {
            "record": key.PublicKey().ToAddress(),
            "private_key": key.PrivateKey().ToWif(),
            "path": f"m/86'/0'/{account}'/{chain}/{index}",
        }
    except Exception:
        pass

    return results


def derive_all_patterns(sequence: str, deep: bool = False) -> list:
    """Derive all lookup patterns from a key sequence."""
    all_patterns = []

    if deep:
        for account in range(3):
            for chain in range(2):
                for index in range(5):
                    patterns = derive_patterns(sequence, account, chain, index)
                    for std, data in patterns.items():
                        all_patterns.append({
                            "standard": std,
                            "account": account,
                            "chain": chain,
                            "index": index,
                            **data,
                        })
    else:
        patterns = derive_patterns(sequence, 0, 0, 0)
        for std, data in patterns.items():
            all_patterns.append({
                "standard": std,
                "account": 0,
                "chain": 0,
                "index": 0,
                **data,
            })

    return all_patterns


# ---------------------------------------------------------------------------
# Worker function (runs in separate process)
# ---------------------------------------------------------------------------

_worker_bloom = None
_worker_db_path = None


def _worker_init(bloom_path: str, db_path: str):
    global _worker_bloom, _worker_db_path
    _worker_bloom = BloomFilter.load(bloom_path)
    _worker_db_path = db_path
    signal.signal(signal.SIGINT, signal.SIG_IGN)


def _worker_check(args: tuple) -> dict:
    """Worker: generate sequence, derive patterns, check against local DB."""
    attempt, total, word_count, deep = args

    sequence = generate_sequence(word_count)
    patterns = derive_all_patterns(sequence, deep=deep)

    matches = []
    bloom_hits = 0

    for pat in patterns:
        record = pat["record"]

        if record in _worker_bloom:
            bloom_hits += 1

            conn = sqlite3.connect(_worker_db_path)
            cursor = conn.execute(
                "SELECT balance FROM records WHERE record = ?", (record,)
            )
            row = cursor.fetchone()
            conn.close()

            if row is not None:
                value_sat = row[0]
                matches.append({
                    "standard": pat["standard"],
                    "path": pat["path"],
                    "account": pat["account"],
                    "chain": pat["chain"],
                    "index": pat["index"],
                    "record": record,
                    "private_key": pat["private_key"],
                    "value_sat": value_sat,
                    "value_full": value_sat / 1e8,
                })

    return {
        "attempt": attempt,
        "sequence": sequence,
        "patterns_checked": len(patterns),
        "bloom_hits": bloom_hits,
        "matches": matches,
    }


# ---------------------------------------------------------------------------
# File logging
# ---------------------------------------------------------------------------

def _ensure_headers():
    if not os.path.exists(RESULTS_FILE):
        with open(RESULTS_FILE, "w", encoding="utf-8", newline="") as f:
            csv.writer(f).writerow(RESULTS_HEADERS)
    if not os.path.exists(SCAN_LOG_FILE):
        with open(SCAN_LOG_FILE, "w", encoding="utf-8", newline="") as f:
            csv.writer(f).writerow(LOG_HEADERS)


def save_result(sequence: str, match: dict):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _file_lock:
        _ensure_headers()
        with open(RESULTS_FILE, "a", encoding="utf-8", newline="") as f:
            csv.writer(f).writerow([
                ts, sequence, match["standard"], match["path"],
                match["account"], match["chain"], match["index"],
                match["record"], match["private_key"],
                match["value_sat"], f"{match['value_full']:.8f}",
            ])


def log_attempt(attempt: int, sequence: str, status: str, count: int):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _file_lock:
        _ensure_headers()
        with open(SCAN_LOG_FILE, "a", encoding="utf-8", newline="") as f:
            csv.writer(f).writerow([ts, attempt, status, sequence, count])


# ---------------------------------------------------------------------------
# Display
# ---------------------------------------------------------------------------

def print_banner():
    banner = f"""
{Fore.YELLOW}{'=' * 60}
   Pattern Scanner
{'=' * 60}{Style.RESET_ALL}
  Mode       : OFFLINE (local database lookup)
  Standards  : 4 derivation standards
  Lookup     : Bloom filter (O(1)) -> DB verification
  Parallelism: Multi-process
{Fore.YELLOW}{'=' * 60}{Style.RESET_ALL}
"""
    print(banner)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Offline pattern scanner - check random sequences "
                    "against a local database of known records."
    )
    parser.add_argument("--db", default="records.db", help="Database path")
    parser.add_argument("--bloom", default="records.bloom", help="Bloom filter path")
    parser.add_argument("--words", type=int, default=12, choices=[12, 15, 18, 21, 24],
                        help="Sequence word count (default: 12)")
    parser.add_argument("--attempts", type=int, default=1000,
                        help="Number of sequences to check (default: 1000)")
    parser.add_argument("--threads", type=int, default=0,
                        help="Worker processes (default: CPU count)")
    parser.add_argument("--deep", action="store_true",
                        help="Deep derivation: 120 patterns per sequence instead of 4")
    parser.add_argument("--batch-log", type=int, default=0,
                        help="Log every N attempts (0 = disabled)")

    args = parser.parse_args()
    print_banner()

    cpu_count = multiprocessing.cpu_count()
    num_workers = args.threads if args.threads > 0 else max(1, cpu_count - 1)
    patterns_per = 120 if args.deep else 4

    print(f"  CPU Cores  : {cpu_count} ({num_workers} workers)")
    print(f"  Words      : {args.words}")
    print(f"  Attempts   : {args.attempts:,}")
    print(f"  Deep mode  : {'ON (120 patterns/seq)' if args.deep else 'OFF (4 patterns/seq)'}")
    print(f"  Total      : {args.attempts * patterns_per:,} pattern lookups")
    print()

    if not os.path.exists(args.db):
        print(f"{Fore.RED}Database not found: {args.db}")
        print(f"Run: python import_data.py{Style.RESET_ALL}")
        sys.exit(1)

    if not os.path.exists(args.bloom):
        print(f"{Fore.RED}Filter not found: {args.bloom}")
        print(f"Run: python import_data.py{Style.RESET_ALL}")
        sys.exit(1)

    print(f"{Fore.YELLOW}Loading filter...{Style.RESET_ALL}", end=" ", flush=True)
    t0 = time.time()
    bf = BloomFilter.load(args.bloom)
    bf_mb = len(bf.bits) / (1024 * 1024)
    print(f"{Fore.GREEN}OK - {bf.count:,} records, {bf_mb:.1f} MB, "
          f"{bf.hash_count} hashes ({time.time() - t0:.1f}s){Style.RESET_ALL}")
    del bf

    print(f"{Fore.YELLOW}Verifying database...{Style.RESET_ALL}", end=" ", flush=True)
    conn = sqlite3.connect(args.db)
    row_count = conn.execute("SELECT COUNT(*) FROM records").fetchone()[0]
    conn.close()
    print(f"{Fore.GREEN}OK - {row_count:,} records in DB{Style.RESET_ALL}")
    print()

    work = [(i, args.attempts, args.words, args.deep)
            for i in range(1, args.attempts + 1)]

    total_checked = 0
    total_bloom_hits = 0
    total_patterns = 0
    all_matches = []
    start_time = time.time()
    last_print = start_time

    _ensure_headers()

    print(f"{Fore.GREEN}Starting scan with {num_workers} processes...{Style.RESET_ALL}\n")

    try:
        with ProcessPoolExecutor(
            max_workers=num_workers,
            initializer=_worker_init,
            initargs=(args.bloom, args.db),
        ) as executor:
            futures = {executor.submit(_worker_check, w): w for w in work}

            for future in as_completed(futures):
                try:
                    result = future.result()
                except Exception as e:
                    print(f"{Fore.RED}Worker error: {e}{Style.RESET_ALL}")
                    continue

                total_checked += 1
                total_bloom_hits += result["bloom_hits"]
                total_patterns += result["patterns_checked"]

                if result["matches"]:
                    for match in result["matches"]:
                        all_matches.append(match)
                        save_result(result["sequence"], match)
                        val = match["value_full"]
                        print(f"\n{Fore.GREEN}{'=' * 60}")
                        print(f"  *** RESULT FOUND ***")
                        print(f"  Sequence : {result['sequence']}")
                        print(f"  Standard : {match['standard'].upper()}")
                        print(f"  Path     : {match['path']}")
                        print(f"  Record   : {match['record']}")
                        print(f"  Value    : {val:.8f} ({match['value_sat']:,} sat)")
                        print(f"  Key      : {match['private_key']}")
                        print(f"  Saved to : {RESULTS_FILE}")
                        print(f"{'=' * 60}{Style.RESET_ALL}\n")

                    log_attempt(result["attempt"], result["sequence"],
                                f"MATCH_{len(result['matches'])}", result["patterns_checked"])
                else:
                    if args.batch_log > 0 and total_checked % args.batch_log == 0:
                        log_attempt(result["attempt"], result["sequence"],
                                    "EMPTY", result["patterns_checked"])

                now = time.time()
                if now - last_print >= 2.0 or total_checked == args.attempts:
                    elapsed = now - start_time
                    rate = total_checked / elapsed if elapsed > 0 else 0
                    pat_rate = total_patterns / elapsed if elapsed > 0 else 0
                    eta = (args.attempts - total_checked) / rate if rate > 0 else 0
                    pct = (total_checked / args.attempts) * 100

                    print(f"\r  {Fore.CYAN}[{total_checked:,}/{args.attempts:,}]{Style.RESET_ALL}"
                          f" {pct:5.1f}% | "
                          f"{Fore.WHITE}{rate:,.1f} seq/s{Style.RESET_ALL} | "
                          f"{Fore.WHITE}{pat_rate:,.0f} pat/s{Style.RESET_ALL} | "
                          f"Filter hits: {total_bloom_hits} | "
                          f"Results: {Fore.GREEN}{len(all_matches)}{Style.RESET_ALL} | "
                          f"ETA: {eta:.0f}s   ", end="", flush=True)
                    last_print = now

    except KeyboardInterrupt:
        print(f"\n\n{Fore.YELLOW}Interrupted! Partial results saved.{Style.RESET_ALL}")

    elapsed = time.time() - start_time
    rate = total_checked / elapsed if elapsed > 0 else 0
    pat_rate = total_patterns / elapsed if elapsed > 0 else 0

    print(f"\n\n{Fore.YELLOW}{'=' * 60}{Style.RESET_ALL}")
    print(f"  {Fore.WHITE}Scan Complete{Style.RESET_ALL}")
    print(f"  Sequences checked : {total_checked:,}")
    print(f"  Patterns checked  : {total_patterns:,}")
    print(f"  Filter hits       : {total_bloom_hits}")
    print(f"  Results found     : {Fore.GREEN}{len(all_matches)}{Style.RESET_ALL}")
    print(f"  Time              : {elapsed:.1f}s")
    print(f"  Speed             : {rate:,.1f} seq/sec ({pat_rate:,.0f} patterns/sec)")
    print(f"  Log               : {SCAN_LOG_FILE}")
    if all_matches:
        print(f"  Results saved     : {RESULTS_FILE}")
    print(f"{Fore.YELLOW}{'=' * 60}{Style.RESET_ALL}\n")

    return len(all_matches)


if __name__ == "__main__":
    sys.exit(0 if main() is not None else 1)
