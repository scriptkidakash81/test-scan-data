"""
Data Importer
=============
Converts a TSV file (record + value) into an indexed database
and a compact bloom filter for fast O(1) lookups.

Usage:
    python import_data.py --tsv data.tsv --db records.db
"""

import argparse
import hashlib
import math
import mmap
import os
import sqlite3
import struct
import sys
import time
from array import array


# ---------------------------------------------------------------------------
# Bloom filter implementation
# ---------------------------------------------------------------------------

class BloomFilter:
    """Space-efficient probabilistic data structure for O(1) membership testing."""

    def __init__(self, capacity: int, fp_rate: float = 0.001):
        self.size = self._optimal_size(capacity, fp_rate)
        self.hash_count = self._optimal_hash_count(self.size, capacity)
        self.capacity = capacity
        self.fp_rate = fp_rate
        self.byte_count = (self.size + 7) // 8
        self.bits = bytearray(self.byte_count)
        self.count = 0

    @staticmethod
    def _optimal_size(n: int, p: float) -> int:
        m = -n * math.log(p) / (math.log(2) ** 2)
        return int(m) + 1

    @staticmethod
    def _optimal_hash_count(m: int, n: int) -> int:
        k = (m / n) * math.log(2)
        return max(1, int(k) + 1)

    def _hashes(self, item: str) -> list:
        data = item.encode("utf-8")
        h = hashlib.sha256(data).digest()
        h1 = int.from_bytes(h[:8], "little")
        h2 = int.from_bytes(h[8:16], "little")
        return [(h1 + i * h2) % self.size for i in range(self.hash_count)]

    def add(self, item: str):
        for pos in self._hashes(item):
            byte_idx = pos >> 3
            bit_idx = pos & 7
            self.bits[byte_idx] |= (1 << bit_idx)
        self.count += 1

    def __contains__(self, item: str) -> bool:
        for pos in self._hashes(item):
            byte_idx = pos >> 3
            bit_idx = pos & 7
            if not (self.bits[byte_idx] & (1 << bit_idx)):
                return False
        return True

    def save(self, filepath: str):
        with open(filepath, "wb") as f:
            f.write(b"BTCBLOOM")
            f.write(struct.pack("<QQIQ", self.size, self.hash_count, self.capacity, self.count))
            f.write(self.bits)
        size_mb = os.path.getsize(filepath) / (1024 * 1024)
        print(f"  Filter saved: {filepath} ({size_mb:.1f} MB)")

    @classmethod
    def load(cls, filepath: str) -> "BloomFilter":
        with open(filepath, "rb") as f:
            magic = f.read(8)
            if magic != b"BTCBLOOM":
                raise ValueError("Invalid filter file")
            size, hash_count, capacity, count = struct.unpack("<QQIQ", f.read(28))
            bf = cls.__new__(cls)
            bf.size = size
            bf.hash_count = hash_count
            bf.capacity = capacity
            bf.count = count
            bf.fp_rate = 0.001
            bf.byte_count = (size + 7) // 8
            bf.bits = bytearray(f.read(bf.byte_count))
        return bf


# ---------------------------------------------------------------------------
# Import logic
# ---------------------------------------------------------------------------

def count_lines(filepath: str) -> int:
    count = 0
    with open(filepath, "rb") as f:
        try:
            mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
            while True:
                pos = mm.find(b"\n", mm.tell())
                if pos == -1:
                    break
                mm.seek(pos + 1)
                count += 1
            mm.close()
        except (ValueError, OSError):
            f.seek(0)
            for _ in f:
                count += 1
    return count


def import_tsv(tsv_path: str, db_path: str, bloom_path: str, batch_size: int = 50000):
    if not os.path.exists(tsv_path):
        print(f"Error: Input file not found: {tsv_path}")
        sys.exit(1)

    file_size = os.path.getsize(tsv_path)
    file_size_gb = file_size / (1024 ** 3)
    print(f"\n{'=' * 60}")
    print(f"  Data Importer")
    print(f"{'=' * 60}")
    print(f"  Source : {tsv_path}")
    print(f"  Size   : {file_size_gb:.2f} GB")
    print(f"  Output : {db_path} (DB) + {bloom_path} (Filter)")
    print()

    print("Step 1/4: Counting records...", end=" ", flush=True)
    t0 = time.time()
    total_lines = count_lines(tsv_path)
    total_records = total_lines - 1
    print(f"{total_records:,} records ({time.time() - t0:.1f}s)")

    print(f"\nStep 2/4: Creating database...")
    if os.path.exists(db_path):
        os.remove(db_path)
        print(f"  Removed existing {db_path}")

    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA journal_mode=OFF")
    conn.execute("PRAGMA synchronous=OFF")
    conn.execute("PRAGMA cache_size=-128000")
    conn.execute("PRAGMA temp_store=MEMORY")
    conn.execute("""
        CREATE TABLE records (
            record  TEXT NOT NULL,
            balance INTEGER NOT NULL
        )
    """)

    print(f"\nStep 3/4: Importing data (batch size: {batch_size:,})...")
    bloom = BloomFilter(total_records, fp_rate=0.0001)
    bloom_size_mb = bloom.byte_count / (1024 * 1024)
    print(f"  Filter: {bloom.size:,} bits ({bloom_size_mb:.1f} MB), "
          f"{bloom.hash_count} hash functions")

    t0 = time.time()
    imported = 0
    skipped = 0
    batch = []

    with open(tsv_path, "r", encoding="utf-8") as f:
        header = f.readline()

        for line in f:
            line = line.rstrip("\r\n")
            if not line:
                continue

            parts = line.split("\t")
            if len(parts) < 2:
                skipped += 1
                continue

            record = parts[0]
            try:
                balance = int(parts[1])
            except ValueError:
                skipped += 1
                continue

            batch.append((record, balance))
            bloom.add(record)

            if len(batch) >= batch_size:
                conn.executemany("INSERT INTO records VALUES (?, ?)", batch)
                conn.commit()
                imported += len(batch)
                batch.clear()

                elapsed = time.time() - t0
                pct = (imported / total_records) * 100
                rate = imported / elapsed if elapsed > 0 else 0
                eta = (total_records - imported) / rate if rate > 0 else 0
                print(f"\r  Progress: {imported:>12,} / {total_records:,} "
                      f"({pct:5.1f}%) | {rate:,.0f} rows/sec | ETA: {eta:.0f}s",
                      end="", flush=True)

    if batch:
        conn.executemany("INSERT INTO records VALUES (?, ?)", batch)
        conn.commit()
        imported += len(batch)
        batch.clear()

    elapsed = time.time() - t0
    print(f"\r  Imported: {imported:,} records in {elapsed:.1f}s "
          f"({imported / elapsed:,.0f} rows/sec)           ")
    if skipped:
        print(f"  Skipped: {skipped:,} malformed rows")

    print(f"\nStep 4/4: Building index...", flush=True)
    t0 = time.time()
    conn.execute("CREATE INDEX idx_record ON records(record)")
    conn.commit()
    print(f"  Index built in {time.time() - t0:.1f}s")

    conn.close()
    bloom.save(bloom_path)

    db_size = os.path.getsize(db_path) / (1024 ** 3)
    print(f"\n{'=' * 60}")
    print(f"  Import Complete!")
    print(f"  Database : {db_path} ({db_size:.2f} GB)")
    print(f"  Filter   : {bloom_path} ({bloom_size_mb:.1f} MB)")
    print(f"  Records  : {imported:,}")
    print(f"{'=' * 60}\n")


def main():
    parser = argparse.ArgumentParser(description="Import TSV data into DB + bloom filter")
    parser.add_argument("--tsv", type=str, default="data.tsv", help="Input TSV file")
    parser.add_argument("--db", type=str, default="records.db", help="Output database path")
    parser.add_argument("--bloom", type=str, default="records.bloom", help="Output filter path")
    parser.add_argument("--batch-size", type=int, default=50000, help="Rows per batch")

    args = parser.parse_args()
    import_tsv(args.tsv, args.db, args.bloom, args.batch_size)


if __name__ == "__main__":
    main()
