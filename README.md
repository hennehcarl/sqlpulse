# sqlpulse

Zero-dependency static SQL and zero-downtime migration footgun analyzer.

## What It Catches
- **Non-concurrent index creation** (`CREATE INDEX` without `CONCURRENTLY`)
- **Column type rewrites** (`ALTER COLUMN ... TYPE`)
- **Volatile defaults on migrations** (`DEFAULT now()`, `gen_random_uuid()`, etc.)
- **Unfiltered `UPDATE` / `DELETE` statements** missing a `WHERE` clause
- **Wildcard `SELECT *` queries**

## Usage
    sqlpulse ./migrations
    sqlpulse ./migrations --json
    sqlpulse --version
