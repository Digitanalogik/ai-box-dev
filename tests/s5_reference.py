"""Reference repair for the opt-in S5 fixture. It changes source files only and never enters a sandbox."""
REFERENCE = {
"ledgerkit/money.py": '''"""Exact conversion of decimal text to integer cents."""
import re

_AMOUNT = re.compile(r"([+-]?)([0-9]+)(?:\\.([0-9]{1,2}))?")


def parse_cents(text):
    """Return integer cents, or raise ValueError for an invalid amount."""
    match = _AMOUNT.fullmatch(text)
    if not match:
        raise ValueError("invalid amount")
    sign, units, fraction = match.groups()
    cents = int(units) * 100 + int((fraction or "").ljust(2, "0"))
    return -cents if sign == "-" else cents
''',
"ledgerkit/reader.py": '''"""Read transactions from CSV text."""
import csv
import re
from collections import namedtuple

from ledgerkit.money import parse_cents

Transaction = namedtuple("Transaction", "id currency cents")


def parse_row(fields):
    """Return a Transaction, or raise ValueError for an invalid row."""
    ident, currency, amount = fields
    if not ident or not re.fullmatch("[A-Z]{3}", currency):
        raise ValueError("invalid row")
    return Transaction(ident, currency, parse_cents(amount))


def read_transactions(stream):
    """Return (valid transactions in file order, number of invalid rows)."""
    rows, errors = [], 0
    reader = csv.reader(stream)
    next(reader, None)
    for fields in reader:
        if not fields:
            continue
        try:
            rows.append(parse_row(fields))
        except ValueError:
            errors += 1
    return rows, errors
''',
"ledgerkit/totals.py": '''"""Combine transactions into totals per currency."""


def summarize(transactions):
    """Return (cents per currency, number of conflicting duplicates)."""
    kept, totals, conflicts = {}, {}, 0
    for item in transactions:
        first = kept.setdefault(item.id, item)
        if first is item:
            totals[item.currency] = totals.get(item.currency, 0) + item.cents
        elif first != item:
            conflicts += 1
    return totals, conflicts
''',
"ledgerkit/cli.py": '''"""Command line entry point."""
import json
import sys

from ledgerkit.reader import read_transactions
from ledgerkit.totals import summarize


def main(argv=None, out=None):
    """Print the report for one CSV file and return the exit status."""
    argv = sys.argv[1:] if argv is None else argv
    out = sys.stdout if out is None else out
    with open(argv[0], encoding="utf-8", newline="") as stream:
        transactions, errors = read_transactions(stream)
    totals, conflicts = summarize(transactions)
    print(json.dumps({"errors": errors + conflicts, "totals": totals}, sort_keys=True), file=out)
    return 0
''',
}
