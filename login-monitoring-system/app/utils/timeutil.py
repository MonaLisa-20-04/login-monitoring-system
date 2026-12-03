"""All timestamps are stored as UTC strings 'YYYY-MM-DD HH:MM:SS'.

This format sorts correctly as plain text, so SQL comparisons like
`timestamp >= ?` work without any date functions.
"""
from datetime import datetime, timezone

FMT = "%Y-%m-%d %H:%M:%S"


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)


def to_str(dt):
    return dt.strftime(FMT)


def parse(text):
    return datetime.strptime(text, FMT)
