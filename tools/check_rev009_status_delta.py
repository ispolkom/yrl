#!/usr/bin/env python3
"""Check reporting continuity for the 17 REV-009 IDs, not evidence validity."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys

IDS = ('CP1-BASE', 'CP2-ROOT', 'CP2-BOOT', 'CP2-SLOTS', 'CP2-LOCK',
       'CP2-ROLE', 'CP3-PEER', 'CP3-INGRESS', 'CP3-OP', 'CP3-CHILD',
       'CP4-AUDIT', 'CP4-RECOVERY', 'CP4-OWNER', 'CP4-UPDATE',
       'CP4-ROLLBACK', 'CP5-INSTALLED', 'CP5-REGRESSION')
LABELS = {
    'INSUFFICIENT': 'НЕ ПРОВЕРЕНО',
    'LAB_ONLY': 'ПРОВЕРЕНО ЛАБОРАТОРНО',
    'PARTIAL_INSTALLED': 'ПРОВЕРЕНО ЧАСТИЧНО',
}
STATUSES = tuple(LABELS.values()) + (
    'РЕАЛИЗОВАНО', 'ПРОВЕРЕНО БСИ НА УСТАНОВЛЕННОЙ СИСТЕМЕ',
    'НЕЗАВИСИМО ПРОВЕРЕНО', 'ОБНАРУЖЕН ДЕФЕКТ', 'ЗАБЛОКИРОВАНО',
)


def status(text):
    label = text.strip().split(' (', 1)[0]
    label = LABELS.get(label, label)
    if label not in STATUSES:
        raise ValueError(f'unknown factual status: {label}')
    return label


def tables(document):
    """Read only explicitly headed status tables in chronological order."""
    lines = document.splitlines()
    result = []
    for i, line in enumerate(lines):
        if not re.match(r'^\| Requirement \| (?:Prior|Previous) → current \|', line):
            continue
        rows = {}
        if i + 1 >= len(lines) or not re.fullmatch(r'\|[ |:-]+\|', lines[i+1]):
            raise ValueError('missing table separator')
        for row in lines[i+2:]:
            if not row.startswith('|'):
                break
            row = row.rstrip()
            if not row.endswith('|'):
                raise ValueError('malformed requirement row framing')
            cells = [x.strip() for x in row[1:-1].split('|')]
            if len(cells) not in (2, 3) or cells[0] not in IDS or cells[0] in rows:
                raise ValueError('malformed, unexpected or duplicate requirement')
            change = cells[1].split('→')
            if len(change) != 2:
                raise ValueError(f'{cells[0]}: missing status transition')
            rows[cells[0]] = tuple(map(status, change))
        if set(rows) != set(IDS):
            raise ValueError('status table must have exactly the 17 requirements')
        result.append(rows)
    if not result:
        raise ValueError('no status tables found')
    return result


def summarize(document):
    history = tables(document)
    for older, newer in zip(history, history[1:]):
        for key in IDS:
            if older[key][1] != newer[key][0]:
                raise ValueError(f'{key}: previous status disagrees with prior table')
    latest = history[-1]
    counts = Counter(after for _, after in latest.values())
    return {
        'scope': 'REPORTING_ONLY; not proof or independent acceptance',
        'total': len(IDS),
        'status_tables': len(history),
        'requirements': [
            {'id': key, 'previous': latest[key][0], 'current': latest[key][1],
             'changed': latest[key][0] != latest[key][1]}
            for key in IDS
        ],
        'counts': {key: counts[key] for key in STATUSES},
        'changes': [
            {'id': key, 'previous': latest[key][0], 'current': latest[key][1]}
            for key in IDS if latest[key][0] != latest[key][1]
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('document', nargs='?', type=Path,
                        default=Path(__file__).resolve().parents[1] /
                        'docs/EXPERT012_REV009_STATUS_DELTA.md')
    args = parser.parse_args()
    try:
        result = summarize(args.document.read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
