"""Run unchanged CP0.2 fixtures in an isolated filesystem."""
import json
from pathlib import Path
import tempfile

import test_activation_state_v2 as prior

model = prior.m
prepared, closed, stopped, audit, starting, *_ = prior.update(prior.initial(2), 2)
rollback = dict(closed, seq=closed['seq'] + 1, phase='SERVING',
                outcome='rollback', serving=closed['source'], allowed_start=closed['source'])
repeat = dict(rollback, seq=rollback['seq'] + 1)
observed = {}
with tempfile.TemporaryDirectory() as name:
    root = Path(name)
    for label, a, b in [('entry', closed, rollback), ('rotated', rollback, repeat)]:
        prior.write_pair(root, a, b)
        observed[label] = model.verdict(root, b['ledger_sha256'], b['trust_sha256'],
                                        (b['audit_floor_seq'], b['audit_floor_sha256']))
cases = {
    'ack_digest_replaced': (audit, dict(starting, audit_floor_seq=2,
                            audit_floor_sha256='d' * 64, audit_tail_sha256='e' * 64)),
    'recovery_can_skip_to_committing': (
        dict(audit, phase='RECOVERY_REQUIRED'),
        dict(audit, phase='COMMITTING', seq=audit['seq'] + 1)),
    'lower_release_can_be_prepared': (
        dict(prior.initial(2), max_release=5), dict(prepared, max_release=5)),
}
for label, (a, b) in cases.items():
    try:
        model.pair(a, b)
    except model.Invalid:
        observed[label] = 'REJECT'
    else:
        observed[label] = 'ACCEPT'
print(json.dumps(observed, indent=2))
if list(observed.values()) != ['CLOSED', 'SERVING', 'ACCEPT', 'ACCEPT', 'ACCEPT']:
    raise SystemExit(1)
