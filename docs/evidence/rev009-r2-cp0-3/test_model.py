"""Specification fixtures and mutations. Expectations do not read validator rules."""
import hashlib
import json
import os
from itertools import product
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import state_model as model


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def generation(number):
    return {'number': number, 'manifest_sha256': digest(f'g{number}')}


def next_state(state, **fields):
    return dict(state, seq=state['seq'] + 1, **fields)


def bootstrap():
    g = generation(1)
    return dict(seq=1, phase='SERVING', outcome='bootstrap', epoch=1, serving=g,
                allowed_start=g, source=None, target=None, transaction_id=None,
                trust_sha256=digest('trust'), ledger_sha256=digest('boot'), max_release=1,
                time_floor=10, metadata_expiry=20, data_format=1, resume_phase=None,
                rollback_sha256=None, rollback_closed_seq=None, ack=None, audit_floor_seq=0, audit_floor_sha256=None)


def canonical_digest(value):
    return digest(json.dumps(value, sort_keys=True, separators=(',', ':')))


def update(start, number, tx=None):
    target = generation(number)
    prepared = next_state(start, phase='PREPARED', outcome='pending', serving=None,
                          allowed_start=None, source=start['serving'], target=target,
                          transaction_id=tx or f'{number:032x}', ack=None, rollback_sha256=None, rollback_closed_seq=None,
                          ledger_sha256=digest(f'intent {number}'))
    closed = next_state(prepared, phase='CLOSED')
    stopped = next_state(closed, phase='OLD_STOPPED', allowed_start=target)
    ack = dict(kind='audit_ready', transaction_id=prepared['transaction_id'],
               state_seq=stopped['seq'] + 1, audit_seq=start['audit_floor_seq'] + 1,
               generation=target, epoch=start['epoch'] + 1, digest=digest(f'ready {number}'))
    audit = next_state(stopped, phase='AUDIT_H', audit_floor_seq=ack['audit_seq'],
                       audit_floor_sha256=ack['digest'])
    ack['state_sha256'] = canonical_digest({key:value for key,value in audit.items() if key != 'ack'})
    audit['ack'] = ack
    starting = next_state(audit, phase='STARTING')
    ready = next_state(starting, phase='READY')
    committing = next_state(ready, phase='COMMITTING')
    serving = next_state(committing, phase='SERVING', outcome='forward', epoch=ack['epoch'],
                         max_release=number, serving=target, ledger_sha256=digest(f'commit {number}'))
    return [prepared, closed, stopped, audit, starting, ready, committing, serving], ack


def write(root, old, new, evidence):
    for state in (old, new):
        persist(root / f"state.{state['seq'] % 2}", model.enc(model.STATE, state))
    fence = dict(base_seq=new['seq'], epoch=new['epoch'], mode='OPEN',
                 generation=new['serving'], transaction_id=new['transaction_id'])
    persist(root/'fence', model.enc(model.FENCE, fence))
    persist(root/'witness', model.enc(model.EVIDENCE, evidence))


def persist(path, data):
    temporary = path.with_suffix(path.suffix + '.tmp')
    with temporary.open('wb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)
    directory = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def args(state):
    return state['ledger_sha256'], state['trust_sha256'], (state['audit_floor_seq'], state['audit_floor_sha256'])


# Matrix exceptions: every unspecified field is frozen. Fixture values provide
# required changes; optional positive changes are exercised separately.
MATRIX = {
    'SERVING>SERVING': '',
    'SERVING>PREPARED': 'outcome serving allowed_start source target transaction_id ack rollback_sha256 rollback_closed_seq ledger_sha256 time_floor metadata_expiry',
    'PREPARED>CLOSED': 'audit_floor_seq audit_floor_sha256',
    'CLOSED>OLD_STOPPED': 'allowed_start audit_floor_seq audit_floor_sha256',
    'OLD_STOPPED>AUDIT_H': 'ack audit_floor_seq audit_floor_sha256',
    'AUDIT_H>STARTING': 'audit_floor_seq audit_floor_sha256',
    'STARTING>READY': 'audit_floor_seq audit_floor_sha256',
    'READY>COMMITTING': 'audit_floor_seq audit_floor_sha256',
    'COMMITTING>SERVING': 'outcome serving epoch max_release ledger_sha256 audit_floor_seq audit_floor_sha256',
    'CLOSED>SERVING': 'outcome serving allowed_start rollback_sha256 rollback_closed_seq',
}
FORWARD = ('PREPARED','CLOSED','OLD_STOPPED','AUDIT_H','STARTING','READY','COMMITTING')
for name in FORWARD:
    MATRIX[name+'>RECOVERY_REQUIRED'] = 'resume_phase'
    MATRIX['RECOVERY_REQUIRED>'+name] = 'resume_phase'
MATRIX['RECOVERY_REQUIRED>RECOVERY_REQUIRED'] = ''


class Contract(unittest.TestCase):
    def setUp(self):
        self.base = next_state(bootstrap())
        self.chain, ack = update(self.base, 2)
        closed = self.chain[1]
        claim = {key: closed[key] for key in ('transaction_id','source','target','epoch',
                                              'ledger_sha256','trust_sha256')}
        claim['closed_seq'] = closed['seq']
        self.claim = claim
        claim_digest = hashlib.sha256(json.dumps(
            claim, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        self.rollback = next_state(closed, phase='SERVING', outcome='rollback',
                                   serving=closed['source'], allowed_start=closed['source'],
                                   rollback_sha256=claim_digest, rollback_closed_seq=closed['seq'])
        self.evidence = {'audit': [ack], 'rollback': [claim]}

    def specimens(self):
        yield bootstrap(), self.base
        yield from zip([self.base] + self.chain[:-1], self.chain)
        yield self.chain[1], self.rollback
        yield self.rollback, next_state(self.rollback)
        yield self.chain[-1], next_state(self.chain[-1])
        for state in self.chain[:-1]:
            recovery = next_state(state, phase='RECOVERY_REQUIRED', resume_phase=state['phase'])
            replay = next_state(recovery)
            yield state, recovery
            yield recovery, replay
            yield replay, dict(state, seq=replay['seq'] + 1)

    def test_matrix(self):
        replacements = dict(
            phase='UNKNOWN', seq=99, epoch=77, transaction_id='e'*32,
            source=generation(7), target=generation(8), serving=generation(9),
            allowed_start=generation(9), trust_sha256=digest('other trust'),
            ledger_sha256=digest('other ledger'), data_format=2, outcome='unknown',
            audit_floor_seq=37, audit_floor_sha256=digest('other floor'), ack=None,
            resume_phase='COMMITTING', rollback_sha256=digest('other proof'),
            rollback_closed_seq=70, max_release=79, time_floor=11, metadata_expiry=21)
        count = 0
        edges = set()
        for old, new in self.specimens():
            edge = old['phase']+'>'+new['phase']
            edges.add(edge)
            model.pair(old, new, self.evidence)
            self.assertEqual(model.dec(model.enc(model.STATE, new), model.STATE), new)
            for field, value in replacements.items():
                if new[field] == value:
                    value = self.evidence['audit'][0] if field == 'ack' else None
                if field in MATRIX[edge].split():
                    # Allowed to change does not imply arbitrary valid value.
                    value = old[field] if old[field] != new[field] else value
                    if field in ('ledger_sha256', 'time_floor', 'metadata_expiry'): continue
                with self.subTest(edge=edge, field=field):
                    with self.assertRaises(model.Invalid):
                        model.pair(old, dict(new, **{field: value}), self.evidence)
                count += 1
        self.assertEqual(edges, set(MATRIX))
        print(f'matrix: {len(edges)} phase edges, {count} isolated field perturbations')

    def test_all_forbidden_phase_pairs(self):
        examples = {st['phase']: st for pair in self.specimens() for st in pair}
        # Use the same transaction wherever possible and preserve the oldest
        # admissible Audit floor. The expected graph is the contract above.
        forbidden = 0
        for before, after in product(examples, repeat=2):
            if before+'>'+after in MATRIX:
                continue
            old = examples[before]
            new = dict(examples[after], seq=old['seq']+1)
            with self.subTest(before=before, after=after):
                with self.assertRaises(model.Invalid):
                    model.pair(old, new, self.evidence)
            forbidden += 1
        print(f'forbidden phase pairs: {forbidden}')

    def test_rollback_restart_and_rotation(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            old, new = self.chain[1], self.rollback
            for _ in range(4):
                write(root, old, new, self.evidence)
                command = [sys.executable, *(['-O'] if sys.flags.optimize else []),
                           '-B', 'read_back.py', str(root), *map(str, args(new)[:2])]
                self.assertEqual(subprocess.check_output(command, text=True, timeout=5).strip(), 'SERVING')
                old, new = new, next_state(new)
            for key, value in [('transaction_id','f'*32), ('closed_seq',1),
                               ('source',generation(8)), ('target',generation(9)), ('epoch',2)]:
                changed = dict(self.claim, **{key: value})
                # Even a state whose digest has been recomputed cannot use an
                # authorization for another transaction/generation/epoch.
                bad_old = dict(old, rollback_sha256=model.sha(changed))
                bad_new = dict(new, rollback_sha256=model.sha(changed))
                write(root, old, new, dict(self.evidence, rollback=[changed]))
                self.assertEqual(model.verdict(root, *args(new)), 'CLOSED')
                write(root, bad_old, bad_new, dict(self.evidence, rollback=[changed]))
                self.assertEqual(model.verdict(root, *args(bad_new)), 'CLOSED')
            write(root, old, new, self.evidence)
            (root/'witness').unlink()
            self.assertEqual(model.verdict(root, *args(new)), 'CLOSED')
            write(root, old, new, self.evidence)
            with self.assertRaises(model.Invalid):
                model.pair(self.chain[1], self.rollback, dict(self.evidence, rollback=[]))
        chain, ack = update(new, 2, tx='f'*32)
        evidence = {'rollback': [self.claim], 'audit': [ack]}
        for before, after in zip([new]+chain[:-1], chain):
            model.pair(before, after, evidence)

    def test_ack_and_recovery(self):
        audit = self.chain[3]
        original_ack = audit['ack']
        later = dict(original_ack, audit_seq=2, digest=digest('later'))
        evidence = dict(self.evidence, audit=[original_ack, later])
        start = dict(self.chain[4], audit_floor_seq=2, audit_floor_sha256=later['digest'])
        model.pair(audit, start, evidence)
        for key, value in [('digest',digest('fake')), ('kind','intent'), ('transaction_id','f'*32),
                           ('state_seq',audit['seq']+1), ('state_sha256',digest('wrong state')), ('generation',generation(8)), ('epoch',3)]:
            bad = dict(original_ack, **{key:value})
            with self.subTest(field=key):
                with self.assertRaises(model.Invalid):
                    model.pair(audit, dict(start, ack=bad), evidence)
        with self.assertRaises(model.Invalid):
            model.pair(audit, dict(start, ack=later), evidence)
        bad = dict(original_ack, state_sha256=digest('other confirmed checkpoint'))
        with self.assertRaises(model.Invalid):
            model.pair(self.chain[2], dict(audit, ack=bad), dict(evidence, audit=[bad]))
        with self.assertRaises(model.Invalid):
            model.pair(dict(audit, audit_floor_seq=2, audit_floor_sha256=later['digest']),
                       start, dict(evidence, audit=[later]))
        recovery = next_state(start, phase='RECOVERY_REQUIRED', resume_phase='STARTING')
        replay = next_state(recovery)
        model.pair(start, recovery, evidence)
        model.pair(recovery, replay, evidence)
        with self.assertRaises(model.Invalid):
            model.pair(recovery, next_state(recovery, phase='COMMITTING', resume_phase=None), evidence)
        with self.assertRaises(model.Invalid):
            model.pair(recovery, next_state(recovery, ack=later), evidence)
        with self.assertRaises(model.Invalid):
            model.pair(recovery, next_state(recovery, phase='STARTING', resume_phase=None, ack=later), evidence)
        with self.assertRaises(model.Invalid):
            model.pair(audit, dict(start, audit_floor_sha256=digest('unknown')), evidence)

    def test_cold_recovery_at_each_checkpoint(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            cmd = [sys.executable, *(['-O'] if sys.flags.optimize else []),
                   '-B', 'read_back.py', str(root), 'recover']
            for slot, state in enumerate(self.chain[:-1]):
                prior = ([self.base] + self.chain)[slot]
                write(root, prior, state, self.evidence)
                self.assertEqual(subprocess.check_output(cmd, text=True, timeout=5).strip(),
                                 state['phase']+' None')
                recovery = next_state(state, phase='RECOVERY_REQUIRED', resume_phase=state['phase'])
                repeated = next_state(recovery)
                write(root, recovery, repeated, self.evidence)
                self.assertEqual(subprocess.check_output(cmd, text=True, timeout=5).strip(),
                                 'RECOVERY_REQUIRED '+state['phase'])
                model.pair(repeated, dict(state, seq=repeated['seq']+1), self.evidence)
            forward = self.chain[-1]
            write(root, self.chain[-2], forward, self.evidence)
            self.assertEqual(model.verdict(root, *args(forward)), 'SERVING')
            (root/'fence').unlink()
            self.assertEqual(model.verdict(root, *args(forward)), 'CLOSED')

    def test_consecutive_and_limits(self):
        old = self.base
        history = []
        for number in range(2, 102):
            chain, ack = update(old, number)
            # Supply the relevant journal segment, including the previous floor.
            history = (history + [ack])[-2:]
            for new in chain:
                model.pair(old, new, {'audit':history, 'rollback':[]})
                old = new
        self.assertEqual(old['epoch'],101)
        with self.assertRaises(model.Invalid):
            model.pair(dict(self.base, max_release=2), dict(self.chain[0], max_release=2), self.evidence)
        for field in ('seq','epoch','time_floor','metadata_expiry','max_release','audit_floor_seq','data_format'):
            for bad in (-1, 2**64, True, 1.0, '1'):
                with self.subTest(field=field,bad=bad):
                    with self.assertRaises(model.Invalid):
                        model.validate_state(dict(self.base, **{field:bad}))
        with self.assertRaises(model.Invalid):
            model.pair(self.base, dict(self.chain[0], time_floor=9), self.evidence)
        maximum = 2**64 - 1
        model.pair(dict(self.base, seq=maximum-1), dict(self.base, seq=maximum), self.evidence)
        with self.assertRaises(model.Invalid):
            model.pair(dict(self.base, seq=maximum), dict(self.base, seq=1), self.evidence)
        a,b = self.chain[-2:]
        a = dict(a, epoch=maximum, ack=dict(a['ack'],epoch=maximum))
        b = dict(b, epoch=maximum, ack=a['ack'])
        with self.assertRaises(model.Invalid):
            model.pair(a,b,dict(self.evidence,audit=[a['ack']]))
        with self.assertRaises(model.Invalid):
            model.dec(model.enc('YRL-ACTIVATION-2', old), model.STATE)


if __name__ == '__main__':
    unittest.main(verbosity=2)
