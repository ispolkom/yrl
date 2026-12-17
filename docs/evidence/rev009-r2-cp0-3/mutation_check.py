"""Run independent regressions against controlled, disposable validator variants."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

CASES = {
    'skip_rollback_history': ("if state['outcome'] == 'rollback':", "if False:", 'test_rollback_restart_and_rotation'),
    'ignore_rollback_age': ("need(claim['closed_seq'] == state['rollback_closed_seq'], 'rollback authorization age')", "pass", 'test_rollback_restart_and_rotation'),
    'ignore_rollback_scope': ("need(claim[field] == state[field], 'rollback authorization binding')", "pass", 'test_rollback_restart_and_rotation'),
    'allow_ack_replacement': ("need(not changes - permitted,", "permitted.add('ack')\n    need(not changes - permitted,", 'test_ack_and_recovery'),
    'skip_historical_ack_lookup': ("need(state['ack'] in evidence['audit'], 'historical ACK')", "pass", 'test_ack_and_recovery'),
    'ignore_confirmed_state': ("and new['ack']['state_sha256'] == sha({k:v for k,v in new.items() if k != 'ack'})", "", 'test_ack_and_recovery'),
    'skip_recovery_checkpoint': ("need(after == old['resume_phase'], 'resume exact checkpoint')", "pass", 'test_ack_and_recovery'),
    'skip_release_floor': ("need(new['target']['number'] > old['max_release'], 'release floor')", "pass", 'test_consecutive_and_limits'),
    'skip_sequence_adjacency': ("need(new['seq'] == old['seq'] + 1, 'sequence')", "pass", 'test_matrix'),
    'allow_boolean_integer': ("type(x) is int", "isinstance(x, int)", 'test_consecutive_and_limits'),
    'allow_time_floor_rewind': ("for field in ('max_release', 'time_floor', 'metadata_expiry', 'audit_floor_seq'):", "for field in ('max_release', 'metadata_expiry', 'audit_floor_seq'):", 'test_consecutive_and_limits'),
}


def run():
    source = Path('state_model.py').read_text()
    results = {}
    for name, (original, modified, test) in CASES.items():
        if source.count(original) != 1:
            raise RuntimeError(f'{name}: mutation anchor must occur exactly once')
        with tempfile.TemporaryDirectory() as name_dir:
            root = Path(name_dir)
            for filename in ('test_model.py', 'read_back.py'):
                shutil.copyfile(filename, root/filename)
            command = [sys.executable, *(['-O'] if sys.flags.optimize else []),
                       '-B', '-m', 'unittest', 'test_model.Contract.'+test]
            (root/'state_model.py').write_text(source)
            baseline = subprocess.run(command, cwd=root, capture_output=True, text=True, timeout=30)
            if baseline.returncode:
                raise RuntimeError(f'{name}: control baseline failed\n{baseline.stderr}')
            changed = source.replace(original, modified)
            compile(changed, name, 'exec')
            (root/'state_model.py').write_text(changed)
            mutant = subprocess.run(command, cwd=root, capture_output=True, text=True, timeout=30)
            failures = [line for line in mutant.stderr.splitlines() if line.startswith('FAIL: ')]
            errors = [line for line in mutant.stderr.splitlines() if line.startswith('ERROR: ')]
            results[name] = {'detected': bool(failures) and not errors and mutant.returncode == 1,
                             'test': test, 'failures': failures, 'errors': errors}
    detected = sum(item['detected'] for item in results.values())
    print(json.dumps({'detected':detected, 'missed':len(results)-detected,
                      'controls':results}, indent=2))
    return detected != len(results)


if __name__ == '__main__':
    raise SystemExit(run())
