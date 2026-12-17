#!/usr/bin/env python3
"""Run unchanged CP0 state code against independently constructed counterexamples."""
import ast
import contextlib
import io
import json
from pathlib import Path
import runpy
import tempfile

OLD = Path(__file__).resolve().parents[2] / 'rev009-r2-cp0/prototypes'
with contextlib.redirect_stdout(io.StringIO()):
    old = runpy.run_path(str(OLD / 'state_probe.py'))
S, F = old['STATE'], old['FENCE']

def put(root, a, b, f):
    (root / 'state.0').write_bytes(old['enc'](S, a))
    (root / 'state.1').write_bytes(old['enc'](S, b))
    (root / 'fence').write_bytes(old['enc'](F, f))

cases = {}
with tempfile.TemporaryDirectory(prefix='cp01-red-') as name:
    root = Path(name)
    put(root, old['state'](1), old['state'](2), old['fence']())
    cases['reversed_slot_parity'] = old['verdict'](root)
    a = old['state'](1); a['seq'] = True
    put(root, a, old['state'](2), old['fence']())
    cases['boolean_older_seq'] = old['verdict'](root)
    a = old['state'](2); a['trust_sha256'] = 'invalid'
    put(root, a, old['state'](1), old['fence']())
    cases['invalid_trust_digest'] = old['verdict'](root)

tree = ast.parse((OLD / 'gate_probe.py').read_text())
run = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'run')
assignments = [n for n in ast.walk(run) if isinstance(n, ast.Assign)
               and any(isinstance(t, ast.Name) and t.id == 'post_publish_probe_allowed' for t in n.targets)]
source = (OLD / 'gate_probe.py').read_text().splitlines()
gate = {
    'post_publish_assignment_lines': [n.lineno for n in assignments],
    'exclusive_lock_line': next(n.lineno for n in ast.walk(run) if isinstance(n, ast.Call)
                                and isinstance(n.func, ast.Attribute) and n.func.attr == 'flock'
                                and len(n.args) > 1 and isinstance(n.args[1], ast.Attribute)
                                and n.args[1].attr == 'LOCK_EX'),
    'allowed_before_fence_source': [x.strip() for x in source if "'allowed_before_fence':" in x],
}
result = {'source_head': '287c2ad563f8ba70e6e41ea427be35f4b70301a2',
          'state_expected': 'CLOSED', 'state_actual': cases,
          'state_red_confirmed': all(v == 'SERVING' for v in cases.values()),
          'gate_static_reproduction': gate,
          'gate_red_confirmed': len(assignments) == 2 and all(n.lineno > gate['exclusive_lock_line'] for n in assignments)}
print(json.dumps(result, indent=2, sort_keys=True))
if not result['state_red_confirmed'] or not result['gate_red_confirmed']:
    raise SystemExit(1)
