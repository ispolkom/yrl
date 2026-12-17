"""Cold process read of both slots, fence and the simulated external store."""
from pathlib import Path
import sys

import state_model as model

root = Path(sys.argv[1])
if sys.argv[2] == 'recover':
    states = sorted((model.read(root/f'state.{i}', model.STATE) for i in range(2)),
                    key=lambda state: state['seq'])
    model.pair(*states, model.read(root/'witness', model.EVIDENCE))
    print(states[-1]['phase'], states[-1]['resume_phase'])
else:
    print(model.verdict(root, sys.argv[2], sys.argv[3], (0, None)))
