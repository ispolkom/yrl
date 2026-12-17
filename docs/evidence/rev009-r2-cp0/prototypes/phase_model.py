#!/usr/bin/env python3
"""Pure recovery-state model; no YRL Audit or systemd operations."""
import json
PHASES=['SERVING_G','FENCE_CLOSED','PREPARED','CLOSED','OLD_STOPPED','AUDIT_H','STARTING','READY','COMMITTING','SERVING_H_FENCED','SERVING_H_OPEN','OBSERVED']
def decide(phase,audit_ready=True,peers_h=True):
 if phase=='SERVING_G':return ('G','none')
 if phase in ('SERVING_H_OPEN','OBSERVED') and audit_ready and peers_h:
  return ('H','append_serving_observed' if phase=='SERVING_H_OPEN' else 'none')
 return (None,'hold_closed_and_reconcile')
rows=[]
for phase in PHASES:
 serve,action=decide(phase)
 expected='G' if phase=='SERVING_G' else 'H' if phase in ('SERVING_H_OPEN','OBSERVED') else None
 rows.append({'crash_after':phase,'serving':serve,'action':action,'pass':serve==expected})
for name,kwargs in [('audit_lost',{'audit_ready':False}),('peer_lost',{'peers_h':False})]:
 serve,action=decide('SERVING_H_OPEN',**kwargs)
 rows.append({'crash_after':name,'serving':serve,'action':action,'pass':serve is None})
# Wait-for graph: no EX lock held during Audit/systemd/ledger calls.
edges={'transaction_mutex':['gate_ex','ledger','audit','systemd','keylife_offline'],'gate_ex':[],'ledger':[],'audit':[],'systemd':[],'keylife_offline':['keylife_guard'],'keylife_guard':[]}
def cycle(node,path):
 if node in path:return True
 return any(cycle(n,path+[node]) for n in edges[node])
acyclic=not any(cycle(n,[]) for n in edges)
print(json.dumps({'status':'PASS' if all(x['pass'] for x in rows) and acyclic else 'FAIL','model_only':True,'phase_boundary_cases':rows,'declared_wait_graph_acyclic':acyclic,'real_audit_and_lock_implementation':'NOT RUN'},indent=2))
