#!/usr/bin/env python3
"""Executable resource ownership model; no YRL locks are touched."""
import json

class Violation(RuntimeError):pass
class Locks:
 def __init__(self):self.held={};self.events=[]
 def ownership(self,owner):return self.held.setdefault(owner,[])
 def acquire(self,owner,resource):
  held=self.ownership(owner)
  if resource in held:raise Violation('recursive lock')
  if resource=='transaction':
   if held:raise Violation('transaction must be first')
  elif resource=='gate_ex':
   if held!=['transaction']:raise Violation('EX requires transaction, before ledger')
  elif resource=='gate_sh':
   if held:raise Violation('SH operation must be independent')
  elif resource=='ledger':
   if held!=['transaction','gate_ex']:raise Violation('ledger order')
  elif resource=='offline':
   if held!=['transaction']:raise Violation('offline order')
  else:raise Violation('unknown resource')
  for other,owned in self.held.items():
   if other==owner:continue
   if resource in ('transaction','offline','ledger') and resource in owned:return False
   if resource=='gate_ex' and ('gate_ex' in owned or 'gate_sh' in owned):return False
   if resource=='gate_sh' and 'gate_ex' in owned:return False
  held.append(resource);self.events.append([owner,'acquire',resource]);return True
 def release(self,owner,resource):
  held=self.ownership(owner)
  if not held or held[-1]!=resource:raise Violation('non-LIFO release')
  held.pop();self.events.append([owner,'release',resource])
 def wait(self,owner,what):
  held=self.ownership(owner)
  if what not in ('audit_ack','service_stop','child_exit'):raise Violation('unknown wait')
  if 'gate_ex' in held or 'ledger' in held or 'offline' in held:raise Violation('blocking wait under gate EX/ledger/offline')
  if 'gate_sh' in held and what=='service_stop':raise Violation('service stop under SH')
  self.events.append([owner,'wait',what])

def check(v,why):
 if not v:raise RuntimeError(why)
def run():
 l=Locks();check(l.acquire('updater','transaction'),'updater transaction')
 check(not l.acquire('recovery','transaction'),'recovery should contend')
 check(not l.acquire('keylife','transaction'),'keylife should contend')
 check(l.acquire('service','gate_sh'),'service permit')
 check(not l.acquire('updater','gate_ex'),'EX must wait SH')
 l.wait('service','child_exit');l.release('service','gate_sh')
 check(l.acquire('updater','gate_ex'),'EX after drain')
 check(l.acquire('updater','ledger'),'ledger after EX')
 l.release('updater','ledger');l.release('updater','gate_ex')
 for kind in ('audit_ack','service_stop','child_exit'):l.wait('updater',kind)
 l.release('updater','transaction')
 check(l.acquire('recovery','transaction'),'recovery starts')
 l.wait('recovery','audit_ack');l.release('recovery','transaction')
 check(l.acquire('keylife','transaction'),'keylife starts')
 check(l.acquire('keylife','offline'),'offline lock');l.release('keylife','offline');l.release('keylife','transaction')
 negative={}
 for name,fn in {
  'audit_wait_under_ex':lambda x:(x.acquire('bad','transaction'),x.acquire('bad','gate_ex'),x.wait('bad','audit_ack')),
  'stop_wait_under_ex':lambda x:(x.acquire('bad','transaction'),x.acquire('bad','gate_ex'),x.wait('bad','service_stop')),
  'child_wait_under_ex':lambda x:(x.acquire('bad','transaction'),x.acquire('bad','gate_ex'),x.wait('bad','child_exit')),
  'ledger_before_ex':lambda x:(x.acquire('bad','transaction'),x.acquire('bad','ledger')),
  'keylife_without_transaction':lambda x:x.acquire('bad','offline'),
  'transaction_after_sh':lambda x:(x.acquire('bad','gate_sh'),x.acquire('bad','transaction')),
 }.items():
  try:fn(Locks());negative[name]='MISSED'
  except Violation:negative[name]='DETECTED'
 check(all(v=='DETECTED' for v in negative.values()),'negative control failed')
 return {'status':'PASS','positive_schedule':l.events,'negative_controls':negative,'scope':'executable ownership model, not kernel lock or product process'}
if __name__=='__main__':print(json.dumps(run(),indent=2,sort_keys=True))
