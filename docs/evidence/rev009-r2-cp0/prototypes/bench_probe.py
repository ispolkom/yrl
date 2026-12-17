#!/usr/bin/env python3
"""Microbenchmark for precheck + flock SH + mandatory under-lock read."""
import csv,fcntl,json,multiprocessing as mp,os,resource,statistics,tempfile,time
from pathlib import Path

def pct(values, n):
 values=sorted(values); return values[(len(values)-1)*n//100]

def sample(lock, state, fence):
 t0=time.perf_counter_ns()
 if fence.read_bytes()!=b'OPEN\n': return None
 fd=os.open(lock,os.O_RDONLY|os.O_CLOEXEC)
 fcntl.flock(fd,fcntl.LOCK_SH)
 a=fence.read_bytes(); b=state.read_bytes()
 if a!=b'OPEN\n' or b!=b'SERVING:G\n': raise RuntimeError('invalid state')
 fcntl.flock(fd,fcntl.LOCK_UN); os.close(fd)
 return time.perf_counter_ns()-t0

def worker(lock,state,fence,n,out):
 cpu=time.process_time_ns(); vals=[sample(lock,state,fence) for _ in range(n)]
 out.put((vals,time.process_time_ns()-cpu,resource.getrusage(resource.RUSAGE_SELF).ru_maxrss))

def run():
 with tempfile.TemporaryDirectory(prefix='cp0-bench-') as name:
  root=Path(name); lock=root/'lock'; state=root/'state'; fence=root/'fence'
  lock.write_bytes(b'');state.write_bytes(b'SERVING:G\n');fence.write_bytes(b'OPEN\n')
  read=[(lambda t: time.perf_counter_ns()-t)(time.perf_counter_ns()) for _ in range(1000)]
  t0=time.process_time_ns(); checks=[]
  for _ in range(10000):
   t=time.perf_counter_ns(); state.read_bytes(); checks.append(time.perf_counter_ns()-t)
  checkcpu=time.process_time_ns()-t0
  t0=time.process_time_ns(); seq=[sample(lock,state,fence) for _ in range(10000)]; seqcpu=time.process_time_ns()-t0
  out=mp.Queue(); ps=[mp.Process(target=worker,args=(lock,state,fence,5000,out)) for _ in range(4)]
  wall=time.perf_counter_ns()
  for p in ps:p.start()
  batches=[out.get(timeout=30) for _ in ps]
  for p in ps:p.join(2)
  wall=time.perf_counter_ns()-wall
  allp=[n for batch,_,_ in batches for n in batch]
  with open('bench-raw.csv','w',newline='') as f:
   w=csv.writer(f);w.writerow(['mode','duration_ns'])
   w.writerows(('state_read',x) for x in checks)
   w.writerows(('sequential_permit',x) for x in seq)
   w.writerows(('parallel_permit',x) for x in allp)
  def stats(xs):return {'samples':len(xs),'p50_us':pct(xs,50)/1000,'p95_us':pct(xs,95)/1000,'p99_us':pct(xs,99)/1000,'max_us':max(xs)/1000}
  print(json.dumps({'status':'PASS' if all(not p.is_alive() and p.exitcode==0 for p in ps) else 'FAIL','state_read':stats(checks),'sequential_permit':stats(seq),'parallel_permit':stats(allp),'sequential_cpu_ms':seqcpu/1e6,'state_read_cpu_ms':checkcpu/1e6,'parallel_cpu_ms':sum(x[1] for x in batches)/1e6,'parallel_wall_ms':wall/1e6,'parallel_peak_rss_kib_per_worker':[x[2] for x in batches],'parent_peak_rss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss},indent=2))
if __name__=='__main__':run()
