#!/usr/bin/env python3
"""Bounded writer wait under a deliberately stuck shared holder."""
import fcntl,json,multiprocessing as mp,os,tempfile,time
from pathlib import Path
from gate_probe import atomic,permit
T='0123456789abcdef0123456789abcdef'
def holder(lock,stop,ready):
 fd=permit(lock,stop)
 ready.set()
 if fd is not None:time.sleep(.6);os.close(fd)
with tempfile.TemporaryDirectory(prefix='cp0-deadline-') as name:
 root=Path(name);lock=root/'lock';stop=root/'stop';lock.write_bytes(b'')
 atomic(stop,b'OPEN|G|1|none\n')
 ready=mp.Event();p=mp.Process(target=holder,args=(lock,stop,ready));p.start();assert ready.wait(2)
 atomic(stop,f'CLOSED|G|1|{T}\n'.encode())
 fd=os.open(lock,os.O_RDONLY|os.O_CLOEXEC)
 t=time.monotonic();acquired=False
 while time.monotonic()-t<.12:
  try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);acquired=True;break
  except BlockingIOError:time.sleep(.002)
 elapsed=(time.monotonic()-t)*1000
 if acquired:fcntl.flock(fd,fcntl.LOCK_UN)
 os.close(fd)
 remained_closed=stop.read_bytes()==f'CLOSED|G|1|{T}\n'.encode()
 denied=sum(permit(lock,stop) is None for _ in range(1000))
 p.join(2)
 print(json.dumps({'status':'PASS' if not acquired and remained_closed and denied==1000 else 'FAIL','writer_timeout_ms':elapsed,'exclusive_acquired_before_deadline':acquired,'fence_remained_closed':remained_closed,'post_timeout_denied':denied,'holder_exited':not p.is_alive()},indent=2))
