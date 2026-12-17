#!/usr/bin/env python3
"""Linux flock ownership across dup, fork, exec, and parent exit."""
import fcntl,json,os,subprocess,tempfile,time
from pathlib import Path

def blocked(path):
 fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC)
 try:
  fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
  fcntl.flock(fd,fcntl.LOCK_UN)
  return False
 except BlockingIOError:return True
 finally:os.close(fd)

with tempfile.TemporaryDirectory(prefix='cp0-fd-') as name:
 path=str(Path(name)/'lock');Path(path).write_bytes(b'')
 fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC);fcntl.flock(fd,fcntl.LOCK_SH)
 dup=os.dup(fd);os.close(fd)
 dup_holds=blocked(path)
 os.close(dup);dup_releases=not blocked(path)
 fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC);fcntl.flock(fd,fcntl.LOCK_SH)
 pid=os.fork()
 if pid==0:time.sleep(.35);os._exit(0)
 os.close(fd);fork_holds=blocked(path)
 os.waitpid(pid,0);fork_releases=not blocked(path)
 fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC);fcntl.flock(fd,fcntl.LOCK_SH)
 child=subprocess.Popen(['/bin/sleep','.35'],pass_fds=(fd,),close_fds=True)
 os.close(fd);exec_explicit_holds=blocked(path)
 child.wait();exec_releases=not blocked(path)
 fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC);fcntl.flock(fd,fcntl.LOCK_SH)
 child=subprocess.Popen(['/bin/sleep','.2'],close_fds=True)
 os.close(fd);cloexec_releases=not blocked(path)
 child.wait()
 data={'dup_holds':dup_holds,'dup_close_releases':dup_releases,'fork_child_holds_after_parent_close':fork_holds,'fork_child_exit_releases':fork_releases,'exec_pass_fds_holds':exec_explicit_holds,'exec_child_exit_releases':exec_releases,'cloexec_without_pass_fds_releases':cloexec_releases}
 print(json.dumps({'status':'PASS' if all(data.values()) else 'FAIL','checks':data},indent=2))
