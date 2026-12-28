"""Synthetic offline GTK queue boundary checks; no Worker or real user files."""
import errno, hashlib, os, sys, tempfile, threading, time
from pathlib import Path
from unittest.mock import patch
import gi
gi.require_version('Gtk','3.0')
gi.require_version('Gdk','3.0')
from gi.repository import Gdk,GLib,Gtk
from local_copy_queue import State,run as run_queue
from local_copy import copy_new_local
from yrl_desktop import Desktop

class Picker:
 def __init__(self,path):self.path=path
 def get_filename(self):return str(self.path)
 def destroy(self):pass

def require(condition,reason):
 if not condition:raise RuntimeError(reason)

def until(condition):
 deadline=time.monotonic()+8;context=GLib.MainContext.default()
 while not condition() and time.monotonic()<deadline:
  while context.pending():context.iteration(False)
  time.sleep(.005)
 require(condition(),'fixture deadline')

def choose(local,src,dst,count):
 picker=Picker(src);local.pane.picker=picker;local.pane.picker_response(picker,Gtk.ResponseType.ACCEPT)
 until(lambda:not local.pane.pending and local.pane.catalog.catalog is not None)
 select=local.pane.catalog.view.get_selection();select.unselect_all()
 for i,row in enumerate(local.pane.catalog.catalog.entries):
  if (src/row.name).is_file():select.select_path(Gtk.TreePath.new_from_indices([i]))
 selected=local.pane.selected_regular_files();require(selected is not None and len(selected)==count,'actual selected count')
 picker=Picker(dst);local.picker=picker;local.queue_destination_chosen(picker,Gtk.ResponseType.ACCEPT,selected)
 dialog=local.queue_dialog;require(dialog is not None and len(dialog.rows)==count,'actual queue count')
 return dialog

def unchanged(src,expected):
 require({p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in src.iterdir()}==expected,'source mismatch')

def capture(dialog, path):
 loop=GLib.MainLoop();GLib.timeout_add(200,lambda:(loop.quit(),False)[1]);loop.run()
 surface=dialog.get_window();image=Gdk.pixbuf_get_from_window(surface,0,0,surface.get_width(),surface.get_height())
 require(image is not None,'actual window capture failed');image.savev(str(path),'png',[],[])
 print(path.name,image.get_width(),image.get_height())

def run_boundaries(base,limited):
 app=Desktop(worker_detector=lambda:None);require(app.register(),'register failed');app.activate();app.show_local_files();local=app.local_files_window
 require(app.worker is None,'unexpected Worker')
 try:
  src=base/'Документы';dst=base/'Копии';dst2=base/'Отмена';src.mkdir();dst.mkdir();dst2.mkdir()
  payloads={f'{i:02d}-Файл 😀 𐐀.txt':(b'' if i in (0,17) else bytes([i])*((i+1)*128)) for i in range(32)}
  for name,data in payloads.items():(src/name).write_bytes(data)
  original={n:hashlib.sha256(v).hexdigest() for n,v in payloads.items()}
  conflict=next(n for n in payloads if n.startswith('03-'));(dst/conflict).write_bytes(b'preserve existing');before=(dst/conflict).stat().st_ino
  dlg=choose(local,src,dst,32);require(len(list(dst.iterdir()))==1,'copy before confirmation');dlg.start.emit('clicked');until(lambda:dlg.job is None)
  require(sum(r.state is State.SAVED for r in dlg.rows)==31 and sum(r.state is State.EXISTS for r in dlg.rows)==1,'32 item outcomes');require(dlg.bar.get_fraction()==31/32 and 'Частично' in dlg.outcome.get_text(),'conflict not displayed as full success')
  require((dst/conflict).read_bytes()==b'preserve existing' and (dst/conflict).stat().st_ino==before,'conflict replaced')
  for row in dlg.rows:
   name=Path(os.fsdecode(row.source)).name
   if row.state is State.SAVED:require((dst/name).read_bytes()==payloads[name] and row.sha256==original[name],'saved bytes or hash')
  require(not list(dst.glob('.yrl-local-*')),'staging residue');unchanged(src,original);capture(dlg,base/'queue32-result.png');dlg.destroy();print('32_FILES_31_SAVED_1_CONFLICT_2_EMPTY_UNICODE_OK')
  dlg=choose(local,src,dst2,32);arrived,resume=threading.Event(),threading.Event()
  def controlled(items,cancel,notify):
   def hold(rows):
    notify(rows)
    if rows[1].state is State.VERIFY:
     arrived.set();require(resume.wait(5),'fixture barrier expired')
   return run_queue(items,cancel,hold)
  with patch('local_copy_queue_dialog.run',controlled):
   dlg.start.emit('clicked');until(arrived.is_set)
   try:require(app.close_window(),'close not deferred');require(dlg.cancel_event.is_set(),'close did not cancel')
   finally:dlg.cancel_event.set();resume.set();until(lambda:dlg.job is None)
  require([r.state for r in dlg.rows]==[State.SAVED,State.CANCELLED]+[State.SKIPPED]*30,'cancel queue states');require(dlg.bar.get_fraction()==1/32 and 'отменена' in dlg.outcome.get_text() and 'обработано: 2 / 32' in dlg.status.get_text() and 'не начато: 30' in dlg.status.get_text(),'cancel not displayed as full success');winner=Path(os.fsdecode(dlg.rows[0].destination));require(winner.is_file() and hashlib.sha256(winner.read_bytes()).hexdigest()==dlg.rows[0].sha256,'saved first missing');require(len(list(dst2.iterdir()))==1 and not list(dst2.glob('.yrl-local-*')),'cancel temporary residue');unchanged(src,original);capture(dlg,base/'queue32-cancel.png');dlg.destroy();print('32_FILES_CLOSE_CANCEL_1_SAVED_1_CANCELLED_30_SKIPPED_OK')
  if limited is not None:
   # The test caller supplies a dedicated, empty, small mounted store only. No
   # real volume is filled. Observe the actual OS errno from the local writer.
   require(limited.is_dir() and not list(limited.iterdir()),'limited store must start empty')
   fsinfo=os.statvfs(limited);require(0<fsinfo.f_bavail*fsinfo.f_frsize<=1024*1024,'storage not actually bounded to 1 MiB')
   large_src=base/'Недостаточно места';large_src.mkdir();large=large_src/'01-large.bin';small=large_src/'02-small.txt';large.write_bytes(b'Z'*(2*1024*1024));small.write_bytes(b'fixture small');large_hash=hashlib.sha256(large.read_bytes()).hexdigest();small_hash=hashlib.sha256(small.read_bytes()).hexdigest()
   dlg=choose(local,large_src,limited,2);errors=[];real_write=os.write
   def observed(fd,data):
    try:return real_write(fd,data)
    except OSError as exc:errors.append(exc.errno);raise
   with patch('local_copy.os.write',observed):dlg.start.emit('clicked');until(lambda:dlg.job is None)
   require(errno.ENOSPC in errors,'actual OS ENOSPC not observed');require([r.state for r in dlg.rows]==[State.NO_SPACE,State.SAVED],'space shortage outcomes');require('Недостаточно свободного места' in dlg.model[0][2] and 'нехватка места: 1' in dlg.status.get_text() and dlg.bar.get_fraction()==.5,'localized insufficient storage and honest saved fraction');require(not (limited/large.name).exists() and (limited/small.name).read_bytes()==small.read_bytes(),'space shortage publication');require(not list(limited.glob('.yrl-local-*')),'space shortage staging residue');require(hashlib.sha256(large.read_bytes()).hexdigest()==large_hash and hashlib.sha256(small.read_bytes()).hexdigest()==small_hash,'space shortage source mismatch');capture(dlg,base/'queue-space-result.png');dlg.destroy();print('ACTUAL_ENOSPC_SMALL_FILE_CONTINUES_NO_STAGE_SOURCE_INTACT')
  else:print("LIMITED_STORAGE_NOT_RUN")
  require(app.worker is None and not app.close_window(),'normal final close not available')
 finally:
  if app.window is not None:app.window.destroy()

if __name__=='__main__':
 require(len(sys.argv) in (2,3),'fixture requires a disposable base and optional bounded directory')
 run_boundaries(Path(sys.argv[1]),Path(sys.argv[2]) if len(sys.argv)==3 else None)
