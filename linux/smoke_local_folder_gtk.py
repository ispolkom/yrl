"""Existing local GTK pane, explicit synthetic folder creation; no Worker."""
import os,time,threading
from unittest.mock import patch
from pathlib import Path
from tempfile import TemporaryDirectory
if os.environ.get("YRL_SYNTHETIC_XVFB")!="1":
    raise SystemExit("isolated synthetic Xvfb only")
import gi
gi.require_version("Gtk","3.0")
gi.require_version("Gdk","3.0")
from gi.repository import Gtk,GLib,Gdk
from yrl_desktop import Desktop
from local_preferences import PreferenceStore
from local_profile_metadata import ProfileStore
from local_ui_text import t
from local_folder import create_local_folder

def require(value, message):
    if not value: raise RuntimeError(message)

def until(f):
    end=time.monotonic()+8;ctx=GLib.MainContext.default()
    while not f() and time.monotonic()<end:
        while ctx.pending():ctx.iteration(False)
        time.sleep(.005)
    require(f(),"fixture timeout")

def capture(w, name):
    out=os.environ.get("YRL_METADATA_OUTPUT")
    if not out:return
    loop=GLib.MainLoop();GLib.timeout_add(200,lambda:(loop.quit(),False)[1]);loop.run()
    surf=w.get_window();image=Gdk.pixbuf_get_from_window(surf,0,0,surf.get_width(),surf.get_height())
    require(image is not None,"capture failed");image.savev(str(Path(out)/name),"png",[],[])

def collect(w):
    yield w
    if isinstance(w,Gtk.Container):
        for child in w.get_children():yield from collect(child)

class Picker:
    def __init__(self,path):self.path=path
    def get_filename(self):return str(self.path)
    def destroy(self):pass

with TemporaryDirectory() as work:
    base=Path(work);parent=base/"Лаборатория";parent.mkdir();existing=parent/"Существующий.txt";existing.write_bytes(b"synthetic")
    app=Desktop(worker_detector=lambda:None,preference_store=PreferenceStore(base/"prefs.json"),metadata_store=ProfileStore(base/"labels.json"))
    require(app.register(),"register");app.activate();app.show_local_files()
    w=app.local_files_window;pane=w.destination_pane
    try:
        require(app.worker is None,"Worker unexpectedly present")
        require(not pane._local_action("new_folder"),"creation offered without selected folder")
        picker=Picker(parent);pane.picker=picker;pane.picker_response(picker,Gtk.ResponseType.ACCEPT)
        until(lambda:not pane.pending and pane.catalog.catalog is not None)
        if w.layout_mode=="compact":w.tabs.set_visible_child_name("destination")
        until(lambda:pane.get_mapped())
        def invoke(name,response,invalid=False,label=None,wait=True):
            error=[]
            def respond():
                try:
                    d=pane.folder_dialog;require(d is not None,"dialog unavailable")
                    entries=[x for x in collect(d) if isinstance(x,Gtk.Entry)]
                    edit=next(x for x in entries if x.get_editable())
                    path=next(x for x in entries if not x.get_editable())
                    require(path.get_text()==str(parent),"wrong displayed parent")
                    edit.set_text(name)
                    require(d.get_widget_for_response(Gtk.ResponseType.OK).get_sensitive()!=invalid,"incorrect validation")
                    require(not (parent/"Новая 😀").exists() if label=="confirm.png" else True,"created before confirmation")
                    if label:capture(d,label)
                    d.response(response)
                except BaseException as e:
                    error.append(e);pane.folder_dialog.response(Gtk.ResponseType.CANCEL)
                return False
            GLib.idle_add(respond)
            menu=pane._local_menu()
            item=next(i for i in menu.get_children() if i.get_label()==t("Новая локальная папка (Ctrl+Shift+N)","New local folder (Ctrl+Shift+N)"))
            require(item.get_sensitive(),"context action disabled")
            item.activate();menu.destroy()
            if error:raise error[0]
            if wait:until(lambda:not pane.pending)
        invoke("x/y",Gtk.ResponseType.CANCEL,invalid=True)
        invoke("cancelled",Gtk.ResponseType.CANCEL)
        require(not (parent/"cancelled").exists() and list(parent.iterdir())==[existing],"cancel created folder")
        invoke("Новая 😀",Gtk.ResponseType.OK,label="confirm.png")
        require((parent/"Новая 😀").is_dir(),"missing created folder")
        require(any(row.name=="Новая 😀" for row in pane.catalog.catalog.entries),"destination not refreshed")
        require(pane.note.get_text().startswith(t("Папка создана.","Folder created.")),"success not shown")
        capture(w,"created.png")
        invoke("Существующий.txt",Gtk.ResponseType.OK)
        require(existing.read_bytes()==b"synthetic" and t("Ничего не заменено.","Nothing replaced.") in pane.note.get_text(),"existing file replaced or false result")
        capture(w,"conflict.png")
        entered,release=threading.Event(),threading.Event()
        def hold(snapshot,name):
            entered.set()
            require(release.wait(5),"fixture barrier expired")
            return create_local_folder(snapshot,name)
        with patch("local_catalog_pane.create_local_folder",hold):
            invoke("After close request",Gtk.ResponseType.OK,wait=False)
            try:
                until(entered.is_set)
                require(w.defer_close_for_local_copy() and pane.folder_creating,"close not deferred during creation")
                require(not (parent/"After close request").exists(),"creation before barrier")
            finally:
                release.set();until(lambda:not pane.pending)
        require((parent/"After close request").is_dir() and not pane.folder_creating,"missing completion after close request")
        require(app.worker is None,"Worker unexpectedly present")
        print("LOCAL_FOLDER_GTK_PASS=confirm,cancel,invalid,unicode,refresh,conflict,close_deferred,no_worker")
    finally:
        w.destroy();app.window.destroy()
