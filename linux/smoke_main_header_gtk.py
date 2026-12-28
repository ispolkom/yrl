"""Native offline GTK main layout. Never starts the session Worker."""
import os
from pathlib import Path
import time
import gi
gi.require_version("Gtk","3.0")
gi.require_version("Gdk","3.0")
from gi.repository import Gtk,Gdk,GLib
from yrl_desktop import Desktop,NAME

def require(cond,label):
    if not cond: raise AssertionError(label)
    print("PASS",label)

def pump():
    ctx=GLib.MainContext.default()
    for _ in range(10):
        while ctx.pending():ctx.iteration(False)
        time.sleep(.015)

def descendants(w):
    yield w
    if isinstance(w,Gtk.Container):
        children=[]
        w.forall(lambda child,*_:children.append(child))
        for child in children:yield from descendants(child)

def capture(app,name):
    pump()
    surface=app.window.get_window()
    bounds=surface.get_frame_extents()
    root=Gdk.get_default_root_window()
    x=max(0,bounds.x);y=max(0,bounds.y)
    w=min(root.get_width()-x,bounds.width);h=min(root.get_height()-y,bounds.height)
    require(w>0 and h>0,"visible frame bounds")
    image=Gdk.pixbuf_get_from_window(root,x,y,w,h)
    require(image is not None,"native frame captured")
    image.savev(str(Path(os.environ["YRL_HEADER_OUTPUT"])/(name+".png")),"png",[],[])
    print("CAPTURE",name,w,h)

def run():
    app=Desktop(worker_detector=lambda:None)
    require(app.register(),"registered native app");app.activate()
    app.window.resize(640,600);pump()
    require(app.worker is None and not hasattr(app,"sign_in"),"no session helper or remote login")
    labels=[w for w in descendants(app.main_header) if isinstance(w,Gtk.Label) and w.get_text()==NAME]
    require(len(labels)==1,"actual header brand label")
    label=labels[0];layout=label.get_layout()
    require(not layout.is_ellipsized(),"native brand not ellipsized")
    require(label.get_allocated_width()>=layout.get_pixel_size()[0],"native brand fits allocation")
    require(not app.profile_advanced.get_expanded(),"advanced collapsed initially")
    require(not app.profile_fields[1].get_mapped(),"technical fields hidden on startup")
    require(app.settings_button.get_mapped() and app.layout_button.get_mapped(),"existing local actions available")
    capture(app,"collapsed")
    app.profile_check.emit("clicked");pump()
    require(app.profile_advanced.get_expanded() and app.profile_fields[1].get_mapped(),"validation opens technical details")
    require(app.worker is None,"validation does not connect")
    capture(app,"expanded")
    app.window.destroy();pump()

if __name__=="__main__":run()
