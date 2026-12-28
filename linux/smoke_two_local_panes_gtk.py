"""Actual local split layout only; both directories are artificial fixtures."""
import os,time,tempfile
from pathlib import Path
import gi
gi.require_version('Gtk','3.0');gi.require_version('Gdk','3.0')
from gi.repository import Gtk,Gdk,GLib
from yrl_desktop import Desktop
from local_ui_text import t

def require(value,message):
    if not value:raise AssertionError(message)
    print('PASS',message)
def pump():
    ctx=GLib.MainContext.default()
    for _ in range(10):
        while ctx.pending():ctx.iteration(False)
        time.sleep(.015)
def until(predicate):
    deadline=time.monotonic()+5
    while not predicate() and time.monotonic()<deadline:pump()
    require(predicate(),'local catalog read completed')
class Picker:
    def __init__(self,path):self.path=path
    def get_filename(self):return str(self.path)
    def destroy(self):pass

def run():
    app=Desktop(worker_detector=lambda:None);require(app.register(),'register local main');app.activate();app.show_local_files();local=app.local_files_window
    try:
        require(local.pane.catalog.catalog is None and local.destination_pane.catalog.catalog is None,'no implicit local directory read')
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);src=root/'source';dst=root/'destination';src.mkdir();dst.mkdir();(src/'Яна 😀.txt').write_bytes(b'artificial');(dst/'old.txt').write_bytes(b'old')
            for pane,path in ((local.pane,src),(local.destination_pane,dst)):
                picker=Picker(path);pane.picker=picker;pane.picker_response(picker,Gtk.ResponseType.ACCEPT);until(lambda:pane.catalog.catalog is not None)
            require(local.pane.catalog.path.get_tooltip_text()==str(src) and local.destination_pane.catalog.path.get_tooltip_text()==str(dst),'both full paths available')
            require(local.notice.get_text()==t('Только локальные операции. Сетевая передача недоступна.','Local operations only. Network transfer unavailable.'),'truthful local boundary')
            def capture(name):
                surface=local.get_window();frame=surface.get_frame_extents();screen=Gdk.get_default_root_window();x=max(0,frame.x);y=max(0,frame.y);ww=min(screen.get_width()-x,frame.width);hh=min(screen.get_height()-y,frame.height)
                require(ww==frame.width and hh==frame.height,'window frame entirely visible')
                image=Gdk.pixbuf_get_from_window(screen,x,y,ww,hh);require(image is not None,'native frame captured')
                image.savev(str(Path(os.environ['YRL_TWO_PANE_OUTPUT'])/(name+'.png')),'png',[],[])
            def visible_controls(pane):
                require(pane.get_mapped() and pane.choose.get_mapped() and pane.catalog.view.get_mapped(),'actual local pane and controls mapped')
                allocation=pane.get_allocation();width=pane.get_preferred_width()[0]
                require(allocation.width>=width-1,'pane minimum allocation not clipped')
                coords=pane.translate_coordinates(local,0,0);print('PANE_GEOMETRY',local.layout_mode,coords,allocation.width,local.get_allocated_width(),local.split.get_position(),local.split.get_allocated_width(),pane.get_preferred_width())
                require(coords is not None and coords[0]>=0 and coords[0]+allocation.width<=local.get_allocated_width()+1,'pane actual horizontal bounds inside window')
                for widget in (pane.choose,pane.clear_selection,pane.catalog.reload):
                    xy=widget.translate_coordinates(local,0,0);require(xy is not None and xy[0]>=0 and xy[0]+widget.get_allocated_width()<=local.get_allocated_width()+1,'native pane control fully inside window')
            for w,h,name in ((960,700,'default'),(760,560,'compact'),(1200,760,'expanded')):
                local.resize(w,h);pump();pump()
                if local.layout_mode=='wide':
                    visible_controls(local.pane);visible_controls(local.destination_pane);capture(name)
                else:
                    require(local.tab_switcher.get_mapped(),'narrow layout uses visible source/destination tabs')
                    local.tabs.set_visible_child_name('source');pump();visible_controls(local.pane);capture(name+'-source')
                    local.tabs.set_visible_child_name('destination');pump();visible_controls(local.destination_pane);capture(name+'-destination')
                require(app.worker is None,'no Worker or connection')
                require(local.pane.catalog.catalog.raw_path==os.fsencode(src) and local.destination_pane.catalog.catalog.raw_path==os.fsencode(dst),'same explicit directory snapshots after layout change')
            require((src/'Яна 😀.txt').read_bytes()==b'artificial' and (dst/'old.txt').read_bytes()==b'old','synthetic files unchanged by browse')
    finally:app.window.destroy()
if __name__=='__main__':run()
