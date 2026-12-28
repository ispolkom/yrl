"""Two fresh native GTK processes, isolated preferences and no Worker."""
import os
from pathlib import Path
import runpy
import sys
import time
from unittest.mock import patch
import gi
gi.require_version('Gtk','3.0');gi.require_version('Gdk','3.0')
from gi.repository import Gtk,Gdk,GLib


def require(value,message):
    if not value: raise RuntimeError(message)


def capture(window,name):
    ctx=GLib.MainContext.default()
    for _ in range(10):
        while ctx.pending():ctx.iteration(False)
        time.sleep(.01)
    surface=window.get_window();w,h=surface.get_width(),surface.get_height()
    image=Gdk.pixbuf_get_from_window(surface,0,0,w,h);require(image is not None,'actual GTK image')
    image.savev(str(Path(os.environ['YRL_PREFS_FIXTURE_OUTPUT'])/(name+'.png')),'png',[],[])
    print('CAPTURE',name,w,h)


def save_phase(target_language,target_theme):
    from local_preferences import PreferenceStore,Preferences
    from local_ui_text import t,english,presentation_css
    from yrl_desktop import Desktop
    store=PreferenceStore.default();require(store.load()==Preferences(),'fresh preferences defaults')
    app=Desktop(worker_detector=lambda:None,preference_store=store);require(app.register(),'register');app.activate()
    initial=english(),presentation_css(b'#0D1117')
    capture(app.window,'main-before')
    app.settings_button.emit('clicked');dialog=app.preferences_dialog;require(dialog is not None,'main settings entry')
    require(dialog.language.get_active_id()=='system' and dialog.theme.get_active_id()=='default','defaults shown')
    dialog.language.set_active_id(target_language);dialog.theme.set_active_id(target_theme);dialog.save_button.emit('clicked')
    require(store.load()==Preferences(target_language,target_theme),'persisted choices')
    require((english(),presentation_css(b'#0D1117'))==initial,'active UI unchanged until restart')
    require(t('Сохранено','Saved') in dialog.status.get_text(),'localized confirmation')
    require(app.worker is None,'no worker');capture(dialog,'settings-saved')
    dialog.destroy();app.settings_button.emit('clicked');dialog=app.preferences_dialog
    require(dialog.language.get_active_id()==target_language and dialog.theme.get_active_id()==target_theme,'reopen pending choices')
    dialog.destroy();app.window.destroy();print('PREFERENCES_SAVE_PASS')


def restart_phase(target_language,target_theme):
    # Invoke exactly the production entry in a new interpreter. Replace only
    # the application event-loop boundary and worker detector for local proof.
    import desktop_worker
    original=Path(__file__).with_name('yrl_desktop.py')
    def run(app,argv):
        from local_preferences import Preferences
        from local_ui_text import english,presentation_css,t
        from download_pane import UNKNOWN
        from local_copy_queue_dialog import _LABELS
        from local_copy_queue import State
        require(app.register(),'register after restart');app.activate();en=target_language=='en'
        require(app.saved_preferences==Preferences(target_language,target_theme),'startup reads preferences')
        require(english()==en,'saved language applied before imports')
        require(presentation_css(b'#0D1117')==(b'#F5F7FA' if target_theme=='light' else b'#0D1117'),'saved theme applied')
        require(('unknown' if en else 'неизвестен') in UNKNOWN,'existing imported download label obeys preference')
        require(_LABELS[State.SAVED]==('Saved' if en else 'Сохранено'),'existing imported queue label obeys preference')
        require(app.settings_button.get_label()==('_Settings' if en else '_Настройки'),'main localized settings')
        capture(app.window,'main-restarted');app.settings_button.emit('clicked');dialog=app.preferences_dialog
        require(dialog.language.get_active_id()==target_language and dialog.theme.get_active_id()==target_theme,'persisted selections visible')
        require(app.worker is None,'worker unavailable remains inactive')
        capture(dialog,'settings-restarted');dialog.destroy();app.window.destroy();print('PREFERENCES_RESTART_PASS');return 0
    with patch.object(desktop_worker,'managed_worker',lambda:None),patch.object(Gtk.Application,'run',run):
        try:runpy.run_path(str(original),run_name='__main__')
        except SystemExit as error:require(error.code==0,'actual entry status')


if __name__=='__main__':
    phase,language,theme=sys.argv[1:]
    if phase=='save':save_phase(language,theme)
    else:restart_phase(language,theme)
