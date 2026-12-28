"""Actual main GTK history UI with simulated local acceptance callbacks only."""
import json
import os
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import unittest
import gi
gi.require_version('Gtk','3.0')
from gi.repository import Gtk,GLib,Gdk
from local_profile_metadata import ProfileStore, Entry, Book, RouteDraft, MetadataError
from yrl_desktop import Desktop
from session_state import Phase


class HistorySmoke(unittest.TestCase):
    def test_existing_main_history_acceptance_callback_and_clear(self):
        with TemporaryDirectory() as tmp:
            store=ProfileStore(Path(tmp)/'yrl'/'profile-metadata.json')
            route=RouteDraft('node.example',2222,None,None);entry=Entry('0'*32,'Лаборатория',True,route);book=Book((entry,));store.save(book)
            app=Desktop(worker_detector=lambda:None,metadata_store=store);self.assertTrue(app.register());app.activate()
            try:
                self.assertTrue(app.apply_saved_profile_draft(route,entry.id))
                attempt=app.session.begin();app.history_attempt=(attempt,app.applied_profile)
                app.session_authenticated(attempt);app.session_authenticated(attempt)
                accepted=store.load();self.assertEqual(len(accepted.history),1);self.assertEqual(accepted.history[0].profile_id,entry.id)
                self.assertIs(app.session.phase,Phase.CONNECTED);self.assertIsNone(app.worker);app.session.stopped(attempt)
                attempt=app.session.begin();app.history_attempt=(attempt,None);app.session.request_stop();app.session_authenticated(attempt)
                self.assertEqual(store.load(),accepted);app.session.stopped(attempt)
                attempt=app.session.begin();app.history_attempt=(attempt,None)
                with patch.object(store,'save',side_effect=MetadataError('synthetic refusal')):
                    app.session_authenticated(attempt)
                self.assertIs(app.session.phase,Phase.CONNECTED);self.assertEqual(store.load(),accepted)
                self.assertTrue('History not confirmed.' in app.session_result.get_text() or 'История не подтверждена.' in app.session_result.get_text());app.session.stopped(attempt)
                obj=json.loads(store.path.read_bytes());self.assertEqual(set(obj['history'][0]),{'profile_id','time'})
                self.assertNotIn('node.example',json.dumps(obj['history']))
                app.history_button.emit('clicked');dlg=app.history_dialog
                self.assertEqual(len(dlg.rows),1);self.assertEqual(dlg.rows[0][1],'Лаборатория');self.assertTrue(dlg.clear_button.get_sensitive())
                output=os.environ.get('YRL_HISTORY_OUTPUT')
                if output:
                    deadline=time.monotonic()+.35
                    while time.monotonic()<deadline:
                        while Gtk.events_pending():Gtk.main_iteration_do(False)
                        Gdk.Display.get_default().sync();time.sleep(.01)
                    surface=dlg.get_window();image=Gdk.pixbuf_get_from_window(surface,0,0,surface.get_width(),surface.get_height());self.assertIsNotNone(image);image.savev(str(Path(output)/'history.png'),'png',[],[])
                def respond(value):
                    prompts=[w for w in Gtk.Window.list_toplevels() if isinstance(w,Gtk.MessageDialog) and w.get_transient_for() is dlg]
                    self.assertEqual(len(prompts),1);prompts[0].response(value);return False
                GLib.idle_add(respond,Gtk.ResponseType.NO);dlg.clear_button.emit('clicked');self.assertEqual(store.load(),accepted)
                GLib.idle_add(respond,Gtk.ResponseType.YES);dlg.clear_button.emit('clicked');self.assertEqual(store.load(),book)
                self.assertFalse(dlg.clear_button.get_sensitive());self.assertEqual(len(dlg.rows),0);dlg.destroy()
                self.assertIsNone(app.worker);self.assertIs(app.session.phase,Phase.IDLE)
            finally:app.window.destroy()

if __name__=='__main__':unittest.main()
