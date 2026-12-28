"""Real GTK local labels UI; no Worker, no host profile and no connection."""
import os
import time
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import gi
gi.require_version('Gtk','3.0')
from gi.repository import Gtk,GLib,Gdk
from local_profile_metadata import ProfileStore
from yrl_desktop import Desktop

class MetadataSmoke(unittest.TestCase):
    def test_existing_main_local_labels(self):
        with TemporaryDirectory() as tmp:
            store=ProfileStore(Path(tmp)/'yrl'/'profile-metadata.json')
            app=Desktop(worker_detector=lambda:None,metadata_store=store);self.assertTrue(app.register());app.activate()
            try:
                self.assertIsNone(app.worker);self.assertFalse(store.path.exists())
                app.metadata_button.emit('clicked');dlg=app.metadata_dialog;self.assertIsNotNone(dlg)
                dlg.name.set_text('Лаборатория');dlg.favorite.set_active(True);dlg.save_button.emit('clicked')
                self.assertEqual(len(store.load().favorites()),1);self.assertEqual(store.load().entries[0].name,'Лаборатория')
                dlg.new_button.emit('clicked');dlg.name.set_text('Desktop');dlg.save_button.emit('clicked')
                self.assertEqual(len(store.load().entries),2);self.assertEqual(dlg.rows[0][1],'Лаборатория')
                dlg.selection.select_path(Gtk.TreePath.new_from_indices([0]));dlg.name.set_text('Лаборатория 2');dlg.save_button.emit('clicked')
                self.assertEqual(store.load().favorites()[0].name,'Лаборатория 2')
                # Deselecting an existing label must not turn its stale editor into a new label.
                dlg.selection.unselect_all();self.assertIsNone(dlg.selected_id)
                self.assertFalse(dlg.save_button.get_sensitive());self.assertEqual(dlg.name.get_text(),'')
                dlg.save_button.emit('clicked');self.assertEqual(len(store.load().entries),2)
                dlg.selection.select_path(Gtk.TreePath.new_from_indices([0]))
                # Filtering is a view operation, not a save or a selection-to-new transition.
                selected=dlg.selected_id;original=store.path.read_bytes();dlg.name.set_text('Несохранённая метка')
                dlg.search.set_text('desktop');self.assertEqual(len(dlg.rows),1)
                self.assertEqual(dlg.selected_id,selected);self.assertEqual(dlg.name.get_text(),'Несохранённая метка')
                self.assertFalse(dlg.save_button.get_sensitive());self.assertTrue(dlg.hidden_edit);self.assertEqual(dlg.status.get_text(),'');dlg.save_button.emit('clicked');self.assertEqual(store.path.read_bytes(),original)
                dlg.search.set_text('');self.assertEqual(len(dlg.rows),2);self.assertEqual(dlg.selected_id,selected)
                self.assertEqual(dlg.name.get_text(),'Несохранённая метка');self.assertTrue(dlg.save_button.get_sensitive());self.assertFalse(dlg.hidden_edit)
                dlg.name.set_text('Лаборатория 2');dlg.favorites_only.set_active(True);self.assertEqual(len(dlg.rows),1)
                self.assertEqual(dlg.selected_id,selected);self.assertEqual(store.path.read_bytes(),original)
                dlg.favorites_only.set_active(False);self.assertEqual(len(dlg.rows),2)
                self.assertEqual(dlg.selected_id,store.load().favorites()[0].id);self.assertTrue(dlg.favorite.get_active());self.assertTrue(dlg.remove_button.get_sensitive())
                self.assertTrue(dlg.get_content_area().get_style_context().has_class('yrl-catalog-pane'))
                self.assertTrue(dlg.favorite.get_label().startswith('★'));self.assertIn(dlg.rows[0][3],('Да','Yes'))
                self.assertTrue(all(not f.get_text() for f in app.profile_fields));self.assertIsNone(app.worker)
                output=os.environ.get('YRL_METADATA_OUTPUT')
                if output:
                    while Gtk.events_pending():Gtk.main_iteration_do(False)
                    self.assertEqual(dlg.selected_id,store.load().favorites()[0].id);self.assertTrue(dlg.favorite.get_active());self.assertTrue(dlg.remove_button.get_sensitive())
                    surface=dlg.get_window();image=Gdk.pixbuf_get_from_window(surface,0,0,surface.get_width(),surface.get_height());self.assertIsNotNone(image);image.savev(str(Path(output)/'profile-labels.png'),'png',[],[])
                dlg.destroy();app.metadata_button.emit('clicked');dlg=app.metadata_dialog
                self.assertEqual(len(dlg.rows),2);self.assertEqual(dlg.rows[0][1],'Лаборатория 2')
                dlg.selection.select_path(Gtk.TreePath.new_from_indices([1]));self.assertTrue(dlg.remove_button.is_sensitive())
                def respond(value):
                    prompts=[w for w in Gtk.Window.list_toplevels() if isinstance(w,Gtk.MessageDialog) and w.get_transient_for() is dlg]
                    self.assertEqual(len(prompts),1);prompts[0].response(value);return False
                GLib.idle_add(respond,Gtk.ResponseType.NO);dlg.remove_button.emit('clicked');self.assertEqual(len(store.load().entries),2)
                GLib.idle_add(respond,Gtk.ResponseType.YES);dlg.remove_button.emit('clicked');self.assertEqual(len(store.load().entries),1)
                self.assertEqual(store.load().favorites()[0].name,'Лаборатория 2');dlg.destroy()
            finally:app.window.destroy()

    def test_existing_main_saved_address_draft_never_connects(self):
        from local_profile_metadata import RouteDraft
        from session_state import Phase
        with TemporaryDirectory() as tmp:
            store=ProfileStore(Path(tmp)/'yrl'/'profile-metadata.json')
            app=Desktop(worker_detector=lambda:object(),metadata_store=store)
            self.assertTrue(app.register());app.activate()
            try:
                self.assertIsNone(app.worker)
                original=('old.example','12','','','01'*32,'02'*32)
                for field,value in zip(app.profile_fields,original):field.set_text(value)
                for field,value in ((app.identity,'synthetic-path'),(app.account,'synthetic-account'),(app.password,'synthetic-password')):field.set_text(value)
                app.metadata_button.emit('clicked');dlg=app.metadata_dialog
                dlg.name.set_text('Лаборатория');dlg.favorite.set_active(True);dlg.route_expander.set_expanded(True);dlg.route_enabled.set_active(True)
                for field,value in zip(dlg.route_fields,('new.example','2222','','9')):field.set_text(value)
                dlg.save_button.emit('clicked');entry=store.load().entries[0]
                self.assertEqual(entry.route,RouteDraft('new.example',2222,None,9));self.assertTrue(entry.favorite)
                self.assertNotIn(b'synthetic-password',store.path.read_bytes());self.assertNotIn(b'synthetic-account',store.path.read_bytes());self.assertNotIn(b'01'*32,store.path.read_bytes())
                self.assertEqual(tuple(f.get_text() for f in app.profile_fields),original)
                self.assertTrue(dlg.apply_button.get_sensitive())
                def capture(window,name):
                    output=os.environ.get('YRL_PROFILE_DRAFT_OUTPUT')
                    if output:
                        # Allow the compositor to finish unmapping modal windows.
                        deadline=time.monotonic()+.35
                        while time.monotonic()<deadline:
                            while Gtk.events_pending():Gtk.main_iteration_do(False)
                            Gdk.Display.get_default().sync();time.sleep(.01)
                        self.assertTrue(window.get_mapped())
                        surface=window.get_window();image=Gdk.pixbuf_get_from_window(surface,0,0,surface.get_width(),surface.get_height())
                        self.assertIsNotNone(image);image.savev(str(Path(output)/name),'png',[],[])
                capture(dlg,'saved-address.png')
                def respond(value):
                    prompts=[w for w in Gtk.Window.list_toplevels() if isinstance(w,Gtk.MessageDialog) and w.get_transient_for() is dlg]
                    self.assertEqual(len(prompts),1);prompts[0].response(value);return False
                GLib.idle_add(respond,Gtk.ResponseType.NO);dlg.apply_button.emit('clicked')
                self.assertEqual(tuple(f.get_text() for f in app.profile_fields),original);self.assertEqual(app.password.get_text(),'synthetic-password')
                # Simulated busy state is only local session model; no Worker started.
                attempt=app.session.begin();self.assertIsNotNone(attempt);self.assertFalse(app.apply_saved_profile_draft(entry.route));self.assertEqual(tuple(f.get_text() for f in app.profile_fields),original)
                self.assertTrue(app.session.stopped(attempt))
                GLib.idle_add(respond,Gtk.ResponseType.YES);dlg.apply_button.emit('clicked')
                self.assertEqual(tuple(f.get_text() for f in app.profile_fields),('new.example','2222','','9','',''))
                self.assertTrue(all(not f.get_text() for f in (app.identity,app.account,app.password)))
                self.assertIs(app.session.phase,Phase.IDLE);self.assertIsNone(app.worker);self.assertIsNone(app.metadata_dialog)
                capture(app.window,'address-applied.png')
                app.metadata_button.emit('clicked');dlg=app.metadata_dialog;dlg.selection.select_path(Gtk.TreePath.new_from_indices([0]))
                self.assertEqual(tuple(f.get_text() for f in dlg.route_fields),entry.route.fields())
                self.assertTrue(dlg.route_enabled.get_active());self.assertTrue(dlg.apply_button.get_sensitive())
                dlg.name.set_text('Лаборатория 2');dlg.save_button.emit('clicked');self.assertEqual(store.load().entries[0].route,entry.route)
                # Another app-local producer changes an existing draft while the
                # owner's confirmation is open. Do not apply the obsolete address.
                from local_profile_metadata import Entry, Book
                current=store.load();saved=current.entries[0]
                def changed_before_confirmation():
                    replacement=Entry(saved.id,saved.name,saved.favorite,RouteDraft('other.example',2223,None,None))
                    self.assertTrue(store.save(Book((replacement,)),expected=current))
                    return respond(Gtk.ResponseType.YES)
                GLib.idle_add(changed_before_confirmation);dlg.apply_button.emit('clicked')
                self.assertIs(app.metadata_dialog,dlg)
                self.assertEqual(tuple(f.get_text() for f in app.profile_fields),('new.example','2222','','9','',''))
                self.assertEqual(store.load().entries[0].route.host,'other.example')
                self.assertIs(app.session.phase,Phase.IDLE);self.assertIsNone(app.worker)
                dlg.destroy()
            finally:app.window.destroy()

if __name__=='__main__':
    if not os.environ.get('YRL_SYNTHETIC_XVFB'):raise SystemExit('Run only under isolated fixture')
    unittest.main()
