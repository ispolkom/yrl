"""Offline actual GTK presentation; no Worker connection or command execution."""
import unittest
from local_ui_text import english
from yrl_desktop import Desktop
from session_state import Phase
from download_frames import DownloadResult
from download_pane import _MESSAGES, UNKNOWN

class ShellLanguageGtk(unittest.TestCase):
    def test_existing_labels_and_inactive_download(self):
        app=Desktop(worker_detector=lambda:object()) # only availability for widget construction
        self.assertTrue(app.register()); app.activate();self.addCleanup(app.window.destroy)
        en=english();values={'sign_in':('_Sign in','_Войти'),'catalog_mode':('Sign in for _files preview','Вход для просмотра _файлов'),'terminal_mode':('Sign in for _terminal preview','Вход для предварительного просмотра _терминала'),'enable_download':('Allow download in Files mode','Разрешить скачивание в режиме «Файлы»'),'terminal_open':('_Open remote terminal','_Открыть терминал'),'catalog_stop':('Disconnect','Отключиться'),'upload_unavailable':('Send','Отправить')}
        for name,(english_text,russian_text) in values.items():self.assertEqual(getattr(app,name).get_label(),english_text if en else russian_text,name)
        self.assertFalse(app.upload_unavailable.get_sensitive());self.assertIsNone(app.worker);self.assertIs(app.session.phase,Phase.IDLE)
        self.assertIn('not confirmed' if en else 'не подтверждено',app.upload_notice.get_text())
        pane=app.download_pane
        self.assertEqual(pane.download.get_label(),'Download…' if en else 'Скачать…')
        self.assertEqual(pane.cancel.get_label(),'Cancel' if en else 'Отменить')
        self.assertFalse(pane.download.get_sensitive());self.assertFalse(pane.cancel.get_sensitive())
        self.assertEqual(pane.progress.get_text(),'No active downloads' if en else 'Нет активных скачиваний')
        self.assertEqual(_MESSAGES[DownloadResult.CANCELLED],'Download cancelled; new file not saved.' if en else 'Скачивание отменено, новый файл не сохранён.')
        self.assertIn('unknown' if en else 'неизвестен',UNKNOWN)

if __name__=='__main__':unittest.main()
