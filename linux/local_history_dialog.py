"""Read and explicitly clear bounded local history; no connection action."""
from datetime import datetime
from gi.repository import Gtk
from local_profile_metadata import MetadataError
from local_ui_text import t


class LocalHistoryDialog(Gtk.Dialog):
    def __init__(self,parent,store):
        super().__init__(title=t('История подключений · YRL','Connection history · YRL'),transient_for=parent,modal=True,destroy_with_parent=True)
        self.set_default_size(520,360);self.get_style_context().add_class('yrl-main-surface')
        self.store=store;self.book=None
        page=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=8,margin=16)
        self.get_content_area().get_style_context().add_class('yrl-catalog-pane')
        self.get_content_area().pack_start(page,True,True,0)
        page.pack_start(Gtk.Label(label=t('Последние 32 локально принятых успешных входа. Это не квитанция сервера. Адреса и реквизиты входа в истории не сохраняются.',
                                       'Last 32 locally accepted successful sign-ins. Not a server receipt. No addresses or sign-in details are retained in history.'),xalign=0,wrap=True),False,False,0)
        self.rows=Gtk.ListStore(str,str);view=Gtk.TreeView(model=self.rows)
        view.append_column(Gtk.TreeViewColumn(t('Местное время','Local time'),Gtk.CellRendererText(),text=0))
        view.append_column(Gtk.TreeViewColumn(t('Метка профиля','Profile label'),Gtk.CellRendererText(),text=1))
        scroll=Gtk.ScrolledWindow();scroll.set_min_content_height(160);scroll.add(view);page.pack_start(scroll,True,True,0)
        self.status=Gtk.Label(xalign=0,wrap=True);page.pack_start(self.status,False,False,0)
        controls=Gtk.Box(spacing=8);page.pack_start(controls,False,False,0)
        self.clear_button=Gtk.Button.new_with_mnemonic(t('_Очистить историю','_Clear history'));self.clear_button.connect('clicked',self._clear);controls.pack_start(self.clear_button,False,False,0)
        close=Gtk.Button.new_with_mnemonic(t('_Закрыть','_Close'));close.connect('clicked',lambda *_:self.destroy());controls.pack_end(close,False,False,0)
        try:self.book=self.store.load()
        except MetadataError:self.status.set_text(t('История недоступна.','History unavailable.'))
        self._refresh()

    def _refresh(self):
        self.rows.clear()
        if self.book is not None:
            for item in reversed(self.book.history):
                try:stamp=datetime.fromtimestamp(item.time/1000).strftime('%Y-%m-%d %H:%M:%S')
                except (ValueError,OverflowError,OSError):stamp=t('Дата недоступна','Date unavailable')
                self.rows.append((stamp,self.book.history_name(item) or t('Ручной вход или удалённый профиль','Manual or removed profile')))
            if not self.book.history:self.status.set_text(t('История пуста.','History is empty.'))
        self.clear_button.set_sensitive(self.book is not None and bool(self.book.history))

    def _clear(self,*_):
        if self.book is None or not self.book.history:return
        prompt=Gtk.MessageDialog(transient_for=self,modal=True,message_type=Gtk.MessageType.QUESTION,buttons=Gtk.ButtonsType.YES_NO,
                                 text=t('Очистить историю? Сохранённые профили останутся.','Clear history? Saved profiles will be retained.'))
        response=prompt.run();prompt.destroy()
        if response!=Gtk.ResponseType.YES:return
        try:
            updated=self.book.with_history(());confirmed=self.store.save(updated,expected=self.book)
        except MetadataError:
            self.status.set_text(t('Не удалось подтвердить очистку. Откройте историю заново.','Clear not confirmed. Reopen history.'));return
        self.book=updated;self._refresh()
        if not confirmed:self.status.set_text(t('Очистка опубликована, долговечность не подтверждена.','Clear published; durability unconfirmed.'))
