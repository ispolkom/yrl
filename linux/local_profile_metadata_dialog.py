"""Saved local labels and optional address drafts; applying never connects."""
import secrets
from gi.repository import Gtk
from local_profile_metadata import Book, Entry, MetadataError, RouteDraft
from local_ui_text import t


class LocalProfileMetadataDialog(Gtk.Dialog):
    def __init__(self,parent,store,on_apply=None):
        super().__init__(title=t('Сохранённые профили · YRL','Saved profiles · YRL'),transient_for=parent,modal=True,destroy_with_parent=True)
        self.set_default_size(560,420);self.get_style_context().add_class('yrl-main-surface')
        self.store=store;self.on_apply=on_apply;self.book=None;self.selected_id=None;self.new_mode=False;self.filtering=False;self.hidden_edit=False
        page=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=8,margin=16)
        self.get_content_area().get_style_context().add_class('yrl-catalog-pane')
        self.get_content_area().pack_start(page,True,True,0)
        note=Gtk.Label(label=t('Названия, избранное и необязательные адрес с портами. Ключи и учётные данные не сохраняются. Применение профиля не подключает к серверу.',
                               'Names, favorites and optional address and ports. No keys or credentials are stored. Applying a profile does not connect.'),xalign=0,wrap=True)
        page.pack_start(note,False,False,0)
        filter_row=Gtk.Box(spacing=8);page.pack_start(filter_row,False,False,0)
        self.search=Gtk.SearchEntry(placeholder_text=t('Поиск по названию','Search names'))
        self.search.get_accessible().set_name(t('Поиск по локальным меткам','Search local labels'));filter_row.pack_start(self.search,True,True,0)
        self.favorites_only=Gtk.CheckButton.new_with_label(t('Только избранное','Favorites only'));filter_row.pack_start(self.favorites_only,False,False,0)
        self.filter_status=Gtk.Label(xalign=0,wrap=True);page.pack_start(self.filter_status,False,False,0)
        self.rows=Gtk.ListStore(str,str,bool,str)
        self.table=Gtk.TreeView(model=self.rows);self.selection=self.table.get_selection()
        self.table.append_column(Gtk.TreeViewColumn(t('Название','Name'),Gtk.CellRendererText(),text=1))
        self.table.append_column(Gtk.TreeViewColumn(t('Избранное','Favorite'),Gtk.CellRendererText(),text=3))
        scroll=Gtk.ScrolledWindow();scroll.set_min_content_height(120);scroll.add(self.table);page.pack_start(scroll,True,True,0)
        title=Gtk.Label.new_with_mnemonic(t('_Название','_Name'));title.set_xalign(0)
        self.name=Gtk.Entry(max_length=64,placeholder_text=t('Например: Лаборатория','For example: Laboratory'));title.set_mnemonic_widget(self.name)
        page.pack_start(title,False,False,0);page.pack_start(self.name,False,False,0)
        self.favorite=Gtk.ToggleButton();self.favorite.set_halign(Gtk.Align.START);self.favorite.connect('toggled',self._favorite_label);self._favorite_label();page.pack_start(self.favorite,False,False,0)
        self.route_expander=Gtk.Expander(label=t('Дополнительные параметры адреса','Optional address settings'))
        routebox=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=4)
        self.route_enabled=Gtk.CheckButton.new_with_label(t('Сохранить адрес и порты','Save address and ports'));routebox.pack_start(self.route_enabled,False,False,0)
        self.route_grid=Gtk.Grid(column_spacing=8,row_spacing=4);routebox.pack_start(self.route_grid,False,False,0)
        self.route_fields=[]
        for row,title in enumerate((t('Сервер','Host'),t('TCP (обязательно)','TCP (required)'),t('UDP (необязательно)','UDP (optional)'),t('SPA (необязательно)','SPA (optional)'))):
            field=Gtk.Entry(max_length=253 if row==0 else 5,hexpand=True);field.get_accessible().set_name(title)
            self.route_grid.attach(Gtk.Label(label=title,xalign=0),0,row,1,1);self.route_grid.attach(field,1,row,1,1);self.route_fields.append(field)
        self.route_expander.add(routebox);page.pack_start(self.route_expander,False,False,0)
        self.status=Gtk.Label(xalign=0,wrap=True);page.pack_start(self.status,False,False,0)
        controls=Gtk.Box(spacing=8);page.pack_start(controls,False,False,0)
        self.new_button=Gtk.Button.new_with_mnemonic(t('_Новый профиль','_New profile'));self.new_button.connect('clicked',self._new);controls.pack_start(self.new_button,False,False,0)
        self.save_button=Gtk.Button.new_with_mnemonic(t('_Сохранить','_Save'));self.save_button.connect('clicked',self._save);controls.pack_start(self.save_button,False,False,0)
        self.remove_button=Gtk.Button.new_with_mnemonic(t('_Удалить','_Remove'));self.remove_button.connect('clicked',self._remove);controls.pack_start(self.remove_button,False,False,0)
        self.apply_button=Gtk.Button.new_with_mnemonic(t('_Применить адрес','_Apply address'));self.apply_button.connect('clicked',self._apply);controls.pack_start(self.apply_button,False,False,0)
        self.route_enabled.connect('toggled',lambda *_:self._editor_available())
        close=Gtk.Button.new_with_mnemonic(t('_Закрыть','_Close'));close.connect('clicked',lambda *_:self.destroy());controls.pack_end(close,False,False,0)
        self.selection.connect('changed',self._selected)
        self.search.connect('changed',self._filter_changed);self.favorites_only.connect('toggled',self._filter_changed)
        try:self.book=self.store.load()
        except MetadataError:self.status.set_text(t('Метаданные недоступны. Сохранение отключено.','Metadata unavailable. Saving disabled.'))
        self._refresh()

    def _favorite_label(self,*_):
        self.favorite.set_label(t('★ В избранном','★ Favorite') if self.favorite.get_active() else t('☆ Не в избранном','☆ Not a favorite'))

    def _editor_available(self):
        enabled=self.book is not None and not self.hidden_edit and (self.selected_id is not None or self.new_mode)
        self.name.set_sensitive(enabled);self.favorite.set_sensitive(enabled);self.save_button.set_sensitive(enabled)
        self.remove_button.set_sensitive(self.book is not None and not self.hidden_edit and self.selected_id is not None)
        self.route_enabled.set_sensitive(enabled);self.route_grid.set_sensitive(enabled and self.route_enabled.get_active())
        item=self._selected_entry();self.apply_button.set_sensitive(bool(enabled and item is not None and item.route is not None and self.on_apply is not None))

    def _selected_entry(self):
        return next((e for e in self.book.entries if e.id==self.selected_id),None) if self.book is not None else None

    def _set_route(self,route=None):
        self.route_enabled.set_active(route is not None)
        for f,value in zip(self.route_fields,route.fields() if route is not None else ('','','','')):f.set_text(value)
        self.route_expander.set_expanded(route is not None)

    def _filter_caption(self):
        total=0 if self.book is None else len(self.book.entries)
        text=t(f'Показано: {len(self.rows)} из {total}',f'Shown: {len(self.rows)} of {total}')
        if self.hidden_edit:text+=' · '+t('Редактируемая метка скрыта фильтром. Очистите фильтр для сохранения.','Edited label is hidden by the filter. Clear it to save.')
        self.filter_status.set_text(text)

    def _rebuild_rows(self):
        self.filtering=True
        try:
            self.rows.clear();selected_row=None
            visible=() if self.book is None else self.book.visible(self.search.get_text(),self.favorites_only.get_active())
            for item in visible:
                row=self.rows.append((item.id,item.name,item.favorite,t('Да','Yes') if item.favorite else t('Нет','No')))
                if item.id==self.selected_id:selected_row=row
            if selected_row is not None:self.selection.select_iter(selected_row)
            self.hidden_edit=self.selected_id is not None and selected_row is None
        finally:self.filtering=False
        self._filter_caption();self._editor_available()

    def _filter_changed(self,*_):
        if not self.filtering:
            self.status.set_text('')
            self._rebuild_rows()

    def _refresh(self,selected=None):
        self.filtering=True
        try:
            self.search.set_text('');self.favorites_only.set_active(False)
            self.selected_id=None;self.new_mode=self.book is not None and not self.book.entries;self.hidden_edit=False
            self.name.set_text('');self.favorite.set_active(False);self._set_route()
            if selected is not None and self.book is not None:
                item=next((e for e in self.book.entries if e.id==selected),None)
                if item is not None:
                    self.selected_id=item.id;self.new_mode=False;self.name.set_text(item.name);self.favorite.set_active(item.favorite);self._set_route(item.route)
            self.new_button.set_sensitive(self.book is not None)
        finally:self.filtering=False
        self._rebuild_rows()

    def _selected(self,*_):
        if self.filtering:return
        self.hidden_edit=False
        model,row=self.selection.get_selected()
        if row is None:
            if self.selected_id is not None:
                self.new_mode=False;self.name.set_text('');self.favorite.set_active(False);self._set_route()
            self.selected_id=None;self._filter_caption();self._editor_available();return
        self.selected_id=model[row][0];self.new_mode=False;self.name.set_text(model[row][1]);self.favorite.set_active(model[row][2]);self._set_route(self._selected_entry().route);self._filter_caption();self._editor_available()

    def _new(self,*_):
        self.selection.unselect_all();self.selected_id=None;self.new_mode=True;self.hidden_edit=False;self.name.set_text('');self.favorite.set_active(False);self._set_route();self._rebuild_rows();self.name.grab_focus();self.status.set_text('')

    def _publish(self,book,selected=None):
        try:confirmed=self.store.save(book,expected=self.book)
        except MetadataError:
            self.status.set_text(t('Не удалось подтвердить сохранение. Закройте и откройте список для сверки.','Save not confirmed. Close and reopen the list to check.'));return
        self.book=book;self._refresh(selected)
        self.status.set_text(t('Сохранено.','Saved.') if confirmed else t('Запись опубликована, но долговечность не подтверждена.','Written, but durability is unconfirmed.'))

    def _save(self,*_):
        if self.book is None or self.hidden_edit or (self.selected_id is None and not self.new_mode):return
        try:route=RouteDraft.parse(*(f.get_text() for f in self.route_fields)) if self.route_enabled.get_active() else None
        except MetadataError:
            self.status.set_text(t('Проверьте адрес и порты.','Check address and ports.'));return
        try:
            old=self._selected_entry();ident=self.selected_id
            if old is None or old.route!=route:
                used={e.id for e in self.book.entries}|{e.profile_id for e in self.book.history}
                ident=secrets.token_hex(16)
                while ident in used:ident=secrets.token_hex(16)
            item=Entry(ident,self.name.get_text().strip(),self.favorite.get_active(),route)
            items=tuple(item if e.id==self.selected_id else e for e in self.book.entries)
            if self.selected_id is None:items+=(item,)
            book=self.book.with_entries(items)
        except MetadataError:
            self.status.set_text(t('Название должно содержать 1–64 видимых символа; максимум 32 метки.','Use 1–64 visible characters; maximum 32 labels.'));return
        self._publish(book,ident)

    def _apply(self,*_):
        item=self._selected_entry()
        if self.hidden_edit or item is None or item.route is None or self.on_apply is None:return
        try:
            if self.store.load()!=self.book:raise MetadataError('profile modified')
        except MetadataError:
            self.status.set_text(t('Профиль изменён. Откройте список заново.','Profile changed. Reopen the list.'));return
        prompt=Gtk.MessageDialog(transient_for=self,modal=True,message_type=Gtk.MessageType.QUESTION,buttons=Gtk.ButtonsType.YES_NO,
                                 text=t('Применить сохранённый адрес? Текущие ключи и данные входа будут очищены. Подключение не выполняется.',
                                        'Apply the saved address? Current keys and sign-in fields will be cleared. No connection is made.'))
        response=prompt.run();prompt.destroy()
        if response==Gtk.ResponseType.YES:
            # The modal owner confirmation may take time; recheck the saved
            # snapshot before applying instead of accepting an obsolete draft.
            try:
                if self.store.load()!=self.book:raise MetadataError('profile modified')
            except MetadataError:
                self.status.set_text(t('Профиль изменён. Откройте список заново.','Profile changed. Reopen the list.'));return
            if self.on_apply(item.route,item.id):self.destroy()
            else:self.status.set_text(t('Сначала завершите текущий сеанс.','End the current session first.'))

    def _remove(self,*_):
        if self.book is None or self.hidden_edit or self.selected_id is None:return
        prompt=Gtk.MessageDialog(transient_for=self,modal=True,message_type=Gtk.MessageType.QUESTION,buttons=Gtk.ButtonsType.YES_NO,
                                 text=t('Удалить выбранный профиль и его сохранённый адрес?','Remove selected profile and its saved address?'))
        response=prompt.run();prompt.destroy()
        if response==Gtk.ResponseType.YES:self._publish(self.book.with_entries(e for e in self.book.entries if e.id!=self.selected_id))
