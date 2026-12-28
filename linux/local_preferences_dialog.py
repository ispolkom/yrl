"""Preferences in the existing desktop; no network or new session actions."""
from gi.repository import GdkPixbuf, Gtk
from local_preferences import Preferences, PreferencesError
from local_ui_text import t


class LocalPreferencesDialog(Gtk.Dialog):
    def __init__(self, parent, preferences, store, saved, load_error=False):
        super().__init__(title=t('Настройки · YRL','Settings · YRL'), transient_for=parent,
                         modal=True, destroy_with_parent=True)
        self.set_default_size(420, 230)
        self.get_style_context().add_class('yrl-main-surface')
        self.store, self.saved = store, saved
        body = self.get_content_area(); body.get_style_context().add_class('yrl-catalog-pane')
        page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, margin=16)
        body.pack_start(page, True, True, 0)
        heading=Gtk.Box(spacing=8)
        if icon:=parent.get_icon():
            self.set_icon(icon)
            mark=Gtk.EventBox();mark.get_style_context().add_class('yrl-brand-tile')
            mark.add(Gtk.Image.new_from_pixbuf(icon.scale_simple(32,32,GdkPixbuf.InterpType.BILINEAR)))
            heading.pack_start(mark,False,False,0)
        title=Gtk.Label(label=t('YANDI Remote Link · Оформление','YANDI Remote Link · Appearance'),xalign=0)
        title.set_line_wrap(True);heading.pack_start(title,True,True,0);page.pack_start(heading,False,False,0)
        grid = Gtk.Grid(column_spacing=12,row_spacing=8);page.pack_start(grid,False,False,0)
        self.language = Gtk.ComboBoxText(); self.theme = Gtk.ComboBoxText()
        for ident,ru,en in (('system','Язык системы','System language'),('ru','Русский','Russian'),('en','Английский','English')):
            self.language.append(ident,t(ru,en))
        for ident,ru,en in (('default','По умолчанию','Default'),('dark','Тёмная','Dark'),('light','Светлая','Light')):
            self.theme.append(ident,t(ru,en))
        for row, (label, combo) in enumerate(((t('_Язык','_Language'),self.language),(t('_Тема','_Theme'),self.theme))):
            title=Gtk.Label.new_with_mnemonic(label);title.set_xalign(0);title.set_mnemonic_widget(combo);combo.set_hexpand(True)
            grid.attach(title,0,row,1,1);grid.attach(combo,1,row,1,1)
        self.language.set_active_id(preferences.language);self.theme.set_active_id(preferences.theme)
        page.pack_start(Gtk.Label(label=t('Язык и тема применяются при следующем запуске. Активные сеансы и данные подключения не изменяются.',
                                           'Language and theme apply on the next launch. Active sessions and connection data are unchanged.'),xalign=0,wrap=True),False,False,0)
        self.status=Gtk.Label(xalign=0,wrap=True);page.pack_start(self.status,False,False,0)
        if load_error:self.status.set_text(t('Предыдущие предпочтения недоступны; показаны значения по умолчанию.', 'Previous preferences unavailable; defaults shown.'))
        controls=Gtk.Box(spacing=8);page.pack_start(controls,False,False,0)
        self.save_button=Gtk.Button.new_with_mnemonic(t('_Сохранить','_Save'));self.save_button.connect('clicked',self._save);controls.pack_start(self.save_button,False,False,0)
        close=Gtk.Button.new_with_mnemonic(t('_Закрыть','_Close'));close.connect('clicked',lambda *_:self.destroy());controls.pack_end(close,False,False,0)

    def _save(self, *_):
        try:
            value=Preferences(self.language.get_active_id(),self.theme.get_active_id())
            confirmed=self.store.save(value)
        except PreferencesError:
            self.status.set_text(t('Не удалось подтвердить сохранение предпочтений. Автоматический повтор не выполняется.',
                                   'Preference save could not be confirmed. No automatic retry.'))
            return
        self.saved(value)
        self.status.set_text(t('Сохранено. Применится при следующем запуске.', 'Saved. Applies on the next launch.') if confirmed else
                             t('Предпочтения записаны, но долговечность не подтверждена. Проверьте после перезапуска.',
                               'Preferences written, but durability is unconfirmed. Verify on next launch.'))
