#!/usr/bin/python3
"""Native GTK 3 desktop preview with an optional managed session helper."""
import codecs
import struct
import sys
import unicodedata
import threading
import time
from pathlib import Path

import gi
gi.require_version("Gtk", "3.0")
gi.require_version("GdkPixbuf", "2.0")
from gi.repository import GdkPixbuf, GLib, Gtk, Pango

from local_preferences import PreferenceStore, Preferences, PreferencesError
from local_ui_text import apply_presentation_preferences

# Apply saved non-secret UI choices before importing modules whose labels are
# evaluated at import. Tests importing Desktop do not read host preferences.
_STARTUP_STORE = None
_STARTUP_PREFERENCES = Preferences()
_STARTUP_PREFERENCES_ERROR = False
if __name__ == "__main__":
    _STARTUP_STORE = PreferenceStore.default()
    try:
        _STARTUP_PREFERENCES = _STARTUP_STORE.load()
    except PreferencesError:
        _STARTUP_PREFERENCES_ERROR = True
    apply_presentation_preferences(_STARTUP_PREFERENCES)

from catalog_bridge import CatalogBridge
from catalog_pane import CatalogPane, install_catalog_theme
from download_pane import DownloadPane, UNKNOWN, UPLOAD_UNKNOWN
from desktop_layout_demo import LayoutDemo
from files_bridge import FilesBridge, WritableFilesBridge
from build_info import BuildInfoError, inspect_managed_client
from connection_profile import ConnectionProfile, ProfileError
from desktop_worker import Worker, managed_worker, settings_frame, wipe
from remote_catalog import display_bytes
from local_catalog_pane import LocalCatalogPane
from local_files_window import LocalFilesWindow
from local_preferences_dialog import LocalPreferencesDialog
from local_profile_metadata import ProfileStore, RouteDraft, MetadataError
from local_profile_metadata_dialog import LocalProfileMetadataDialog
from local_history_dialog import LocalHistoryDialog
from local_ui_text import build_error_feedback, build_feedback, profile_feedback, session_settings_feedback, t
from session_state import Phase, SessionState
from terminal_bridge import TerminalBridge
from terminal_frames import CatalogEvent, Command, Event, FilesEvent, FrameError

NAME = "YANDI Remote Link"
APP_ID = "org.yrl.desktop"
LOCAL_DATA = Path(__file__).resolve().parent
LOGO = LOCAL_DATA.parent / "docs" / "ux" / "yandi-node-logo.png"
if not LOGO.is_file():
    LOGO = LOCAL_DATA / "yandi-node-logo.png"


class Desktop(Gtk.Application):
    def __init__(self, *, worker_detector=managed_worker, preference_store=None, startup_preferences=None, metadata_store=None):
        super().__init__(application_id=APP_ID)
        self.worker_detector = worker_detector
        self.preference_store = preference_store or _STARTUP_STORE or PreferenceStore.default()
        self.saved_preferences = startup_preferences or _STARTUP_PREFERENCES
        self.preference_error = _STARTUP_PREFERENCES_ERROR if preference_store is None else False
        self.preferences_dialog = None
        self.metadata_store = metadata_store or ProfileStore.default()
        self.metadata_dialog = None
        self.history_dialog = None
        # Actual production entry (or an explicitly supplied synthetic store).
        # Imported GUI tests with no store never write connection history.
        self.history_enabled = _STARTUP_STORE is not None or metadata_store is not None
        self.applied_profile = None
        self.history_attempt = None
        self.session = SessionState()
        self.worker = None
        self.closing = False
        self.window = None
        self.about_dialog = None
        self.layout_demo = None
        self.local_files_window = None
        self.terminal_active = False
        self.catalog_active = False
        self.catalog_context = None
        self.disconnect_after_download = False
        self.download_outcome_at_disconnect = ""
        self.terminal_requested = False
        self.terminal_received = False

    def do_activate(self):
        if self.window:
            self.window.present()
            return
        window = Gtk.ApplicationWindow(application=self, title=f"{NAME} · YRL")
        self.window = window
        window.get_style_context().add_class("yrl-main-surface")
        window.set_default_size(680, 640)
        window.set_icon_from_file(str(LOGO))
        window.connect("delete-event", self.close_window)
        window.connect("destroy", self.destroy_window)
        # Keep the header devoted to the brand, never competing with long
        # translated action labels at narrow sizes and larger font scaling.
        header = Gtk.HeaderBar(title=NAME, subtitle=t("YRL · Linux · Предварительно", "YRL · Linux · Preview"),
                               show_close_button=True)
        self.main_header = header
        about = Gtk.Button.new_with_mnemonic(t("_О программе", "_About"))
        about.connect("clicked", self.show_about)
        self.settings_button = Gtk.Button.new_with_mnemonic(t("_Настройки", "_Settings"))
        self.settings_button.connect("clicked", self.show_preferences)
        self.layout_button = Gtk.Button.new_with_label(t("Рабочий стол · демо", "Desktop · demo"))
        self.layout_button.set_tooltip_text(t("Только локальная иллюстрация, без подключения и управления", "Local illustration only; no connection or control"))
        self.layout_button.connect("clicked", self.show_layout_demo)
        header.get_style_context().add_class('yrl-catalog-header')
        window.set_titlebar(header)
        self.catalog_theme = install_catalog_theme(window.get_screen())

        page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, margin=24)
        scroll = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER)
        scroll.get_style_context().add_class("yrl-connection-workspace")
        page.get_style_context().add_class("yrl-connection-workspace")
        scroll.add(page)
        self.workspace_stack = Gtk.Stack()
        self.workspace_stack.add_named(scroll, "connection")
        window.add(self.workspace_stack)
        brand = GdkPixbuf.Pixbuf.new_from_file_at_scale(str(LOGO), 96, 96, True)
        emblem = Gtk.EventBox()
        emblem.get_style_context().add_class("yrl-emblem")
        emblem.set_halign(Gtk.Align.CENTER)
        emblem.add(Gtk.Image.new_from_pixbuf(brand))
        css = Gtk.CssProvider()
        css.load_from_data(b".yrl-emblem { background-color: #111827; border-radius: 12px; }")
        emblem.get_style_context().add_provider(css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        product_actions = Gtk.Box(spacing=12)
        product_actions.pack_start(emblem, False, False, 0)
        settings_actions = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        settings_actions.pack_start(self.settings_button, False, False, 0)
        settings_actions.pack_start(about, False, False, 0)
        product_actions.pack_end(settings_actions, False, False, 0)
        page.pack_start(product_actions, False, False, 0)
        self.local_files_button = Gtk.Button.new_with_label(t("Файлы на устройстве · без подключения", "On-device files · offline"))
        self.local_files_button.set_halign(Gtk.Align.START)
        self.local_files_button.set_tooltip_text(t("Локальный выбор папки, просмотр и SHA-256, без передачи", "Local folder selection, listing and SHA-256; no transfer"))
        self.local_files_button.connect("clicked", self.show_local_files)
        page.pack_start(self.local_files_button, False, False, 0)
        self.layout_button.set_halign(Gtk.Align.START)
        page.pack_start(self.layout_button, False, False, 0)
        self.add_profile_form(page)
        self.add_session_form(page)
        self.add_label(page, t("Диагностика установленного клиента", "Installed client diagnostics"))
        self.add_label(page, t("Сведения о сборке без подключения к серверу.", "Inspect public build information without connecting to a server."))
        self.check = Gtk.Button.new_with_mnemonic(t("_Проверить установленный CLI", "_Check installed CLI"))
        self.check.get_style_context().add_class("suggested-action")
        self.check.set_halign(Gtk.Align.START)
        self.check.connect("clicked", self.check_client)
        page.pack_start(self.check, False, False, 0)
        self.result = self.add_label(page, t("Сборка ещё не проверена.", "No build check has been run."), selectable=True)
        self.result.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
        window.show_all()

    def add_profile_form(self, page):
        self.add_label(page, t("Настройки подключения", "Connection settings"))
        self.metadata_button=Gtk.Button.new_with_label(t("Сохранённые профили", "Saved profiles"))
        self.metadata_button.set_halign(Gtk.Align.START);self.metadata_button.connect("clicked",self.show_profile_metadata)
        page.pack_start(self.metadata_button,False,False,0)
        self.history_button=Gtk.Button.new_with_label(t("История подключений", "Connection history"))
        self.history_button.set_halign(Gtk.Align.START);self.history_button.connect("clicked",self.show_connection_history)
        page.pack_start(self.history_button,False,False,0)
        host_grid = Gtk.Grid(column_spacing=12, row_spacing=6)
        page.pack_start(host_grid, False, False, 0)
        advanced_grid = Gtk.Grid(column_spacing=12, row_spacing=6, margin_top=8)
        self.profile_advanced = Gtk.Expander(label=t("Дополнительные параметры · порты и два ключа", "Advanced settings · ports and both keys"))
        self.profile_advanced.add(advanced_grid)
        page.pack_start(self.profile_advanced, False, False, 0)
        self.add_label(page, t("Для входа обязательны порт TCP и оба заранее проверенных ключа.",
                               "Sign-in requires the TCP port and both independently verified keys."))
        self.profile_fields = []
        for row, (label, placeholder) in enumerate((
            (t("_Сервер", "_Host"), t("Имя узла или IPv6-адрес", "Host name or IPv6 address")),
            (t("Порт _TCP", "_TCP port"), t("Обязательный", "Required")),
            (t("Порт _UDP", "_UDP port"), t("Необязательный", "Optional")),
            (t("Порт _SPA", "_SPA port"), t("Необязательный", "Optional")),
            (t("Открытый ключ _Gatekeeper", "_Gatekeeper public key"), t("64 шестнадцатеричных символа", "64 hexadecimal digits")),
            (t("Открытый ключ _Executor", "_Executor public key"), t("64 шестнадцатеричных символа", "64 hexadecimal digits")),
        )):
            field = Gtk.Entry(placeholder_text=placeholder,
                              hexpand=True, width_chars=20)
            title = Gtk.Label.new_with_mnemonic(label)
            title.set_xalign(0)
            title.set_mnemonic_widget(field)
            grid = host_grid if row == 0 else advanced_grid
            position = 0 if row == 0 else row - 1
            grid.attach(title, 0, position, 1, 1)
            grid.attach(field, 1, position, 1, 1)
            self.profile_fields.append(field)
        # Gtk.Window.show_all must not map the collapsed technical grid.
        advanced_grid.show_all()
        advanced_grid.set_no_show_all(True)
        advanced_grid.hide()
        self.profile_advanced.connect("notify::expanded", lambda expander, _: advanced_grid.set_visible(expander.get_expanded()))
        self.profile_check = Gtk.Button.new_with_mnemonic(t("_Проверить формат", "_Validate settings"))
        self.profile_check.set_halign(Gtk.Align.START)
        self.profile_check.connect("clicked", self.check_profile)
        page.pack_start(self.profile_check, False, False, 0)
        self.profile_result = self.add_label(page, t("Не проверено. Проверка формата не подключается к серверу.", "Not checked. Format checks never connect."))
        for field in self.profile_fields:
            field.connect("changed", self.profile_edited)
            field.connect("activate", self.check_profile)

    def show_profile_metadata(self,*_):
        if self.metadata_dialog is not None:
            self.metadata_dialog.present();return
        dialog=LocalProfileMetadataDialog(self.window,self.metadata_store,self.apply_saved_profile_draft)
        self.metadata_dialog=dialog
        dialog.connect("destroy",lambda *_:setattr(self,"metadata_dialog",None))
        dialog.show_all()

    def show_connection_history(self,*_):
        if self.history_dialog is not None:
            self.history_dialog.present();return
        dialog=LocalHistoryDialog(self.window,self.metadata_store)
        self.history_dialog=dialog
        dialog.connect("destroy",lambda *_:setattr(self,"history_dialog",None));dialog.show_all()

    def apply_saved_profile_draft(self, route, profile_id=None):
        # Explicit local form fill only; never carry trust pins or sign-in data
        # over to another address, and never start a connection.
        if self.session.phase is not Phase.IDLE or self.worker is not None:return False
        for field in self.profile_fields[4:]:field.set_text("")
        for name in ("identity","account","password"):
            field=getattr(self,name,None)
            if field is not None:field.set_text("")
        for field,value in zip(self.profile_fields[:4],route.fields()):field.set_text(value)
        self.profile_advanced.set_expanded(True)
        self.profile_result.set_text(t("Сохранённый адрес загружен. Укажите проверенные ключи и данные входа заново. Подключение не выполнено.",
                                       "Saved address loaded. Re-enter verified keys and sign-in details. Not connected."))
        self.applied_profile=(profile_id,route) if profile_id is not None else None
        return True

    def profile_edited(self, field=None, *_):
        if field in self.profile_fields[:4]:self.applied_profile=None
        self.profile_result.set_text(t("Не проверено. Проверка формата не подключается к серверу.", "Not checked. Format checks never connect."))

    def check_profile(self, *_):
        try:
            ConnectionProfile.parse(*(field.get_text() for field in self.profile_fields))
        except ProfileError as error:
            self.profile_advanced.set_expanded(True)
            self.profile_result.set_text(profile_feedback(str(error)))
        else:
            self.profile_result.set_text(t("Формат корректен. Сервер и ключи не проверены.", "Format valid. Server and keys have not been verified."))

    def add_session_form(self, page):
        if self.worker_detector() is None:
            self.add_label(page, t("Подключение недоступно", "Connection unavailable"))
            self.session_result = self.add_label(page, t("В этой версии интерфейса нет установленного компонента сеанса.",
                "This UI-only preview has no installed session helper."))
            return
        self.add_label(page, t("Вход с паролем", "Sign in with a password"))
        grid = Gtk.Grid(column_spacing=12, row_spacing=6)
        page.pack_start(grid, False, False, 0)
        self.identity = Gtk.Entry(placeholder_text=t("Абсолютный путь к папке идентификации устройства", "Absolute path to the device identity folder"),
                                  hexpand=True, width_chars=20)
        self.account = Gtk.Entry()
        self.password = Gtk.Entry(visibility=False, input_purpose=Gtk.InputPurpose.PASSWORD)
        for row, (title, field) in enumerate((
            (t("_Идентификация устройства", "_Device identity"), self.identity), (t("_Учётная запись", "Acco_unt"), self.account),
            (t("_Пароль", "_Password"), self.password),
        )):
            label = Gtk.Label.new_with_mnemonic(title)
            label.set_xalign(0)
            label.set_mnemonic_widget(field)
            grid.attach(label, 0, row, 1, 1)
            grid.attach(field, 1, row, 1, 1)
        self.password.connect("activate", self.start_session)
        buttons = Gtk.Box(spacing=8)
        page.pack_start(buttons, False, False, 0)
        self.sign_in = Gtk.Button.new_with_mnemonic(t("_Войти", "_Sign in"))
        self.sign_in.get_style_context().add_class("suggested-action")
        self.sign_in.connect("clicked", self.start_session)
        self.stop_button = Gtk.Button.new_with_mnemonic(t("_Отмена / отключение", "_Cancel / disconnect"))
        self.stop_button.connect("clicked", self.stop_session)
        self.stop_button.set_sensitive(False)
        buttons.add(self.sign_in)
        buttons.add(self.stop_button)
        self.session_result = self.add_label(page, t("Вход не выполнен. Данные входа не сохраняются.", "Not signed in. Sign-in details are not saved."))
        self.terminal_mode = Gtk.CheckButton.new_with_mnemonic(t("Вход для предварительного просмотра _терминала", "Sign in for _terminal preview"))
        self.terminal_mode.set_tooltip_text(t("Необязательно. Используется тот же вход, ничего не открывается автоматически.", "Optional. Uses the same sign-in and opens nothing automatically."))
        page.pack_start(self.terminal_mode, False, False, 0)
        self.catalog_mode = Gtk.CheckButton.new_with_mnemonic(t("Вход для просмотра _файлов", "Sign in for _files preview"))
        self.catalog_mode.set_tooltip_text(t("Каталог сервера только для чтения. Для терминала выберите отдельный режим входа.", "Read-only server directory. Use a separate sign-in choice for the terminal."))
        self.terminal_mode.connect("toggled", self.exclusive_mode, self.catalog_mode)
        self.catalog_mode.connect("toggled", self.exclusive_mode, self.terminal_mode)
        page.pack_start(self.catalog_mode, False, False, 0)
        self.enable_download = Gtk.CheckButton.new_with_label(t("Разрешить скачивание в режиме «Файлы»", "Allow download in Files mode"))
        self.enable_download.set_sensitive(False)
        self.catalog_mode.connect("toggled", lambda choice: self.enable_download.set_sensitive(
            choice.get_active() and self.session.phase is Phase.IDLE))
        page.pack_start(self.enable_download, False, False, 0)
        self.add_terminal_view(page)
        self.catalog_panel = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        self.catalog_panel.get_style_context().add_class("yrl-catalog-workspace")
        content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin=18)
        self.catalog_panel.pack_start(content, True, True, 0)
        bar = Gtk.Box(spacing=8)
        content.pack_start(bar, False, False, 0)
        bar.pack_start(Gtk.Image.new_from_pixbuf(GdkPixbuf.Pixbuf.new_from_file_at_scale(str(LOGO), 36, 36, True)), False, False, 0)
        self.catalog_note = Gtk.Label(label=t("Файлы сервера · только чтение", "Remote files · read-only"), xalign=0, wrap=True)
        labels = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        bar.pack_start(labels, True, True, 0)
        self.catalog_connection = Gtk.Label(xalign=0, selectable=True,
                                            ellipsize=Pango.EllipsizeMode.END)
        self.catalog_connection.get_accessible().set_name(t("Аутентифицированный файловый сеанс", "Authenticated file session"))
        labels.pack_start(self.catalog_connection, False, False, 0)
        labels.pack_start(self.catalog_note, False, False, 0)
        self.catalog_stop = Gtk.Button.new_with_label(t("Отключиться", "Disconnect"))
        self.catalog_stop.connect("clicked", self.stop_session)
        bar.pack_end(self.catalog_stop, False, False, 0)
        self.catalog_pane = CatalogPane(t("Сервер", "Server"), self.request_catalog)
        self.catalog_pane.set_size_request(-1, 260)
        panes = Gtk.Paned(orientation=Gtk.Orientation.HORIZONTAL, wide_handle=True)
        self.local_catalog = LocalCatalogPane(self.window)
        panes.pack1(self.local_catalog, resize=True, shrink=False)
        panes.pack2(self.catalog_pane, resize=True, shrink=False)
        content.pack_start(panes, True, True, 0)
        # The current desktop Worker does not establish an upload contract.
        # Download support or a successful sign-in is not evidence that the
        # peer can safely save a new name. Fail closed, with a persistent reason.
        upload_row = Gtk.Box(spacing=8)
        self.upload_unavailable = Gtk.Button.new_with_label(t("Отправить", "Send"))
        self.upload_unavailable.set_sensitive(False)
        self.upload_notice = Gtk.Label(
            label=t("Отправка недоступна: сохранение без замены на сервере не подтверждено.", "Send unavailable: no-replacement saving on server is not confirmed."),
            xalign=0, wrap=True)
        self.upload_unavailable.set_tooltip_text(self.upload_notice.get_text())
        self.upload_unavailable.get_accessible().set_description(self.upload_notice.get_text())
        upload_row.pack_start(self.upload_notice, True, True, 0)
        upload_row.pack_end(self.upload_unavailable, False, False, 0)
        content.pack_start(upload_row, False, False, 0)
        self.download_pane = DownloadPane(self.window, self.catalog_pane,
                                          self.local_catalog.refresh_saved_file)
        self.download_pane.upload_button = self.upload_unavailable
        self.download_pane.upload_notice = self.upload_notice
        self.download_pane.remote_saved = lambda: self.request_catalog(self.catalog_pane.catalog.raw_path)
        self.upload_unavailable.connect("clicked", self.download_pane.choose_upload)
        content.pack_start(self.download_pane, False, False, 0)
        self.download_pane.show_all()
        self.download_pane.set_no_show_all(True)
        self.download_pane.hide()
        self.workspace_stack.add_named(self.catalog_panel, "catalog")
        self.catalog_panel.show_all()
        self.catalog_panel.set_no_show_all(True)
        self.catalog_panel.hide()
        self.workspace_stack.set_visible_child_name("connection")

    @staticmethod
    def exclusive_mode(active, other):
        if active.get_active():
            other.set_active(False)

    def request_catalog(self, raw_path):
        if (self.session.phase is Phase.CONNECTED and isinstance(self.worker, CatalogBridge)
                and self.worker.submit(raw_path)):
            self.catalog_pane.set_busy(True)
            self.catalog_note.set_text(t("Чтение каталога сервера…", "Reading the remote directory…"))
            self.download_pane.refresh()

    def poll_catalog(self, attempt, bridge):
        if self.worker is not bridge:
            return GLib.SOURCE_REMOVE
        for kind, data in bridge.drain():
            if self.window is None or self.session.phase is Phase.STOPPING:
                continue
            if kind is CatalogEvent.AUTHENTICATED:
                self.session_authenticated(attempt)
                if (self.session.phase is Phase.CONNECTED
                        and self.catalog_context is not None
                        and self.catalog_context[0] == attempt):
                    _, host, account = self.catalog_context
                    label = t(f"Подключено · {account} @ {host}", f"Connected · {account} @ {host}")
                    self.catalog_connection.set_text(label)
                    self.catalog_connection.set_tooltip_text(label)
                    self.catalog_stop.set_sensitive(True)
                    self.local_catalog.reset(True)
                    self.download_pane.reset(bridge if isinstance(bridge, FilesBridge) else None)
                    self.download_pane.set_upload_support(False)
                    self.download_pane.set_visible(isinstance(bridge, FilesBridge))
                    self.catalog_panel.show()
                    self.workspace_stack.set_visible_child_name("catalog")
                    self.request_catalog(b".")
            elif self.session.phase is Phase.CONNECTED:
                if kind is FilesEvent.UPLOAD_SUPPORT:
                    self.download_pane.set_upload_support(data)
                    continue
                if kind is FilesEvent.TRANSPORT_STATE:
                    self.download_pane.transport_up = data
                    if not data:
                        self.download_pane.close_picker()
                        self.download_pane.clear_telemetry()
                    _, host, account = self.catalog_context
                    label = (t(f"Подключено · {account} @ {host}", f"Connected · {account} @ {host}") if data
                             else t("Связь прервана · переподключение…", "Connection interrupted · reconnecting…"))
                    self.catalog_connection.set_text(label)
                    self.catalog_connection.set_tooltip_text(label)
                    self.download_pane.refresh()
                    continue
                if kind is FilesEvent.DOWNLOAD_PROGRESS:
                    self.download_pane.observe_progress(*data)
                    continue
                if kind is FilesEvent.DOWNLOAD_RESULT:
                    status = self.download_pane.complete(data)
                    if self.disconnect_after_download:
                        self.download_outcome_at_disconnect = status
                        self.stop_session()
                    continue
                self.catalog_pane.set_busy(False)
                if kind is CatalogEvent.COMPLETE:
                    self.catalog_pane.set_catalog(data)
                    self.catalog_note.set_text(t("Файлы · сохранение без замены", "Files · save without replacement")
                                               if isinstance(bridge, FilesBridge)
                                               else t("Файлы сервера · только чтение", "Remote files · read-only"))
                elif kind is CatalogEvent.REFUSED:
                    self.catalog_note.set_text(
                        t("Каталог превышает допустимый размер просмотра.", "Directory exceeds the preview limit.") if data == 2
                        else t("Каталог недоступен. Проверьте права и подключение.", "Directory not available. Check access and connection."))
                self.download_pane.refresh()
        if bridge.finished is not None:
            return self.session_finished(attempt, bridge.finished)
        return GLib.SOURCE_CONTINUE

    def add_terminal_view(self, page):
        panel = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self.terminal_panel = panel
        panel.set_no_show_all(True)
        page.pack_start(panel, True, True, 0)
        self.terminal_note = self.add_label(panel, t("Терминал · только обычный текст", "Remote terminal preview · plain text only"))
        self.terminal_open = Gtk.Button.new_with_mnemonic(t("_Открыть терминал", "_Open remote terminal"))
        self.terminal_open.connect("clicked", self.open_terminal)
        panel.pack_start(self.terminal_open, False, False, 0)
        geometry = Gtk.Box(spacing=8)
        panel.pack_start(geometry, False, False, 0)
        self.terminal_rows = self.add_terminal_dimension(geometry, t("_Строки", "_Rows"), 24)
        self.terminal_columns = self.add_terminal_dimension(geometry, t("_Столбцы", "_Columns"), 80)
        self.terminal_resize = Gtk.Button.new_with_mnemonic(t("_Запросить размер терминала", "_Apply terminal size"))
        self.terminal_resize.set_tooltip_text(t("Запросить новый размер терминала без отправки команды.", "Request a new remote terminal size without sending a command."))
        self.terminal_resize.connect("clicked", self.resize_terminal)
        geometry.pack_start(self.terminal_resize, False, False, 0)
        self.terminal_view = Gtk.TextView(editable=False, cursor_visible=False,
                                          monospace=True, wrap_mode=Gtk.WrapMode.CHAR)
        self.terminal_view.get_accessible().set_name(t("Вывод терминала", "Remote terminal output"))
        self.terminal_scroller = Gtk.ScrolledWindow(min_content_height=180)
        self.terminal_scroller.add(self.terminal_view)
        panel.pack_start(self.terminal_scroller, True, True, 0)
        self.terminal_follow = True
        self.terminal_scrolling = False
        self.terminal_scroll_pending = False
        viewport = self.terminal_scroller.get_vadjustment()
        viewport.connect("changed", self.terminal_layout_changed)
        viewport.connect("value-changed", self.terminal_position_changed)
        self.terminal_latest = Gtk.Button.new_with_mnemonic(t("Перейти к _последнему выводу", "Jump to _latest output"))
        self.terminal_latest.set_halign(Gtk.Align.END)
        self.terminal_latest.set_sensitive(False)
        self.terminal_latest.connect("clicked", self.jump_to_terminal_tail)
        panel.pack_start(self.terminal_latest, False, False, 0)
        row = Gtk.Box(spacing=8)
        panel.pack_start(row, False, False, 0)
        self.terminal_input = Gtk.Entry(placeholder_text=t("Введите строку и нажмите Enter", "Type a line and press Enter"), max_length=1024)
        self.terminal_input.get_accessible().set_name(t("Ввод терминала", "Remote terminal input"))
        self.terminal_input.connect("activate", self.send_terminal_line)
        row.pack_start(self.terminal_input, True, True, 0)
        self.terminal_interrupt = Gtk.Button(label="Ctrl+C")
        self.terminal_interrupt.connect("clicked", self.interrupt_terminal)
        row.pack_start(self.terminal_interrupt, False, False, 0)
        self.terminal_close = Gtk.Button(label=t("Закрыть терминал", "Close terminal"))
        self.terminal_close.connect("clicked", self.close_terminal)
        row.pack_start(self.terminal_close, False, False, 0)
        for widget in panel.get_children():
            widget.show_all()
        self.terminal_controls(False, False)

    @staticmethod
    def add_terminal_dimension(box, title, initial):
        field = Gtk.SpinButton.new_with_range(1, 1000, 1)
        field.set_numeric(True)
        field.set_update_policy(Gtk.SpinButtonUpdatePolicy.IF_VALID)
        field.set_value(initial)
        label = Gtk.Label.new_with_mnemonic(title)
        label.set_mnemonic_widget(field)
        box.pack_start(label, False, False, 0)
        box.pack_start(field, False, False, 0)
        return field

    def terminal_dimensions(self):
        # A click can happen while an edited value is still in the spin
        # entry. Commit it before encoding the local message.
        for field in (self.terminal_rows, self.terminal_columns):
            field.update()
        return struct.pack("!HH", self.terminal_rows.get_value_as_int(),
                           self.terminal_columns.get_value_as_int())

    def terminal_controls(self, opening, input_enabled):
        self.terminal_open.set_sensitive(opening)
        self.terminal_rows.set_sensitive(opening or input_enabled)
        self.terminal_columns.set_sensitive(opening or input_enabled)
        self.terminal_resize.set_sensitive(input_enabled and self.terminal_received)
        self.terminal_input.set_sensitive(input_enabled)
        self.terminal_interrupt.set_sensitive(input_enabled)
        self.terminal_close.set_sensitive(input_enabled)
        if not input_enabled:
            self.terminal_input.set_text("")

    def open_terminal(self, *_):
        if (self.terminal_active and self.session.phase is Phase.CONNECTED
                and not self.terminal_requested and self.worker is not None
                and self.worker.submit(Command.OPEN, self.terminal_dimensions())):
            self.terminal_requested = True
            self.terminal_note.set_text(t("Открытие запрошено. Ожидание вывода терминала…", "Open requested. Waiting for remote terminal output…"))
            self.terminal_controls(False, True)
            self.terminal_input.grab_focus()

    def resize_terminal(self, *_):
        if (not self.terminal_active or not self.terminal_resize.get_sensitive()
                or self.session.phase is not Phase.CONNECTED or self.worker is None):
            return
        if self.worker.submit(Command.RESIZE, self.terminal_dimensions()):
            self.terminal_note.set_text(t("Размер запрошен; сервер не подтверждает его применение.", "Remote size requested; the server does not acknowledge size changes."))
        else:
            self.terminal_note.set_text(t("Терминал занят или закрыт. Запрос размера не отправлен.", "Terminal busy or closed. The size request was not sent."))

    def send_terminal_line(self, *_):
        line = self.terminal_input.get_text()
        # One deliberate line per Enter. Embedded controls/line breaks from
        # pasting are not sent as additional submissions.
        if any(unicodedata.category(char).startswith("C") or char in "\u2028\u2029" for char in line):
            self.terminal_note.set_text(t("Вставьте одну строку без управляющих символов.", "Paste one line without control characters."))
            return
        sent = self.submit_terminal_input(line.encode("utf-8") + b"\n")
        if sent:
            self.terminal_input.set_text("")

    def interrupt_terminal(self, *_):
        self.submit_terminal_input(b"\x03")

    def submit_terminal_input(self, data):
        if (not self.terminal_active or not self.terminal_input.get_sensitive()
                or self.session.phase is not Phase.CONNECTED or self.worker is None):
            return False
        try:
            sent = self.worker.submit(Command.INPUT, data)
        except FrameError:
            self.terminal_note.set_text(t("Строка слишком длинная для отправки.", "The line is too long to send."))
            return False
        if not sent:
            self.terminal_note.set_text(t("Терминал занят или закрыт. Строка не отправлена.", "Terminal busy or closed. The line was not sent."))
        return sent

    def close_terminal(self, *_):
        if (self.terminal_active and self.session.phase is Phase.CONNECTED
                and self.worker is not None and self.worker.submit(Command.CLOSE)):
            self.terminal_controls(False, False)
            self.terminal_note.set_text(t("Закрытие запрошено. Ожидание окончания сеанса…", "Close requested. Waiting for the session to finish…"))

    def terminal_text(self, data, final=False):
        text = self.terminal_utf8.decode(data, final)
        # Keep payload strictly as text. No VTE commands, markup,
        # clipboard operations, hyperlinks or bidirectional formatting.
        text = "".join(char if char in "\n\t" or not unicodedata.category(char).startswith("C")
                       else "␛" if char == "\x1b" else "" for char in text)
        if text:
            buf = self.terminal_view.get_buffer()
            if buf.get_has_selection():
                self.terminal_follow = False
            buf.insert(buf.get_end_iter(), text)
            excess = buf.get_char_count() - 32768
            if excess > 0:
                buf.delete(buf.get_start_iter(), buf.get_iter_at_offset(excess))
            self.terminal_latest.set_sensitive(True)

    @staticmethod
    def terminal_bottom(viewport):
        return max(viewport.get_lower(), viewport.get_upper() - viewport.get_page_size())

    def terminal_position_changed(self, viewport):
        if not self.terminal_scrolling and not self.terminal_scroll_pending:
            self.terminal_follow = viewport.get_value() >= self.terminal_bottom(viewport) - 1

    def terminal_layout_changed(self, viewport):
        # GTK measures the text in batches. Follow the measured bottom as
        # it grows, without moving the insert cursor or clearing a selection.
        if (self.terminal_follow and not self.terminal_scroll_pending
                and not self.terminal_view.get_buffer().get_has_selection()):
            self.terminal_scroll_pending = True
            GLib.idle_add(self.finish_terminal_layout, viewport, priority=GLib.PRIORITY_LOW)

    def finish_terminal_layout(self, viewport):
        self.terminal_scroll_pending = False
        if (self.window is not None and self.terminal_follow
                and not self.terminal_view.get_buffer().get_has_selection()):
            self.scroll_terminal_to_bottom(viewport)
        return GLib.SOURCE_REMOVE

    def scroll_terminal_to_bottom(self, viewport):
        self.terminal_scrolling = True
        try:
            viewport.set_value(self.terminal_bottom(viewport))
        finally:
            self.terminal_scrolling = False

    def jump_to_terminal_tail(self, *_):
        self.terminal_follow = True
        self.scroll_terminal_to_bottom(self.terminal_scroller.get_vadjustment())

    def poll_terminal(self, attempt, bridge):
        if self.worker is not bridge:
            return GLib.SOURCE_REMOVE
        for kind, data in bridge.drain():
            if self.window is None or self.session.phase is Phase.STOPPING:
                continue
            if kind is Event.AUTHENTICATED:
                self.session_authenticated(attempt)
                if self.session.phase is Phase.CONNECTED:
                    self.terminal_controls(True, False)
                    self.terminal_note.set_text(t("Вход выполнен. Для продолжения выберите «Открыть терминал».", "Signed in. Choose Open remote terminal to continue."))
            elif self.session.phase is Phase.CONNECTED:
                if kind is Event.OUTPUT:
                    if not self.terminal_received:
                        self.terminal_received = True
                        self.terminal_resize.set_sensitive(self.terminal_input.get_sensitive())
                        self.terminal_note.set_text(t("Вывод терминала · обычный текст", "Remote terminal output · plain text"))
                    self.terminal_text(data)
                elif kind in (Event.EXIT, Event.FAILED, Event.LOST):
                    self.terminal_text(b"", final=True)
                    self.terminal_controls(False, False)
                    if kind is Event.EXIT:
                        self.terminal_note.set_text(t(f"Терминал завершён (статус {struct.unpack('!i', data)[0]}).", f"Remote terminal exited (status {struct.unpack('!i', data)[0]})."))
                    elif kind is Event.LOST:
                        self.terminal_note.set_text(t("Сеанс терминала потерян.", "Remote terminal session was lost."))
                    else:
                        self.terminal_note.set_text(t("Терминал недоступен. Проверьте разрешение на оболочку.", "Remote terminal unavailable. Check your shell permission."))
        if bridge.finished is not None:
            return self.session_finished(attempt, bridge.finished)
        return GLib.SOURCE_CONTINUE

    def set_active(self, active):
        self.sign_in.set_sensitive(not active)
        self.stop_button.set_sensitive(active)
        for field in [*self.profile_fields, self.identity, self.account, self.password]:
            field.set_sensitive(not active)
        self.profile_check.set_sensitive(not active)
        self.terminal_mode.set_sensitive(not active)
        self.catalog_mode.set_sensitive(not active)
        self.enable_download.set_sensitive(not active and self.catalog_mode.get_active())

    def start_session(self, *_):
        if self.session.phase is not Phase.IDLE or self.closing:
            return
        path = self.worker_detector()
        if path is None:
            self.password.set_text("")
            self.session_result.set_text(t("Установленный компонент сеанса недоступен.", "The installed session helper is unavailable."))
            return
        raw = bytearray()
        try:
            profile = ConnectionProfile.parse(*(field.get_text() for field in self.profile_fields))
            raw = bytearray(self.password.get_text(), "utf-8")
            account = self.account.get_text()
            frame = settings_frame(profile, self.identity.get_text(), account, len(raw))
        except (ProfileError, ValueError) as error:
            wipe(raw)
            if isinstance(error, ProfileError):
                self.profile_advanced.set_expanded(True)
            self.session_result.set_text(profile_feedback(str(error)) if isinstance(error, ProfileError) else session_settings_feedback(str(error)))
            return
        finally:
            self.password.set_text("")
        attempt = self.session.begin()
        association=None
        if self.history_enabled and self.applied_profile is not None:
            try:
                draft=RouteDraft(profile.host,profile.tcp,profile.udp,profile.spa)
                if self.applied_profile[1]==draft:association=self.applied_profile
            except MetadataError:pass  # Optional UI metadata never blocks sign-in.
        self.history_attempt=(attempt,association)
        self.hold()
        self.set_active(True)
        self.session_result.set_text(t("Вход…", "Signing in…"))
        self.catalog_active = self.catalog_mode.get_active()
        self.disconnect_after_download = False
        self.download_outcome_at_disconnect = ""
        self.download_pane.reset(None)
        self.download_pane.set_upload_support(False)
        self.download_pane.hide()
        self.catalog_context = None
        if self.catalog_active:
            host = f"[{profile.host}]" if ":" in profile.host else profile.host
            self.catalog_context = (attempt, f"{host}:{profile.tcp}",
                                    display_bytes(account.encode("utf-8")))
        self.clear_catalog_connection()
        self.terminal_active = self.terminal_mode.get_active() and not self.catalog_active
        self.catalog_pane.clear()
        self.catalog_pane.set_busy(self.catalog_active)
        self.catalog_panel.hide()
        if self.catalog_active:
            self.catalog_note.set_text(t("Ожидание входа. Каталог не открыт.", "Waiting for sign-in. No directory is open."))
        self.terminal_requested = False
        self.terminal_received = False
        self.terminal_utf8 = codecs.getincrementaldecoder("utf-8")("replace")
        self.terminal_view.get_buffer().set_text("")
        self.terminal_follow = True
        self.terminal_latest.set_sensitive(False)
        self.terminal_controls(False, False)
        self.terminal_panel.set_visible(self.terminal_active)
        if self.terminal_active:
            self.terminal_note.set_text(t("Ожидание входа. Терминал не открыт.", "Waiting for sign-in. No terminal is open."))
        try:
            if self.terminal_active:
                self.worker = TerminalBridge(frame, raw, worker_detector=lambda: path)
                GLib.timeout_add(25, self.poll_terminal, attempt, self.worker)
            elif self.catalog_active:
                implementation = WritableFilesBridge if self.enable_download.get_active() else CatalogBridge
                self.worker = implementation(frame, raw, worker_detector=lambda: path)
                GLib.timeout_add(25, self.poll_catalog, attempt, self.worker)
            else:
                self.worker = Worker(path, frame, raw,
                    lambda: GLib.idle_add(self.session_authenticated, attempt),
                    lambda result: GLib.idle_add(self.session_finished, attempt, result))
        except (OSError, RuntimeError):
            wipe(raw)
            self.session_finished(attempt, "worker-unavailable")

    def record_connection_history(self,attempt):
        snapshot=self.history_attempt
        if snapshot is None or snapshot[0]!=attempt:return
        self.history_attempt=None
        if not self.history_enabled:return
        ident,route=snapshot[1] or (None,None)
        try:
            book=self.metadata_store.load()
            updated=book.record(ident,route,time.time_ns()//1_000_000)
            confirmed=self.metadata_store.save(updated,expected=book)
        except MetadataError:confirmed=False
        if not confirmed:self.session_result.set_text(self.session_result.get_text()+" · "+t("История не подтверждена.","History not confirmed."))

    def session_authenticated(self, attempt):
        if self.session.authenticated(attempt) and self.window is not None:
            self.session_result.set_text(t("Вход выполнен. Обе идентичности сервера проверены.", "Signed in. Both server identities were verified."))
            self.record_connection_history(attempt)
        return GLib.SOURCE_REMOVE

    def session_finished(self, attempt, result):
        was_stopping = self.session.phase is Phase.STOPPING
        if not self.session.stopped(attempt):
            return GLib.SOURCE_REMOVE
        if self.history_attempt is not None and self.history_attempt[0]==attempt:self.history_attempt=None
        self.worker = None
        self.catalog_context = None
        self.clear_catalog_connection()
        self.local_catalog.reset(False)
        if self.download_pane.active:
            self.download_outcome_at_disconnect = UPLOAD_UNKNOWN if self.download_pane.sending else UNKNOWN
        self.download_pane.reset(None)
        self.download_pane.set_upload_support(False)
        self.download_pane.hide()
        self.release()
        if self.window is not None:
            if self.closing:
                self.window.destroy()
            else:
                messages = {
                    "invalid-settings": t("Проверьте настройки подключения.", "Check the connection settings."),
                    "identity-unavailable": t("Не удалось загрузить папку идентификации устройства.", "Could not load the device identity folder."),
                    "connection-failed": t("Не удалось подключиться или проверить закреплённые ключи.", "Could not connect or verify the pinned keys."),
                    "profile-store-unavailable": t("Не удалось прочитать или сохранить локальный профиль безопасности этой идентичности. Обратитесь к администратору; не удаляйте профиль безопасности.", "Could not read or save this identity’s local security profile. Ask your administrator to check the identity folder; do not delete the security profile."),
                    "authentication-failed": t("Вход не выполнен или истекло время ожидания.", "Sign-in failed or timed out."),
                    "stopped-locally": t("Остановлено локально. Очистка на сервере не подтверждена.", "Stopped locally. Server cleanup was not confirmed."),
                    "session-ended": t("Сеанс завершён.", "The session ended."),
                }
                if was_stopping:
                    result = "stopped-locally"
                message = messages.get(result, t("Компонент сеанса не смог завершить запрос.", "The session helper could not complete the request."))
                if self.download_outcome_at_disconnect:
                    message += " " + self.download_outcome_at_disconnect
                self.session_result.set_text(message)
                self.set_active(False)
                self.terminal_controls(False, False)
                self.catalog_pane.clear()
                self.workspace_stack.set_visible_child_name("connection")
                self.catalog_panel.hide()
        return GLib.SOURCE_REMOVE

    def clear_catalog_connection(self):
        self.catalog_connection.set_text("")
        self.catalog_connection.set_tooltip_text(None)

    def stop_session(self, *_):
        self.download_pane.close_picker()
        if self.download_pane.active and self.session.phase is Phase.CONNECTED:
            self.disconnect_after_download = True
            self.catalog_stop.set_sensitive(False)
            self.download_pane.request_cancel()
            self.catalog_note.set_text(t("Закрытие после ответа на отмену…", "Closing after cancellation result…"))
            return
        if self.session.request_stop() is not None:
            self.stop_button.set_sensitive(False)
            self.terminal_controls(False, False)
            self.catalog_pane.set_busy(True)
            self.catalog_stop.set_sensitive(False)
            if self.catalog_active:
                self.clear_catalog_connection()
                self.local_catalog.reset(False)
                self.catalog_note.set_text(t("Отключение…", "Disconnecting…"))
            self.session_result.set_text(t("Локальная остановка…", "Stopping locally…"))
            if self.worker is not None:
                self.worker.stop()

    def close_window(self, *_):
        if (self.local_files_window is not None and
                self.local_files_window.defer_close_for_local_copy()):
            return True
        if self.session.phase is Phase.IDLE:
            return False
        self.closing = True
        self.stop_session()
        return True

    def destroy_window(self, *_):
        self.window = None
        if self.worker is not None:
            self.session.request_stop()
            self.worker.stop()
        self.closing = False

    @staticmethod
    def add_label(parent, text, selectable=False):
        result = Gtk.Label(label=text, xalign=0, wrap=True, selectable=selectable)
        parent.pack_start(result, False, False, 0)
        return result

    def show_local_files(self, *_):
        if self.window is None:
            return
        if self.local_files_window is not None:
            self.local_files_window.present()
            return
        local = LocalFilesWindow(self.window, LOGO)
        self.local_files_window = local
        local.connect("destroy", lambda *_: setattr(self, "local_files_window", None))
        local.show_all()
        local.present()

    def show_layout_demo(self, *_):
        if self.window is None:
            return
        if self.layout_demo is not None:
            self.layout_demo.present()
            return
        demo = LayoutDemo(parent=self.window, initial_visible=False)
        self.layout_demo = demo
        demo.connect("destroy", lambda *_: setattr(self, "layout_demo", None))
        demo.show_all()
        demo.present()

    def show_preferences(self, *_):
        if self.preferences_dialog is not None:
            self.preferences_dialog.present()
            return
        def saved(value):
            self.saved_preferences = value
            self.preference_error = False
        dialog=LocalPreferencesDialog(self.window,self.saved_preferences,self.preference_store,saved,self.preference_error)
        self.preferences_dialog=dialog
        dialog.connect("destroy",lambda *_:setattr(self,"preferences_dialog",None))
        dialog.show_all()

    def show_about(self, *_):
        if self.about_dialog:
            self.about_dialog.present()
            return
        logo = GdkPixbuf.Pixbuf.new_from_file_at_scale(str(LOGO), 96, 96, True)
        dialog = Gtk.Dialog(title=t("О программе", "About"), transient_for=self.window,
                            modal=True, destroy_with_parent=True)
        dialog.get_style_context().add_class("yrl-main-surface")
        dialog.set_default_size(360, 240)
        content = dialog.get_content_area()
        content.get_style_context().add_class("yrl-catalog-workspace")
        content.set_spacing(12)
        content.set_border_width(18)
        badge = Gtk.EventBox(halign=Gtk.Align.CENTER)
        badge.get_style_context().add_class("yrl-brand-tile")
        badge.add(Gtk.Image.new_from_pixbuf(logo))
        content.pack_start(badge, False, False, 0)
        content.pack_start(Gtk.Label(label=NAME, selectable=True), False, False, 0)
        content.pack_start(Gtk.Label(label=t("YRL · Linux · предварительная версия", "YRL · Linux Desktop Preview"), wrap=True), False, False, 0)
        dialog.get_action_area().get_style_context().add_class("yrl-catalog-workspace")
        dialog.add_button(t("Закрыть", "Close"), Gtk.ResponseType.CLOSE)
        dialog.set_default_response(Gtk.ResponseType.CLOSE)
        self.about_dialog = dialog
        dialog.connect("response", lambda widget, _: widget.destroy())
        dialog.connect("destroy", lambda *_: setattr(self, "about_dialog", None))
        dialog.show_all()
        dialog.present()

    def check_client(self, *_):
        window = self.window
        self.check.set_sensitive(False)
        self.result.set_text(t("Проверка установленного CLI…", "Checking the installed CLI…"))

        def worker():
            try:
                info = inspect_managed_client()
                message = build_feedback(info)
            except BuildInfoError as error:
                message = build_error_feedback(str(error))

            def finish():
                if self.window is window:
                    self.result.set_text(message)
                    self.check.set_sensitive(True)
                return GLib.SOURCE_REMOVE
            GLib.idle_add(finish)

        threading.Thread(target=worker, name="yrl-build-info").start()


if __name__ == "__main__":
    if not Gtk.init_check()[0]:
        sys.exit("YRL Desktop Preview requires a graphical GTK session.")
    sys.exit(Desktop().run(sys.argv))
