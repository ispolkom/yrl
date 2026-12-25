"""Local file-manager UI strings. No source names or paths are translated."""
import os

_language_override = None
_theme_override = None


def apply_presentation_preferences(preferences):
    """Call at app entry before importing modules with localized labels."""
    global _language_override, _theme_override
    _language_override = None if preferences.language == 'system' else preferences.language
    _theme_override = None if preferences.theme == 'default' else preferences.theme


def english(language=None):
    value = language if language is not None else (_language_override or os.environ.get('LC_ALL') or os.environ.get('LC_MESSAGES') or os.environ.get('LANG') or '')
    return value.lower().split('.', 1)[0].split('_', 1)[0].split('-', 1)[0] == 'en'


def t(ru, en, *, language=None):
    return en if english(language) else ru


# Explicit process-local appearance; retain dark as the established default.
# Desktop HighContrast is handled before applying either application palette.
LIGHT_PALETTE = {
    "#0D1117": "#F5F7FA", "#161B22": "#FFFFFF", "#E6EDF3": "#18242E",
    "#707E8F": "#657789", "#A6B0BD": "#4C5966", "#00D4AA": "#00796B",
    "#121922": "#FDFEFF", "#203841": "#CDEEE7", "#33E0C0": "#15433B",
    "#304152": "#DFE6EC", "#627285": "#657789",
}


def presentation_css(dark_css, theme=None):
    value = (_theme_override or os.environ.get("YRL_THEME", "dark")) if theme is None else theme
    if value.lower() != "light":
        return dark_css
    # Replace only known palette literals. No user-supplied CSS or path.
    for dark, light in LIGHT_PALETTE.items():
        dark_css = dark_css.replace(dark.encode("ascii"), light.encode("ascii"))
    return dark_css


def profile_feedback(message, *, language=None):
    """Translate only fixed offline syntax diagnostics; never echo input."""
    translations = {"Enter a host name or IP address, without a scheme, port or path.":
                    "Укажите имя узла или IP-адрес без схемы, порта и пути."}
    for role in ("TCP", "UDP", "SPA"):
        translations[f"{role} port must be from 1 to 65535."] = f"Порт {role}: допустимы значения от 1 до 65535."
    for role in ("Gatekeeper", "Executor"):
        translations[f"{role} public key must have exactly 64 hexadecimal digits."] = f"Открытый ключ {role}: ровно 64 шестнадцатеричных символа."
    if message not in translations:
        return t("Недопустимый формат настроек.", "Invalid settings format.", language=language)
    return t(translations[message], message, language=language)


def build_feedback(info, *, language=None):
    """Localized labels; source revision and digests are literal metadata."""
    state = t("подтверждена чистая версия", "clean", language=language) if info.clean else t("чистота не подтверждена", "not confirmed clean", language=language)
    return t(f"Версия: {info.version}\nЦелевая платформа: {info.target}\nИсходники: {info.revision} ({state})\nCargo.lock SHA-256: {info.lock}\nСведения сообщены CLI. Политика и доверие сервера не проверены.",
             f"Version: {info.version}\nTarget: {info.target}\nSource: {info.revision} ({state})\nCargo.lock SHA-256: {info.lock}\nReported by this CLI. Server policy and trust were not checked.", language=language)


def build_error_feedback(message, *, language=None):
    translations = {
        "The build information exceeds the size limit.": "Сведения о сборке превышают допустимый размер.",
        "The CLI did not return recognized Linux client metadata.": "CLI не вернул распознаваемые сведения о клиенте Linux.",
        "The managed YRL CLI is not installed.": "Управляемый CLI YRL не установлен.",
        "The managed YRL CLI could not start.": "Не удалось запустить управляемый CLI YRL.",
        "The CLI did not finish in time.": "CLI не завершил проверку вовремя.",
        "The CLI could not report its build information.": "CLI не смог сообщить сведения о сборке.",
    }
    if message not in translations:
        return t("Не удалось получить сведения о сборке.", "Could not inspect build information.", language=language)
    return t(translations[message], message, language=language)


def session_settings_feedback(message, *, language=None):
    fixed={"Choose an absolute identity folder and check the account and password lengths.": "Укажите абсолютный путь к папке идентификации и проверьте длину имени и пароля.",
           "Connection settings are too long.": "Настройки подключения превышают допустимый размер."}
    if message not in fixed:return t("Недопустимый формат настроек входа.", "Invalid sign-in settings.",language=language)
    return t(fixed[message],message,language=language)
