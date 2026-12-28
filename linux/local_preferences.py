"""App-local language/theme preferences, never credentials or connection data."""
from dataclasses import dataclass
import json
import os
from pathlib import Path
import secrets
import stat

LANGUAGES = ('system', 'ru', 'en')
THEMES = ('default', 'dark', 'light')
MAX_BYTES = 4096


class PreferencesError(ValueError):
    """Fixed local diagnostic without paths or user values."""


@dataclass(frozen=True)
class Preferences:
    language: str = 'system'
    theme: str = 'default'

    def __post_init__(self):
        if self.language not in LANGUAGES or self.theme not in THEMES:
            raise PreferencesError('unsupported UI preference')


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise PreferencesError('duplicate UI preference')
        result[key] = value
    return result


def decode(raw):
    if len(raw) > MAX_BYTES:
        raise PreferencesError('UI preferences too large')
    try:
        value = json.loads(raw, object_pairs_hook=_pairs)
        if (type(value) is not dict or set(value) != {'version', 'language', 'theme'} or
                type(value['version']) is not int or value['version'] != 1 or
                type(value['language']) is not str or type(value['theme']) is not str):
            raise PreferencesError('invalid UI preferences')
        return Preferences(value['language'], value['theme'])
    except (UnicodeError, ValueError, TypeError) as error:
        raise PreferencesError('invalid UI preferences') from None


def _regular(info):
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1 or
            info.st_mode & 0o022):
        raise PreferencesError('UI preferences file unavailable')


def _stamp(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


class PreferenceStore:
    def __init__(self, path):
        self.path = Path(path)

    @classmethod
    def default(cls):
        root = os.environ.get('XDG_CONFIG_HOME', '')
        root = Path(root) if root and Path(root).is_absolute() else Path.home() / '.config'
        return cls(root / 'yrl' / 'ui-preferences.json')

    def _directory(self, create=False):
        if create:
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(self.path.parent, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY | os.O_CLOEXEC)
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or info.st_mode & 0o022:
            os.close(fd)
            raise PreferencesError('UI preferences directory unavailable')
        return fd

    def load(self):
        parent = file = None
        try:
            try:
                parent = self._directory()
            except FileNotFoundError:
                return Preferences()
            try:
                file = os.open(self.path.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
                               dir_fd=parent)
            except FileNotFoundError:
                return Preferences()
            initial = os.fstat(file); _regular(initial)
            if initial.st_size > MAX_BYTES:
                raise PreferencesError('UI preferences too large')
            with os.fdopen(file, 'rb', closefd=False) as stream:
                raw = stream.read(MAX_BYTES + 1)
            if _stamp(os.fstat(file)) != _stamp(initial):
                raise PreferencesError('UI preferences changed while reading')
            return decode(raw)
        except OSError:
            raise PreferencesError('UI preferences unavailable') from None
        finally:
            if file is not None: os.close(file)
            if parent is not None: os.close(parent)

    def save(self, preferences):
        """Explicit replacement of this app-owned file only. False = published,
        but directory sync was not confirmed. No automatic retry."""
        if not isinstance(preferences, Preferences):
            raise PreferencesError('invalid UI preferences')
        raw = (json.dumps({'version': 1, 'language': preferences.language, 'theme': preferences.theme},
                          sort_keys=True) + '\n').encode('ascii')
        parent = None; stage = None; staged = False; published = False
        def existing():
            try: info = os.stat(self.path.name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError: return None
            _regular(info); return _stamp(info)
        try:
            parent = self._directory(create=True)
            before = existing()
            stage = '.yrl-ui-' + secrets.token_hex(16)
            fd = os.open(stage, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600, dir_fd=parent)
            staged = True
            with os.fdopen(fd, 'wb') as stream:
                stream.write(raw); stream.flush(); os.fsync(stream.fileno())
            if existing() != before:
                raise PreferencesError('UI preferences changed before saving')
            os.replace(stage, self.path.name, src_dir_fd=parent, dst_dir_fd=parent)
            staged = False; published = True
            os.fsync(parent)
            return True
        except OSError:
            if published: return False
            raise PreferencesError('UI preferences not confirmed') from None
        finally:
            try:
                if staged: os.unlink(stage, dir_fd=parent)
            except OSError:
                raise PreferencesError('UI preferences cleanup not confirmed') from None
            finally:
                if parent is not None: os.close(parent)
