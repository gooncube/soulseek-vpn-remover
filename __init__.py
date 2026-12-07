# Netify IP Ban - bootloader.  This file never changes between versions.
#
# It does three things:
#   1. Verifies runtime.py against the SHA-256 stored in runtime.sha256 and, if it
#      matches, loads it as the real plugin.  If runtime.py is missing, damaged or
#      modified, nothing from it is executed: the plugin starts in SAFE MODE and
#      offers to repair it.
#   2. Shortly after startup, compares runtime.version with the last line of the
#      "manifest" file on GitHub and offers to install the newest runtime if they differ.
#   3. Installs/repairs the runtime: fetches <version>/runtimehash.sha256, writes it to
#      runtime.sha256, writes the version to runtime.version, erases runtime.py, then
#      writes the freshly downloaded <version>/runtime.py.  If this is interrupted,
#      the hash no longer matches and the next start offers a repair.
#
# Manual commands (also the fallback if popups aren't available):
#   /vpupdate        check for a newer version and ask
#   /vpupdate yes    check and install without asking
#   /vprepair        re-download the installed version's runtime

import hashlib
import os
import re
import sys
import threading
import types
import urllib.error
import urllib.parse
import urllib.request

from pynicotine.pluginsystem import BasePlugin

HERE = os.path.dirname(os.path.abspath(__file__))
RUNTIME_PATH = os.path.join(HERE, "runtime.py")
HASH_PATH = os.path.join(HERE, "runtime.sha256")
VERSION_PATH = os.path.join(HERE, "runtime.version")

MANIFEST_REPO = "gooncube/soulseek-vpn-remover-versions-checkup"
MANIFEST_FILE = "manifest"
RUNTIME_REPO = "gooncube/soulseek-vpn-remover"
BRANCHES = ("HEAD", "main", "master")
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
TIMEOUT = 20
MAX_BYTES = 5 * 1024 * 1024
STARTUP_DELAY = 8   # seconds, so the main window exists before any popup

_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$")
_state = {"update_prompted": False, "repair_prompted": False, "busy": False}


# ----------------------------------------------------------------- helpers

def _read(path):
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError:
        return None


def _read_text(path):
    data = _read(path)
    return data.decode("utf-8", errors="replace").strip() if data is not None else None


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def _write_atomic(path, data):
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _fetch_raw(repo, path):
    """Returns (bytes, error); bytes is None on failure."""
    last = "no response"
    for branch in BRANCHES:
        url = "https://raw.githubusercontent.com/%s/%s/%s" % (
            repo, branch, urllib.parse.quote(path, safe="/"))
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                data = resp.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                return None, "file too large"
            return data, None
        except urllib.error.HTTPError as e:
            last = "HTTP %s on %s" % (e.code, url)
        except Exception as e:
            return None, "%s: %s" % (type(e).__name__, e)
    return None, last


def _fetch_latest_version():
    data, err = _fetch_raw(MANIFEST_REPO, MANIFEST_FILE)
    if data is None:
        return None, "could not fetch manifest (%s)" % err
    lines = [x.strip() for x in data.decode("utf-8", errors="replace").splitlines() if x.strip()]
    if not lines or not _VERSION_RE.match(lines[-1]):
        return None, "manifest is empty or its last line is not a version number"
    return lines[-1], None


def _main(fn, *args):
    """Run fn on the GUI/main thread when possible."""
    try:
        from pynicotine.events import events
        events.invoke_main_thread(fn, *args)
        return
    except Exception:
        pass
    try:
        from gi.repository import GLib

        def once():
            fn(*args)
            return False
        GLib.idle_add(once)
        return
    except Exception:
        pass
    fn(*args)


def _say(p, text):
    try:
        p.log("%s", (text,))
    except Exception:
        pass


def _out(p, text):
    try:
        p.output(text)
    except Exception:
        _say(p, text)


def _show_dialog(p, title, message, buttons, callback):
    """Shows a Nicotine+ popup. buttons = [(label, key)]; callback(key) gets the
    chosen key. Returns False if no popup could be shown (caller falls back to text)."""
    try:
        try:
            from pynicotine.gtkgui.widgets.dialogs import OptionDialog   # Nicotine+ 3.3+
        except ImportError:
            from pynicotine.gtkgui.dialogs import OptionDialog           # Nicotine+ 3.2
    except Exception:
        return False

    parent = None
    for expr in (lambda: p.core.application.window,
                 lambda: p.frame.window,
                 lambda: p.frame.MainWindow):
        try:
            parent = expr()
            if parent is not None:
                break
        except Exception:
            parent = None

    for style in ("str", "int"):
        ids = {}
        btns = []
        for i, (label, key) in enumerate(buttons):
            rid = key if style == "str" else i + 1
            ids[rid] = key
            ids[str(rid)] = key
            btns.append((label, rid))

        def cb(*args, _ids=ids):
            rid = args[1] if len(args) > 1 else (args[0] if args else None)
            callback(_ids.get(rid) or _ids.get(str(rid)))

        try:
            dialog = OptionDialog(parent=parent, title=title, message=message,
                                  callback=cb, buttons=btns)
            (getattr(dialog, "present", None) or dialog.show)()
            return True
        except Exception:
            continue
    return False


# ------------------------------------------------------- install / repair

def _install(version):
    """Returns (ok, message). Nothing on disk changes unless the download verified."""
    if not _VERSION_RE.match(version or ""):
        return False, "invalid version string"
    raw, err = _fetch_raw(RUNTIME_REPO, "%s/runtimehash.sha256" % version)
    if raw is None:
        return False, "could not fetch runtimehash.sha256 for %s (%s)" % (version, err)
    digest = raw.decode("ascii", errors="replace").strip().lower()
    if not _HASH_RE.match(digest):
        return False, "runtimehash.sha256 for %s is not a single SHA-256 hash" % version
    data, err = _fetch_raw(RUNTIME_REPO, "%s/runtime.py" % version)
    if data is None:
        return False, "could not download runtime.py for %s (%s)" % (version, err)
    if _sha256(data) != digest:
        return False, ("downloaded runtime.py for %s does not match its published hash; "
                       "nothing was changed" % version)
    try:
        _write_atomic(HASH_PATH, (digest + "\n").encode("ascii"))
        _write_atomic(VERSION_PATH, (version + "\n").encode("utf-8"))
        try:
            os.remove(RUNTIME_PATH)
        except FileNotFoundError:
            pass
        _write_atomic(RUNTIME_PATH, data)
    except OSError as e:
        return False, "writing files failed (%s); run /vprepair" % e
    return True, ""


def _install_thread(p, version, label):
    try:
        if not version:
            version, err = _fetch_latest_version()
            if not version:
                _main(_finish, p, False, label, err)
                return
        ok, msg = _install(version)
        _main(_finish, p, ok, label, msg if not ok else version)
    finally:
        _state["busy"] = False


def _start_install(p, version, label):
    if _state["busy"]:
        _out(p, "Netify IP Ban: an install/repair is already running")
        return
    _state["busy"] = True
    _out(p, "Netify IP Ban: downloading runtime...")
    threading.Thread(target=_install_thread, args=(p, version, label), daemon=True).start()


def _finish(p, ok, label, detail):
    if ok:
        text = ("%s complete: runtime version %s is installed.\n\nRestart Nicotine+ (or disable "
                "and re-enable the plugin) to load it." % (label, detail))
    else:
        text = "%s FAILED: %s" % (label, detail)
    _out(p, "Netify IP Ban: " + text.replace("\n\n", " "))
    _show_dialog(p, "Netify IP Ban", text, [("OK", "ok")], lambda key: None)


# ------------------------------------------------------------ prompts

def _prompt_update(p, local, latest):
    if _state["update_prompted"]:
        return
    _state["update_prompted"] = True
    text = ("A different version of Netify IP Ban is available.\n\nInstalled: %s\nLatest: %s\n\n"
            "Install the latest version now?" % (local or "unknown", latest))

    def answer(key):
        if key == "yes":
            _start_install(p, latest, "Update")

    if not _show_dialog(p, "Netify IP Ban update", text,
                        [("Update now", "yes"), ("Not now", "no")], answer):
        _out(p, "Netify IP Ban: version %s is available (installed: %s). "
                "Type /vpupdate yes to install it." % (latest, local or "unknown"))


def _prompt_repair(p, reason):
    if _state["repair_prompted"]:
        return
    _state["repair_prompted"] = True
    text = ("The Netify IP Ban runtime script is damaged, missing or has been modified, so it "
            "was NOT loaded.\n\nReason: %s\n\nRepair it now by re-downloading it?" % reason)

    def answer(key):
        if key == "yes":
            _start_install(p, _read_text(VERSION_PATH) if _valid_local_version() else None, "Repair")

    if not _show_dialog(p, "Netify IP Ban runtime problem", text,
                        [("Repair now", "yes"), ("Not now", "no")], answer):
        _out(p, "Netify IP Ban: runtime not loaded (%s). Type /vprepair to repair it." % reason)


def _valid_local_version():
    v = _read_text(VERSION_PATH)
    return bool(v and _VERSION_RE.match(v))


def _check_update(p, interactive=False, auto_install=False):
    latest, err = _fetch_latest_version()
    if latest is None:
        if interactive:
            _main(_out, p, "Netify IP Ban: update check failed: " + err)
        return
    local = _read_text(VERSION_PATH)
    if latest == local:
        if interactive:
            _main(_out, p, "Netify IP Ban: version %s is the latest" % local)
        return
    if auto_install:
        _main(_start_install, p, latest, "Update")
    else:
        if interactive:
            _state["update_prompted"] = False
        _main(_prompt_update, p, local, latest)


# ------------------------------------------------------------ commands

def _install_commands(p):
    if not isinstance(getattr(p, "commands", None), dict):
        p.commands = {}

    def vpupdate(args="", **kwargs):
        yes = str(args or "").strip().lower() in ("yes", "y")
        threading.Thread(target=_check_update, args=(p, True, yes), daemon=True).start()

    def vprepair(args="", **kwargs):
        _start_install(p, _read_text(VERSION_PATH) if _valid_local_version() else None, "Repair")

    p.commands["vpupdate"] = {"callback": vpupdate, "parameters": ["[yes]"],
                              "description": "Check for a newer Netify IP Ban runtime ('yes' installs it)"}
    p.commands["vprepair"] = {"callback": vprepair, "parameters": [],
                              "description": "Re-download the installed Netify IP Ban runtime"}


def _start_update_timer(p):
    t = threading.Timer(STARTUP_DELAY, _check_update, args=(p, False, False))
    t.daemon = True
    t.start()


# --------------------------------------------------------- boot sequence

def _local_state():
    """Returns (status, detail, runtime_bytes)."""
    data = _read(RUNTIME_PATH)
    if data is None:
        return "missing", "runtime.py is missing", None
    stored = (_read_text(HASH_PATH) or "").lower()
    if not _HASH_RE.match(stored):
        return "nohash", "the stored SHA-256 (runtime.sha256) is missing or invalid", None
    actual = _sha256(data)
    if actual != stored:
        return "corrupt", "SHA-256 mismatch (expected %s..., found %s...)" % (stored[:12], actual[:12]), None
    return "ok", "", data


def _load_runtime(data):
    module = types.ModuleType("netify_ip_ban_runtime")
    module.__file__ = RUNTIME_PATH
    code = compile(data, RUNTIME_PATH, "exec")
    sys.modules[module.__name__] = module
    exec(code, module.__dict__)
    return module.Plugin


class SafeModePlugin(BasePlugin):
    """Loaded instead of the runtime when it can't be trusted or fails to load."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.commands = {}
        _install_commands(self)
        _say(self, "Netify IP Ban SAFE MODE (no IP checking): " + _BOOT_DETAIL)
        t = threading.Timer(STARTUP_DELAY, _main, args=(_prompt_repair, self, _BOOT_DETAIL))
        t.daemon = True
        t.start()


_BOOT_STATUS, _BOOT_DETAIL, _BOOT_DATA = _local_state()
_RuntimePlugin = None
if _BOOT_STATUS == "ok":
    try:
        _RuntimePlugin = _load_runtime(_BOOT_DATA)
    except Exception as _e:
        _BOOT_STATUS = "broken"
        _BOOT_DETAIL = "runtime failed to load: %s: %s" % (type(_e).__name__, _e)


def _build_plugin_class(base):
    class Plugin(base):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            try:
                _install_commands(self)
                _say(self, "Netify IP Ban runtime version %s loaded" % (_read_text(VERSION_PATH) or "?"))
                _start_update_timer(self)
            except Exception:
                pass
    return Plugin


Plugin = _build_plugin_class(_RuntimePlugin) if _RuntimePlugin else SafeModePlugin
