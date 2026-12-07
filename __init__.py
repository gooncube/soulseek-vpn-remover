# Soulseek VPN Remover - bootloader.  This file never changes between versions.
#
# Installing: copy ONLY this file and PLUGININFO into a folder in Nicotine+'s plugins
# directory and enable the plugin.  On first start it offers to download everything
# else itself (runtime.py, runtime.sha256, runtime.version) and then restarts Nicotine+.
#
# What it does:
#   1. Verifies runtime.py against the SHA-256 stored in runtime.sha256 and, if it
#      matches, loads it as the real plugin.  If runtime.py is missing, damaged or
#      modified, nothing from it is executed: the plugin starts in SAFE MODE and
#      offers to install/repair it.
#   2. Shortly after startup, compares runtime.version with the last line of the
#      "manifest" file on GitHub and offers to install the newest runtime if they differ.
#   3. Installs/repairs the runtime: fetches <version>/runtimehash.sha256, writes it to
#      runtime.sha256, writes the version to runtime.version, erases runtime.py, then
#      writes the freshly downloaded <version>/runtime.py, then restarts Nicotine+.
#      If this is interrupted, the hash no longer matches and the next start offers
#      a repair.  Progress is reported in the Nicotine+ log while it runs.
#
# Debugging: every step, URL, HTTP status, hash and error is written to Nicotine+'s
# debug log (enable debug logging in Nicotine+) and to DEBUG_FILE below.
#
# Manual commands (also the fallback if popups aren't available):
#   /vpupdate        check for a newer version and ask
#   /vpupdate yes    check and install without asking
#   /vprepair        install/re-download the runtime (this is also the first-time install)

import hashlib
import os
import re
import subprocess
import sys
import threading
import time
import traceback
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
STARTUP_DELAY = 8       # seconds, so the main window exists before any popup
AUTO_RESTART = True     # restart Nicotine+ after a successful install/update/repair
RESTART_DELAY = 5       # seconds between the "restarting" status and the restart

DEBUG_FILE = os.path.join(os.path.expanduser("~"), "nicotine_soulseek_vpn_remover_bootloader_debug.log")

_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$")
_state = {"update_prompted": False, "repair_prompted": False, "busy": False}
_dbg_lock = threading.Lock()
_plugin_ref = [None]


def _dbg_ui(line):
    try:
        from pynicotine.logfacility import log
        log.add_debug(line)
        return
    except Exception:
        pass
    p = _plugin_ref[0]
    if p is not None:
        try:
            p.log("%s", (line,))
        except Exception:
            pass


def _dbg(text):
    """Debug echo: Nicotine+ debug log + DEBUG_FILE. Never raises."""
    line = "[Soulseek VPN Remover bootloader] " + str(text)
    try:
        with _dbg_lock:
            try:
                if os.path.getsize(DEBUG_FILE) > 1024 * 1024:
                    os.remove(DEBUG_FILE)
            except OSError:
                pass
            with open(DEBUG_FILE, "a", encoding="utf-8") as f:
                f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + line + "\n")
    except Exception:
        pass
    try:
        if threading.current_thread() is threading.main_thread():
            _dbg_ui(line)
        else:
            _main(_dbg_ui, line)
    except Exception:
        pass


def _dbg_file_only(text):
    try:
        with _dbg_lock, open(DEBUG_FILE, "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + "[Soulseek VPN Remover bootloader] " + text + "\n")
    except Exception:
        pass


def _dbg_exc(what):
    _dbg("%s: %s" % (what, traceback.format_exc().strip().replace("\n", " | ")))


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


def _size(n):
    return "%.1f KB" % (n / 1024.0)


def _fetch_raw(repo, path, progress=None):
    """Returns (bytes, error); bytes is None on failure. progress(got, total) is
    called while downloading (total is 0 if the server doesn't say)."""
    last = "no response"
    for branch in BRANCHES:
        url = "https://raw.githubusercontent.com/%s/%s/%s" % (
            repo, branch, urllib.parse.quote(path, safe="/"))
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        started = time.time()
        _dbg("GET %s" % url)
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                try:
                    total = int(resp.headers.get("Content-Length") or 0)
                except (ValueError, AttributeError):
                    total = 0
                _dbg("  response: HTTP %s, Content-Length %s, final URL %s"
                     % (getattr(resp, "status", "?"), total or "unknown",
                        getattr(resp, "geturl", lambda: url)()))
                chunks, got = [], 0
                while True:
                    chunk = resp.read(8192)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    got += len(chunk)
                    if got > MAX_BYTES:
                        _dbg("  aborted: file larger than %d bytes" % MAX_BYTES)
                        return None, "file too large"
                    if progress:
                        progress(got, total)
            _dbg("  OK: %d bytes in %.2fs" % (got, time.time() - started))
            return b"".join(chunks), None
        except urllib.error.HTTPError as e:
            try:
                body = e.read(200).decode("utf-8", errors="replace").replace("\n", " ")
            except Exception:
                body = ""
            last = "HTTP %s on %s" % (e.code, url)
            _dbg("  FAILED: HTTP %s %s, body: %r" % (e.code, e.reason, body))
        except Exception as e:
            _dbg("  FAILED: %s: %s" % (type(e).__name__, e))
            return None, "%s: %s" % (type(e).__name__, e)
    _dbg("  gave up on %s: %s" % (path, last))
    return None, last


def _fetch_latest_version():
    data, err = _fetch_raw(MANIFEST_REPO, MANIFEST_FILE)
    if data is None:
        return None, "could not fetch manifest (%s)" % err
    lines = [x.strip() for x in data.decode("utf-8", errors="replace").splitlines() if x.strip()]
    _dbg("manifest has %d version line(s), last line: %r" % (len(lines), lines[-1] if lines else None))
    if not lines or not _VERSION_RE.match(lines[-1]):
        return None, "manifest is empty or its last line is not a version number"
    return lines[-1], None


_noted = set()


def _note_once(key, text):
    if key not in _noted:
        _noted.add(key)
        _dbg_file_only(text)


def _main(fn, *args):
    """Run fn on the GUI/main thread when possible."""
    if threading.current_thread() is threading.main_thread():
        fn(*args)
        return
    try:
        from pynicotine.events import events
        events.invoke_main_thread(fn, *args)
        return
    except Exception as e:
        _note_once("events", "events.invoke_main_thread unavailable (%s: %s), trying GLib"
                   % (type(e).__name__, e))
    try:
        from gi.repository import GLib

        def once():
            fn(*args)
            return False
        GLib.idle_add(once)
        return
    except Exception as e:
        _note_once("glib", "GLib.idle_add unavailable (%s: %s), calling directly"
                   % (type(e).__name__, e))
    fn(*args)


def _main_checked(fn, *args):
    """Like _main, but if the main thread hasn't run fn within 3 seconds (dispatch not
    working in this Nicotine+ version), run it directly so the install never stalls."""
    if threading.current_thread() is threading.main_thread():
        fn(*args)
        return
    lock = threading.Lock()
    claimed = [False]

    def claim():
        with lock:
            if claimed[0]:
                return False
            claimed[0] = True
            return True

    def on_main():
        if claim():
            fn(*args)

    def watchdog():
        if claim():
            _dbg("main-thread dispatch of %s did not run within 3s; running it directly"
                 % getattr(fn, "__name__", fn))
            try:
                fn(*args)
            except Exception:
                _dbg_exc("direct run of %s failed" % getattr(fn, "__name__", fn))

    _main(on_main)
    t = threading.Timer(3.0, watchdog)
    t.daemon = True
    t.start()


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


def _status(p, text):
    """Progress/status line: always in the Nicotine+ log, and in command output too."""
    _say(p, "Soulseek VPN Remover: " + text)
    try:
        p.output("Soulseek VPN Remover: " + text)
    except Exception:
        pass


def _show_dialog(p, title, message, buttons, callback):
    """Shows a Nicotine+ popup. buttons = [(label, key)]; callback(key) gets the
    chosen key. Returns False if no popup could be shown (caller falls back to text)."""
    _dbg("popup requested: %r buttons=%s" % (title, [b[0] for b in buttons]))
    OptionDialog = None
    module_name = None
    for module_name in ("pynicotine.gtkgui.widgets.dialogs",   # Nicotine+ 3.3+
                        "pynicotine.gtkgui.dialogs"):          # Nicotine+ 3.2
        try:
            module = __import__(module_name, fromlist=["OptionDialog"])
            OptionDialog = module.OptionDialog
            _dbg("  using OptionDialog from %s" % module_name)
            break
        except Exception as e:
            _dbg("  %s unavailable: %s: %s" % (module_name, type(e).__name__, e))
    if OptionDialog is None:
        _dbg("  no OptionDialog class found, popups unavailable")
        return False

    parent = None
    for name, expr in (("core.application.window", lambda: p.core.application.window),
                       ("frame.window", lambda: p.frame.window),
                       ("frame.MainWindow", lambda: p.frame.MainWindow),
                       ("Gtk active window", lambda: __import__(
                           "gi.repository", fromlist=["Gtk"]).Gtk.Application.get_default().get_active_window())):
        try:
            parent = expr()
            if parent is not None:
                _dbg("  parent window found via %s" % name)
                break
        except Exception as e:
            _dbg("  parent via %s failed: %s: %s" % (name, type(e).__name__, e))
            parent = None
    if parent is None:
        _dbg("  no parent window found, trying without one")

    # Nicotine+ 3.3+ takes buttons as (response_id, label); older versions as (label, response_id).
    new_api = module_name == "pynicotine.gtkgui.widgets.dialogs"
    _dbg("  button tuple order: %s" % ("(response_id, label)" if new_api else "(label, response_id)"))
    for style in (("str",) if new_api else ("str", "int")):
        ids = {}
        btns = []
        for i, (label, key) in enumerate(buttons):
            rid = key if style == "str" else i + 1
            # whatever comes back (id or label) maps to our key
            ids[rid] = key
            ids[str(rid)] = key
            ids[label] = key
            btns.append((rid, label) if new_api else (label, rid))

        def cb(*args, _ids=ids):
            try:
                rid = args[1] if len(args) > 1 else (args[0] if args else None)
                key = _ids.get(rid) or _ids.get(str(rid))
                _dbg("popup button pressed: callback args=%r -> response %r -> key %r"
                     % (tuple(type(a).__name__ + ":" + repr(a)[:40] for a in args), rid, key))
                callback(key)
            except Exception:
                _dbg_exc("popup callback crashed")

        try:
            dialog = OptionDialog(parent=parent, title=title, message=message,
                                  callback=cb, buttons=btns)
            (getattr(dialog, "present", None) or dialog.show)()
            _dbg("  popup shown (button id style: %s)" % style)
            return True
        except Exception:
            _dbg_exc("  popup attempt with %s button ids failed" % style)
    _dbg("  all popup attempts failed")
    return False


# ---------------------------------------------------------------- restart

def _restart(p):
    """Restart Nicotine+. Returns True if a restart was started."""
    core = getattr(p, "core", None)
    native = getattr(core, "restart", None)
    _dbg("restart requested: core=%s, core.restart %s"
         % (type(core).__name__, "exists" if callable(native) else "does not exist"))
    if callable(native):
        try:
            native()
            _dbg("  core.restart() called")
            return True
        except Exception:
            _dbg_exc("  core.restart() failed")

    # Fallback: relaunch ourselves from a detached helper once this process has exited.
    # Not possible inside Flatpak (the sandbox dies with the main process) or in
    # frozen builds (sys.executable is the app, not a Python interpreter).
    if os.path.exists("/.flatpak-info") or getattr(sys, "frozen", False):
        _dbg("  cannot relaunch: running in Flatpak or a frozen build")
        return False
    quit_fn = getattr(core, "quit", None)
    if not callable(quit_fn):
        _dbg("  cannot relaunch: core.quit does not exist")
        return False

    argv = list(getattr(sys, "orig_argv", None) or ([sys.executable] + sys.argv))
    helper = (
        "import os, subprocess, sys, time\n"
        "pid = int(sys.argv[1]); argv = sys.argv[2:]\n"
        "if os.name == 'nt':\n"
        "    time.sleep(6)\n"
        "else:\n"
        "    end = time.time() + 20\n"
        "    while time.time() < end:\n"
        "        try:\n"
        "            os.kill(pid, 0)\n"
        "        except OSError:\n"
        "            break\n"
        "        time.sleep(0.3)\n"
        "    time.sleep(1)\n"
        "subprocess.Popen(argv, close_fds=True)\n"
    )
    kwargs = {}
    if os.name == "nt":
        kwargs["creationflags"] = 0x00000008 | 0x00000200   # DETACHED_PROCESS | NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True
    _dbg("  relaunching via helper process, command: %r" % (argv,))
    try:
        proc = subprocess.Popen([sys.executable, "-c", helper, str(os.getpid())] + argv,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, **kwargs)
    except Exception:
        _dbg_exc("  starting the relaunch helper failed")
        return False
    try:
        quit_fn()
        _dbg("  core.quit() called, helper will relaunch Nicotine+")
    except Exception:
        _dbg_exc("  core.quit() failed, cancelling relaunch")
        try:
            proc.kill()
        except Exception:
            pass
        return False
    return True


def _do_restart(p, text):
    _dbg("restart timer fired")
    if not _restart(p):
        _status(p, "could not restart automatically; please restart Nicotine+ yourself")
        _show_dialog(p, "Soulseek VPN Remover",
                     text + "\n\nNicotine+ could not be restarted automatically. "
                     "Please restart it yourself to load the new runtime.",
                     [("OK", "ok")], lambda key: None)


# ------------------------------------------------------- install / repair

def _install(version, status):
    """Returns (ok, message). Nothing on disk changes unless the download verified.
    status(text) reports progress."""
    _dbg("install of version %r started (plugin dir: %s)" % (version, HERE))
    if not _VERSION_RE.match(version or ""):
        _dbg("  rejected: invalid version string")
        return False, "invalid version string"

    status("installing version %s: fetching runtimehash.sha256..." % version)
    raw, err = _fetch_raw(RUNTIME_REPO, "%s/runtimehash.sha256" % version)
    if raw is None:
        return False, "could not fetch runtimehash.sha256 for %s (%s)" % (version, err)
    digest = raw.decode("ascii", errors="replace").strip().lower()
    _dbg("  published hash: %r" % digest[:80])
    if not _HASH_RE.match(digest):
        return False, "runtimehash.sha256 for %s is not a single SHA-256 hash" % version

    status("downloading runtime.py (version %s)..." % version)
    last = [0.0]

    def progress(got, total):
        now = time.time()
        if now - last[0] >= 1.0:
            last[0] = now
            if total:
                status("downloading runtime.py: %d%% (%s of %s)"
                       % (got * 100 // total, _size(got), _size(total)))
            else:
                status("downloading runtime.py: %s" % _size(got))

    data, err = _fetch_raw(RUNTIME_REPO, "%s/runtime.py" % version, progress)
    if data is None:
        return False, "could not download runtime.py for %s (%s)" % (version, err)
    status("downloaded runtime.py (%s), verifying SHA-256..." % _size(len(data)))
    actual = _sha256(data)
    _dbg("  downloaded %d bytes, sha256 %s, expected %s, %s"
         % (len(data), actual, digest, "MATCH" if actual == digest else "MISMATCH"))
    if actual != digest:
        _dbg("  mismatch details: ends with newline=%s, CRLF line endings=%d, first bytes=%r, last bytes=%r; "
             "the hash of what GitHub is serving is %s (put this in runtimehash.sha256 if the served "
             "file is the one you want)" % (data.endswith(b"\n"), data.count(b"\r\n"),
                                            data[:16], data[-16:], actual))
    if actual != digest:
        return False, ("downloaded runtime.py for %s does not match runtimehash.sha256 "
                       "(published %s..., actual %s...); nothing was changed"
                       % (version, digest[:12], actual[:12]))

    status("hash verified, writing files...")
    try:
        _write_atomic(HASH_PATH, (digest + "\n").encode("ascii"))
        _dbg("  wrote %s" % HASH_PATH)
        _write_atomic(VERSION_PATH, (version + "\n").encode("utf-8"))
        _dbg("  wrote %s" % VERSION_PATH)
        try:
            os.remove(RUNTIME_PATH)
            _dbg("  erased old %s" % RUNTIME_PATH)
        except FileNotFoundError:
            _dbg("  no old runtime.py to erase")
        _write_atomic(RUNTIME_PATH, data)
        _dbg("  wrote %s (%d bytes)" % (RUNTIME_PATH, len(data)))
    except OSError as e:
        _dbg_exc("  writing files failed")
        return False, "writing files failed (%s); run /vprepair" % e
    _dbg("install of version %s finished OK" % version)
    return True, ""


def _install_thread(p, version, label):
    def status(text):
        _main_checked(_status, p, text)

    try:
        if not version:
            status("checking the latest version...")
            version, err = _fetch_latest_version()
            if not version:
                _main_checked(_finish, p, False, label, err)
                return
        ok, msg = _install(version, status)
        _main_checked(_finish, p, ok, label, version if ok else msg)
    except Exception as e:
        _dbg_exc("%s thread crashed" % label)
        _main_checked(_finish, p, False, label, "%s: %s" % (type(e).__name__, e))
    finally:
        _state["busy"] = False
        _dbg("%s thread ended" % label)


def _start_install(p, version, label):
    if _state["busy"]:
        _dbg("install request ignored: one is already running")
        _status(p, "an install/repair is already running")
        return
    _state["busy"] = True
    _dbg("%s requested for version %r" % (label, version))
    _status(p, "%s started" % label.lower())
    threading.Thread(target=_install_thread, args=(p, version, label), daemon=True).start()


def _finish(p, ok, label, detail):
    _dbg("%s finished: ok=%s detail=%s" % (label, ok, detail))
    if not ok:
        text = "%s FAILED: %s" % (label, detail)
        _status(p, text)
        _show_dialog(p, "Soulseek VPN Remover", text, [("OK", "ok")], lambda key: None)
        return
    text = "%s complete: runtime version %s is installed." % (label, detail)
    if AUTO_RESTART:
        _status(p, "%s Restarting Nicotine+ in %d seconds..." % (text, RESTART_DELAY))
        t = threading.Timer(RESTART_DELAY, _main_checked, args=(_do_restart, p, text))
        t.daemon = True
        t.start()
    else:
        _status(p, text + " Restart Nicotine+ to load it.")
        _show_dialog(p, "Soulseek VPN Remover", text + "\n\nRestart Nicotine+ to load it.",
                     [("OK", "ok")], lambda key: None)


# ------------------------------------------------------------ prompts

def _valid_local_version():
    v = _read_text(VERSION_PATH)
    return bool(v and _VERSION_RE.match(v))


def _local_version_or_none():
    return _read_text(VERSION_PATH) if _valid_local_version() else None


def _is_fresh():
    """True when only __init__.py and PLUGININFO have been copied over."""
    return not any(os.path.exists(x) for x in (RUNTIME_PATH, HASH_PATH, VERSION_PATH))


def _prompt_update(p, local, latest):
    if _state["update_prompted"]:
        _dbg("update prompt skipped (already shown this session)")
        return
    _state["update_prompted"] = True
    _dbg("update prompt: installed %r, latest %r" % (local, latest))
    text = ("A different version of Soulseek VPN Remover is available.\n\nInstalled: %s\nLatest: %s\n\n"
            "Install the latest version now? Nicotine+ will restart when it finishes."
            % (local or "unknown", latest))

    def answer(key):
        if key == "yes":
            _start_install(p, latest, "Update")

    if not _show_dialog(p, "Soulseek VPN Remover update", text,
                        [("Update now", "yes"), ("Not now", "no")], answer):
        _status(p, "version %s is available (installed: %s). Type /vpupdate yes to install it."
                % (latest, local or "unknown"))


def _prompt_repair(p, reason):
    if _state["repair_prompted"]:
        _dbg("repair prompt skipped (already shown this session)")
        return
    _state["repair_prompted"] = True
    _dbg("install/repair prompt: fresh=%s reason=%s" % (_is_fresh(), reason))

    if _is_fresh():
        title = "Soulseek VPN Remover setup"
        text = ("Soulseek VPN Remover hasn't downloaded its runtime yet.\n\nDownload and install the "
                "latest version from GitHub now? Nicotine+ will restart when it finishes.")
        yes_label, label = "Install now", "Install"
        fallback = "runtime not installed yet. Type /vprepair to download and install it."
    else:
        title = "Soulseek VPN Remover runtime problem"
        text = ("The Soulseek VPN Remover runtime script is damaged, missing or has been modified, so it "
                "was NOT loaded.\n\nReason: %s\n\nRepair it now by re-downloading it? "
                "Nicotine+ will restart when it finishes." % reason)
        yes_label, label = "Repair now", "Repair"
        fallback = "runtime not loaded (%s). Type /vprepair to repair it." % reason

    def answer(key):
        if key == "yes":
            _start_install(p, _local_version_or_none(), label)

    if not _show_dialog(p, title, text, [(yes_label, "yes"), ("Not now", "no")], answer):
        _status(p, fallback)


def _check_update(p, interactive=False, auto_install=False):
    _dbg("update check started (interactive=%s, auto_install=%s)" % (interactive, auto_install))
    latest, err = _fetch_latest_version()
    _dbg("update check: latest=%r error=%r installed=%r" % (latest, err, _read_text(VERSION_PATH)))
    if latest is None:
        if interactive:
            _main_checked(_status, p, "update check failed: " + err)
        return
    local = _read_text(VERSION_PATH)
    if latest == local:
        if interactive:
            _main_checked(_status, p, "version %s is the latest" % local)
        return
    if auto_install:
        _main_checked(_start_install, p, latest, "Update")
    else:
        if interactive:
            _state["update_prompted"] = False
        _main_checked(_prompt_update, p, local, latest)


# ------------------------------------------------------------ commands

def _install_commands(p):
    if not isinstance(getattr(p, "commands", None), dict):
        p.commands = {}

    def vpupdate(args="", **kwargs):
        _dbg("/vpupdate invoked, args=%r kwargs=%r" % (args, kwargs))
        yes = str(args or "").strip().lower() in ("yes", "y")
        threading.Thread(target=_check_update, args=(p, True, yes), daemon=True).start()

    def vprepair(args="", **kwargs):
        _dbg("/vprepair invoked, args=%r kwargs=%r" % (args, kwargs))
        _start_install(p, _local_version_or_none(), "Install" if _is_fresh() else "Repair")

    p.commands["vpupdate"] = {"callback": vpupdate, "parameters": ["[yes]"],
                              "description": "Check for a newer Soulseek VPN Remover runtime ('yes' installs it)"}
    p.commands["vprepair"] = {"callback": vprepair, "parameters": [],
                              "description": "Install or re-download the Soulseek VPN Remover runtime"}


def _start_update_timer(p):
    t = threading.Timer(STARTUP_DELAY, _check_update, args=(p, False, False))
    t.daemon = True
    t.start()


# --------------------------------------------------------- boot sequence

def _local_state():
    """Returns (status, detail, runtime_bytes)."""
    data = _read(RUNTIME_PATH)
    _dbg("boot: plugin dir %s; runtime.py %s, runtime.sha256 %s, runtime.version %s"
         % (HERE, "present" if data is not None else "MISSING",
            "present" if os.path.exists(HASH_PATH) else "MISSING",
            repr(_read_text(VERSION_PATH)) if os.path.exists(VERSION_PATH) else "MISSING"))
    if data is None:
        return "missing", "runtime.py is missing", None
    stored = (_read_text(HASH_PATH) or "").lower()
    if not _HASH_RE.match(stored):
        return "nohash", "the stored SHA-256 (runtime.sha256) is missing or invalid", None
    actual = _sha256(data)
    _dbg("boot: stored hash %s, actual hash %s" % (stored, actual))
    if actual != stored:
        return "corrupt", "SHA-256 mismatch (expected %s..., found %s...)" % (stored[:12], actual[:12]), None
    return "ok", "", data


def _load_runtime(data):
    module = types.ModuleType("soulseek_vpn_remover_runtime")
    module.__file__ = RUNTIME_PATH
    code = compile(data, RUNTIME_PATH, "exec")
    sys.modules[module.__name__] = module
    exec(code, module.__dict__)
    return module.Plugin


class SafeModePlugin(BasePlugin):
    """Loaded instead of the runtime when it isn't installed, can't be trusted, or fails to load."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        _plugin_ref[0] = self
        _dbg("SafeModePlugin created (status=%s)" % _BOOT_STATUS)
        self.commands = {}
        _install_commands(self)
        if _is_fresh():
            _say(self, "Soulseek VPN Remover: first run, the runtime is not installed yet")
        else:
            _say(self, "Soulseek VPN Remover SAFE MODE (no IP checking): " + _BOOT_DETAIL)
        t = threading.Timer(STARTUP_DELAY, _main_checked, args=(_prompt_repair, self, _BOOT_DETAIL))
        t.daemon = True
        t.start()


_BOOT_STATUS, _BOOT_DETAIL, _BOOT_DATA = _local_state()
_RuntimePlugin = None
if _BOOT_STATUS == "ok":
    try:
        _RuntimePlugin = _load_runtime(_BOOT_DATA)
    except Exception as _e:
        _dbg_exc("runtime failed to load")
        _BOOT_STATUS = "broken"
        _BOOT_DETAIL = "runtime failed to load: %s: %s" % (type(_e).__name__, _e)


def _build_plugin_class(base):
    class Plugin(base):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            _plugin_ref[0] = self
            _dbg("runtime Plugin created, commands now: %s" % sorted(getattr(self, "commands", {})))
            try:
                _install_commands(self)
                _say(self, "Soulseek VPN Remover runtime version %s loaded" % (_read_text(VERSION_PATH) or "?"))
                _start_update_timer(self)
            except Exception:
                _dbg_exc("bootloader setup after runtime init failed")
    return Plugin


_dbg("boot result: status=%s, loading %s" % (_BOOT_STATUS, "runtime" if _RuntimePlugin else "SAFE MODE"))
Plugin = _build_plugin_class(_RuntimePlugin) if _RuntimePlugin else SafeModePlugin
