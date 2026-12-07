# Netify IP Ban - runtime (loaded and integrity-checked by __init__.py, the bootloader)
#
# For every IP the client learns about (chatroom messages/joins, search requests,
# private messages, upload requests, address lookups), fetches
#   https://www.netify.ai/resources/ips/<ip>
# and if ANY keyword below appears in the page text, it:
#   - bans the IP, ignores the IP
#   - bans and ignores every account seen on that IP (now and in the future)
#   - logs the IP and all its accounts to LOG_FILE
# Every IP is checked against the local logs first: flagged IPs and known-safe IPs
# are never looked up on netify again (safe IPs only if SAFE_EXPIRY_DAYS is 0).
# Commands:  /vpurge  re-downloads the Joe12387 VPN IP lists and IP-bans every IP in them
#            /vpclear  wipes all logs/caches and undoes every ban/ignore this plugin made
#            /ipcheck <ip>  dry-run lookup
# Users on your buddy list are never looked up, never actioned, and an IP a buddy
# is using is never flagged. Actioned users who try to download get BAN_MESSAGE as a DM.
#
# Keywords are edited here, in the code. Reload the plugin after changing them.

import io
import ipaddress
import os
import queue
import re
import threading
import time
import urllib.error
import urllib.request
import zipfile
from html import unescape

from pynicotine.pluginsystem import BasePlugin

# ----------------------------------------------------------------------------
# EDIT ME
# ----------------------------------------------------------------------------
KEYWORDS = [
    "proxy",
    "tor exit",
    "data center",
    "datacenter",
    "airvpn",
    "air",
    "avg",
    "anonine",
    "avast",
    "azire",
    "betternet",
    "boxpn",
    "browsec",
    "cryptostorm",
    "cyberghost",
    "easy hide",
    "expressvpn",
    "fastvpn",
    "fastestvpn",
    "fastly",
    "firefox vpn",
    "frootvpn",
    "getflix",
    "ghostpath",
    "hide.me",
    "hola vpn",
    "hotspot shield",
    "ic vpn",
    "ipvanish",
    "ivpn",
    "linkvpn",
    "mozilla vpn",
    "mullvad vpn",
    "nordvpn",
    "norton vpn",
    "omg vpn",
    "ovpn",
    "octovpn",
    "pia vpn",
    "potatovpn",
    "privadovpn",
    "privatevpn",
    "proton vpn",
    "psiphon",
    "purevpn",
    "secure signal vpn",
    "secure vpn",
    "slickvpn",
    "speedify vpn",
    "surfshark",
    "thunder vpn",
    "tikvpn",
    "torguard",
    "touch vpn",
    "transocks",
    "trusted proxies",
    "tunnelbear",
    "turbo vpn",
    "ultravpn",
    "urbanvpn",
    "vpn lumos",
    "vpn monster",
    "vpn unlimited",
    "vpn by google",
    "vpn360",
    "vpnsecure",
    "vpntunnel",
    "vyprvpn",
    "wlvpn",
    "windscribe",
    "x-vpn",
    "zoogvpn",
    "sshocean",
]
CASE_SENSITIVE = False

LOG_FILE = os.path.join(os.path.expanduser("~"), "nicotine_flagged_ips.log")        # violating IPs
SAFE_LOG_FILE = os.path.join(os.path.expanduser("~"), "nicotine_safe_ips.log")      # known-safe IPs
SAFE_EXPIRY_DAYS = 0    # re-check a safe IP after this many days (0 = never re-check)

# DM sent to an actioned (banned) user when they try to download from you.
BAN_MESSAGE = "You are banned for use of a VPN."
DM_COOLDOWN = 600       # seconds before the same user can be DMed again

VPN_CACHE_FILE = os.path.join(os.path.expanduser("~"), "nicotine_vpn_list_cache.txt")  # /vpurge list
# /vpurge downloads the repo as a zip (no git needed); tries these in order.
VPN_REPO_ZIPS = [
    "https://github.com/Joe12387/open-source-vpn-ip-lists/archive/HEAD.zip",
    "https://github.com/Joe12387/open-source-vpn-ip-lists/archive/refs/heads/main.zip",
    "https://github.com/Joe12387/open-source-vpn-ip-lists/archive/refs/heads/master.zip",
]
VPN_REPO_MAX_BYTES = 200 * 1024 * 1024

LOOKUP_URL = "https://www.netify.ai/resources/ips/"

# If the netify page says this, its result is ignored and iplocation.net is used instead.
PAYWALL_MARKER = "Oops. You stumbled upon a page that requires a subscription"
FALLBACK_URL = "https://iplocation.net/ip-lookup?query="
# iplocation.net shows these three fields; the IP is safe only if ALL say "Not detected".
FALLBACK_FIELDS = ["VPN", "Proxy", "TOR"]
FETCH_DELAY = 1.5       # seconds between page fetches (be polite / avoid rate limits)
REQUEST_TIMEOUT = 15    # seconds
USER_AGENT = ("Mozilla/5.0 (X11; Linux x86_64; rv:128.0) "
              "Gecko/20100101 Firefox/128.0")
# ----------------------------------------------------------------------------


def page_text(html):
    html = re.sub(r"(?is)<(script|style|noscript)\b.*?</\1>", " ", html)
    html = re.sub(r"(?s)<!--.*?-->", " ", html)
    html = re.sub(r"(?s)<[^>]+>", " ", html)
    return re.sub(r"\s+", " ", unescape(html))


def find_keywords(text):
    hay = text if CASE_SENSITIVE else text.lower()
    found = []
    for kw in KEYWORDS:
        needle = kw if CASE_SENSITIVE else kw.lower()
        if needle and needle in hay:
            found.append(kw)
    return found


def http_get(url):
    """Returns (status, body, error). error is None on success."""
    req = urllib.request.Request(url, headers={
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml",
        "Accept-Language": "en-US,en;q=0.9",
    })
    try:
        with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace"), None
    except urllib.error.HTTPError as e:
        try:
            body = e.read().decode("utf-8", errors="replace")
        except Exception:
            body = ""
        return e.code, body, str(e.reason)
    except Exception as e:
        return None, "", "%s: %s" % (type(e).__name__, e)


def http_get_bytes(url, timeout=120, limit=VPN_REPO_MAX_BYTES):
    """Returns (bytes, error). bytes is None on failure."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = resp.read(limit + 1)
        if len(data) > limit:
            return None, "download larger than %d MB" % (limit // (1024 * 1024))
        return data, None
    except urllib.error.HTTPError as e:
        return None, "HTTP %s %s" % (e.code, e.reason)
    except Exception as e:
        return None, "%s: %s" % (type(e).__name__, e)


def fetch_fallback(ip):
    """iplocation.net check. Returns (problems, detail): problems is [] if VPN, Proxy
    and TOR all say "Not detected", a list of what was detected otherwise, or None
    if the page couldn't be read/understood (retry later)."""
    status, body, err = http_get(FALLBACK_URL + ip)
    if status is None:
        return None, "iplocation.net request error: %s (will retry later)" % err
    if status == 429:
        time.sleep(30)
        return None, "iplocation.net HTTP 429 (rate limited, waited 30s, will retry later)"
    if status >= 400:
        return None, "iplocation.net HTTP %s %s (will retry later)" % (status, err)

    problems, missing, values = [], [], []
    for label in FALLBACK_FIELDS:
        m = re.search(
            r'(?is)<p[^>]*class="[^"]*site-eyebrow[^"]*"[^>]*>\s*' + re.escape(label) +
            r'\s*</p>\s*<p[^>]*>(.*?)</p>', body)
        if not m:
            missing.append(label)
            continue
        value = re.sub(r"\s+", " ", unescape(re.sub(r"(?s)<[^>]+>", " ", m.group(1)))).strip()
        values.append("%s=%s" % (label, value))
        if value.lower() != "not detected":
            problems.append("iplocation.net %s: %s" % (label, value))

    if missing:
        return None, ("iplocation.net page not recognised, missing fields: %s (will retry later)"
                      % ", ".join(missing))
    return problems, "iplocation.net HTTP %s, %s" % (status, ", ".join(values))


def fetch_matches(ip):
    """Returns (matched, detail). matched is a list of reasons (empty = safe), or None
    if the lookup failed (retry later). detail is a short human-readable status."""
    status, body, err = http_get(LOOKUP_URL + ip)
    marker = PAYWALL_MARKER.lower()
    if marker in page_text(body).lower() or marker in body.lower():
        matched, detail = fetch_fallback(ip)
        return matched, "netify paywalled (result ignored), " + detail
    if status is None:
        return None, "netify request error: %s (will retry later)" % err
    if status == 404:
        return [], "HTTP 404 (no page for this IP, treated as clean)"
    if status == 429:
        time.sleep(30)
        return None, "HTTP 429 (rate limited, waited 30s, will retry later)"
    if status >= 400:
        return None, "HTTP %s %s (will retry later)" % (status, err)
    text = page_text(body)
    return find_keywords(text), "HTTP %s, %d chars of page text" % (status, len(text))


class Plugin(BasePlugin):

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        self.commands = {
            "vpclear": {
                "callback": self.vpclear_command,
                "description": "Clear all logs/caches and undo every ban/ignore made by this plugin",
                "parameters": [],
            },
            "vpurge": {
                "callback": self.vpurge_command,
                "description": "Re-download the VPN IP lists from GitHub and IP-ban every IP in them",
                "parameters": [],
            },
            "ipcheck": {
                "callback": self.ipcheck_command,
                "description": "Dry run: fetch the netify page for an IP and show matched keywords (no bans)",
                "parameters": ["<ip>"],
            }
        }

        self.lock = threading.RLock()
        self.seen = {}        # ip -> set(users)
        self.user_ip = {}     # user -> ip
        self.checked = set()  # ips checked and clean
        self.pending = set()  # ips queued for lookup
        self.requested = set()  # users we've asked the server for an address
        self.flagged = {}     # ip -> set(users)
        self.reasons = {}     # ip -> matched keywords
        self.actioned = set()  # users we have banned/ignored
        self.buddy_ips = set()  # IPs seen on buddies (never flagged)
        self.last_dm = {}     # user -> time of last ban DM
        self.vpn_ips = {}     # ip -> provider, from /vpurge
        self.generation = 0   # bumped by /vpclear so in-flight lookups are discarded
        self.purging = False
        self.queue = queue.Queue()
        self.running = True

        self._load_log()
        self._load_safe()
        self._load_vpn_cache()
        for ip, users in list(self.flagged.items()):
            self._apply_ip(ip)
            for user in users:
                self._apply_user(user, ip)

        self.worker = threading.Thread(target=self._worker, daemon=True)
        self.worker.start()

    # ------------------------------------------------------------------ hooks

    def disable(self):
        self.running = False
        self.queue.put(None)

    def user_resolve_notification(self, user, ip_address, port=None, country=None):
        self._note_ip(user, ip_address)

    def incoming_public_chat_notification(self, room, user, line):
        self._see_user(user)

    def incoming_private_chat_notification(self, user, line):
        self._see_user(user)

    def user_join_chatroom_notification(self, room, user):
        self._see_user(user)

    def join_chatroom_notification(self, room):
        try:
            users = self.core.chatrooms.joined_rooms[room].users
            for user in list(users):
                self._see_user(user)
        except Exception:
            pass

    def search_request_notification(self, searchterm, user, token):
        self._see_user(user)

    def upload_queued_notification(self, user, virtual_path, real_path):
        if self._is_buddy(user):
            return
        if user in self.actioned:
            self._debug("Actioned user %s tried to download %s", user, virtual_path)
            self._notify_banned(user)
            return
        self._see_user(user)

    # ------------------------------------------------------- IP discovery

    def _my_name(self):
        for expr in (lambda: self.core.users.login_username,
                     lambda: self.core.login_username):
            try:
                name = expr()
                if name:
                    return name
            except Exception:
                pass
        return None

    def _known_ip(self, user):
        for expr in (lambda: self.core.users.addresses.get(user),
                     lambda: self.core.user_addresses.get(user),
                     lambda: self.core.protothread.user_addresses.get(user)):
            try:
                addr = expr()
            except Exception:
                continue
            if not addr:
                continue
            if isinstance(addr, (tuple, list)):
                addr = addr[0]
            if isinstance(addr, str):
                return addr
        return None

    def _request_ip(self, user):
        for expr in (lambda: self.core.users.request_ip_address(user),
                     lambda: self.core.request_ip_address(user)):
            try:
                expr()
                return True
            except Exception:
                continue
        return False

    def _see_user(self, user):
        if not user or user == self._my_name():
            return
        if self._is_buddy(user):
            ip = self._known_ip(user)
            if ip:
                self.buddy_ips.add(ip)
            return
        ip = self._known_ip(user) or self.user_ip.get(user)
        if ip:
            self._note_ip(user, ip)
            return
        with self.lock:
            if user in self.requested:
                return
            self.requested.add(user)
        if self._request_ip(user):
            threading.Timer(4, self._main, args=(self._recheck, user)).start()

    def _recheck(self, user):
        ip = self._known_ip(user)
        if ip:
            self._note_ip(user, ip)

    def _note_ip(self, user, ip):
        try:
            addr = ipaddress.ip_address(str(ip).strip())
        except ValueError:
            return
        if (addr.is_private or addr.is_loopback or addr.is_link_local
                or addr.is_multicast or addr.is_unspecified or addr.is_reserved):
            return
        ip = str(addr)

        if self._is_buddy(user):
            self.buddy_ips.add(ip)
            self._debug("Skipping buddy %s at %s", user, ip)
            return

        from_list = False
        with self.lock:
            self.user_ip[user] = ip
            self.seen.setdefault(ip, set()).add(user)

            if ip in self.flagged:
                new_user = user not in self.flagged[ip]
                self.flagged[ip].add(user)
                self._main(self._debug, "%s at %s: already in flagged log, no lookup", user, ip)
            else:
                new_user = False
                if ip in self.vpn_ips:
                    from_list = True
                elif ip in self.checked:
                    self._main(self._debug, "%s at %s: already in safe log, no lookup", user, ip)
                elif ip not in self.pending:
                    self.pending.add(ip)
                    self.queue.put(ip)
                    self._main(self._debug, "Saw %s at %s, not in any log, queued netify lookup", user, ip)

        if from_list:
            provider = self.vpn_ips.get(ip, "?")
            self._debug("%s at %s: IP is on the VPN list (%s), no lookup", user, ip, provider)
            self._flag(ip, ["vpn list: %s" % provider])
            return

        if new_user:
            self._apply_user(user, ip)
            self._write_log()
            self.log("Known flagged IP %s: also actioned user %s", (ip, user))

    # --------------------------------------------------------- lookup worker

    def _worker(self):
        while self.running:
            ip = self.queue.get()
            if ip is None:
                break
            gen = self.generation
            matched, detail = fetch_matches(ip)
            if matched is None:
                self._main(self._debug, "Netify lookup FAILED for %s: %s", ip, detail)
            else:
                self._main(self._debug, "Netify lookup OK for %s: %s, keywords matched: %s",
                           ip, detail, ", ".join(matched) or "none")
            self._main(self._result, ip, matched, gen)
            time.sleep(FETCH_DELAY)

    def _result(self, ip, matched, gen=None):
        if gen is not None and gen != self.generation:
            return  # /vpclear ran while this lookup was in flight
        with self.lock:
            self.pending.discard(ip)
            if matched is None:
                return  # lookup failed; will retry next time this IP is seen
            if not matched:
                self._mark_safe(ip)
                return
        self._flag(ip, matched)

    def _flag(self, ip, matched):
        if ip in self.buddy_ips:
            self._debug("NOT flagging %s (matched: %s): a buddy is using this IP",
                        ip, ", ".join(matched))
            with self.lock:
                self.checked.add(ip)
            return
        with self.lock:
            users = set(self.seen.get(ip, set())) | self.flagged.get(ip, set())
            self.flagged[ip] = users
            self.reasons[ip] = matched
        self._apply_ip(ip)
        for user in users:
            self._apply_user(user, ip)
        self._write_log()
        msg = "FLAGGED %s (matched: %s) - actioned users: %s" % (
            ip, ", ".join(matched), ", ".join(sorted(users)) or "none yet")
        self.log("%s", msg)
        self._debug("%s", msg)

    # ---------------------------------------------------------------- actions

    def _try(self, label, fn, *args):
        try:
            fn(*args)
            self._debug("ACTION OK: %s", label)
            return True
        except Exception as e:
            self._debug("ACTION via API failed (%s): %s: %s", label, type(e).__name__, e)
            return False

    def _apply_ip(self, ip):
        nf = getattr(self.core, "network_filter", None)
        if nf is not None:
            for name, verb in (("block_ip", "IP ban"), ("ignore_ip", "IP ignore")):
                fn = getattr(nf, name, None)
                if fn is None:
                    self._debug("ACTION API missing: network_filter.%s (using config fallback)", name)
                else:
                    self._try("%s %s" % (verb, ip), fn, ip)
        try:
            server = self.config.sections["server"]
            for key in ("ipblocklist", "ipignorelist"):
                lst = server[key]
                if isinstance(lst, dict):
                    lst.setdefault(ip, "")
                elif ip not in lst:
                    lst.append(ip)
            self.config.write_configuration()
            self._debug("ACTION OK: config has IP %s in ban + ignore lists", ip)
        except Exception as e:
            self._debug("ACTION FAILED: config IP lists for %s: %s: %s", ip, type(e).__name__, e)

    def _apply_user(self, user, ip=None):
        if self._is_buddy(user):
            self._debug("NOT actioning %s: user is on the buddy list", user)
            return
        self.actioned.add(user)
        nf = getattr(self.core, "network_filter", None)
        if nf is not None:
            for name, verb in (("block_user", "account ban"), ("ignore_user", "account ignore")):
                fn = getattr(nf, name, None)
                if fn is None:
                    self._debug("ACTION API missing: network_filter.%s (using config fallback)", name)
                else:
                    self._try("%s %s" % (verb, user), fn, user)
        try:
            server = self.config.sections["server"]
            for key in ("banlist", "ignorelist"):
                if user not in server[key]:
                    server[key].append(user)
            if ip:
                for key in ("ipblocklist", "ipignorelist"):
                    lst = server[key]
                    if isinstance(lst, dict) and not lst.get(ip):
                        lst[ip] = user
            self.config.write_configuration()
            self._debug("ACTION OK: config has account %s in ban + ignore lists (IP %s)", user, ip)
        except Exception as e:
            self._debug("ACTION FAILED: config account lists for %s: %s: %s", user, type(e).__name__, e)

    # ------------------------------------------------------------------ log

    def _write_log(self):
        try:
            with self.lock, open(LOG_FILE, "w", encoding="utf-8") as f:
                for ip, users in self.flagged.items():
                    reason = ", ".join(self.reasons.get(ip, []))
                    line = "%s:%s" % (ip, ",".join(sorted(users)))
                    if reason:
                        line += " # matched: " + reason
                    f.write(line + "\n")
        except Exception as e:
            self.log("Could not write %s: %s", (LOG_FILE, e))

    def _load_log(self):
        try:
            with open(LOG_FILE, encoding="utf-8") as f:
                for line in f:
                    line = line.split(" # ")[0].strip()
                    if ":" not in line:
                        continue
                    ip, users = line.split(":", 1)
                    users = {u for u in users.split(",") if u}
                    self.flagged[ip] = users
                    self.seen.setdefault(ip, set()).update(users)
        except FileNotFoundError:
            pass
        except Exception as e:
            self.log("Could not read %s: %s", (LOG_FILE, e))

    # --------------------------------------------------- /vpclear, /vpurge

    def _config_remove(self, ips, users):
        try:
            server = self.config.sections["server"]
            for key in ("ipblocklist", "ipignorelist"):
                lst = server[key]
                if isinstance(lst, dict):
                    for ip in ips:
                        lst.pop(ip, None)
                    for ip in [k for k, v in lst.items() if v in users]:
                        lst.pop(ip, None)
                else:
                    lst[:] = [x for x in lst if x not in ips]
            for key in ("banlist", "ignorelist"):
                server[key][:] = [x for x in server[key] if x not in users]
            self.config.write_configuration()
            self._debug("Removed %d IPs and %d accounts from ban/ignore lists", len(ips), len(users))
        except Exception as e:
            self._debug("FAILED removing entries from config lists: %s: %s", type(e).__name__, e)

    def _config_add_ips(self, ips):
        try:
            server = self.config.sections["server"]
            for key in ("ipblocklist", "ipignorelist"):
                lst = server[key]
                if isinstance(lst, dict):
                    for ip in ips:
                        lst.setdefault(ip, "")
                else:
                    have = set(lst)
                    lst.extend(ip for ip in ips if ip not in have)
            self.config.write_configuration()
            self._debug("Added %d IPs to IP ban + IP ignore lists", len(ips))
            return True
        except Exception as e:
            self._debug("FAILED adding IPs to config lists: %s: %s", type(e).__name__, e)
            return False

    def vpclear_command(self, args=None, **kwargs):
        with self.lock:
            self.generation += 1
            try:
                while True:
                    self.queue.get_nowait()
            except queue.Empty:
                pass
            flagged_ips = set(self.flagged)
            ips = flagged_ips | set(self.vpn_ips)
            users = set(self.actioned)
            for group in self.flagged.values():
                users |= group

        nf = getattr(self.core, "network_filter", None)
        if nf is not None:
            for ip in flagged_ips:
                for name in ("unblock_ip", "unignore_ip"):
                    fn = getattr(nf, name, None)
                    if fn is not None:
                        self._try("%s %s" % (name, ip), fn, ip)
            for user in users:
                for name in ("unblock_user", "unignore_user"):
                    fn = getattr(nf, name, None)
                    if fn is not None:
                        self._try("%s %s" % (name, user), fn, user)
        self._config_remove(ips, users)

        with self.lock:
            counts = (len(self.flagged), len(self.checked), len(self.vpn_ips), len(users))
            self.flagged.clear()
            self.reasons.clear()
            self.actioned.clear()
            self.checked.clear()
            self.seen.clear()
            self.user_ip.clear()
            self.pending.clear()
            self.requested.clear()
            self.last_dm.clear()
            self.vpn_ips = {}
            self.buddy_ips.clear()

        for path in (LOG_FILE, SAFE_LOG_FILE, VPN_CACHE_FILE):
            try:
                os.remove(path)
            except FileNotFoundError:
                pass
            except Exception as e:
                self._debug("Could not delete %s: %s", path, e)

        self._out("vpclear: removed %d flagged IPs, %d safe IPs, %d VPN-list IPs and %d accounts "
                  "from the logs and ban/ignore lists" % counts)

    def vpurge_command(self, args=None, **kwargs):
        if self.purging:
            self._out("vpurge: already running")
            return
        self.purging = True
        self._out("vpurge: downloading VPN IP lists from GitHub...")
        threading.Thread(target=self._vpurge_worker, daemon=True).start()

    def _vpurge_worker(self):
        try:
            data, err = None, None
            for url in VPN_REPO_ZIPS:
                data, err = http_get_bytes(url)
                if data:
                    break
                self._main(self._debug, "vpurge: %s failed: %s", url, err)
            if not data:
                self._main(self._vpurge_failed, "download failed (%s)" % err)
                return

            entries, per_provider, skipped = {}, {}, 0
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for name in zf.namelist():
                    if not name.lower().endswith(".txt"):
                        continue
                    provider = os.path.splitext(os.path.basename(name))[0]
                    for raw in zf.read(name).decode("utf-8", errors="replace").splitlines():
                        line = raw.strip()
                        if not line or line.startswith("#"):
                            continue
                        try:
                            addr = ipaddress.ip_address(re.split(r"[\s,;]+", line)[0])
                        except ValueError:
                            skipped += 1
                            continue
                        if (addr.version != 4 or addr.is_private or addr.is_loopback
                                or addr.is_link_local or addr.is_multicast
                                or addr.is_unspecified or addr.is_reserved):
                            skipped += 1
                            continue
                        ip = str(addr)
                        if ip not in entries:
                            entries[ip] = provider
                            per_provider[provider] = per_provider.get(provider, 0) + 1
            if not entries:
                self._main(self._vpurge_failed, "no usable IPs found in the downloaded repo")
                return
            self._main(self._vpurge_apply, entries, per_provider, skipped)
        except Exception as e:
            self._main(self._vpurge_failed, "%s: %s" % (type(e).__name__, e))

    def _vpurge_failed(self, reason):
        self.purging = False
        self._out("vpurge FAILED: %s (existing list left untouched)" % reason)

    def _vpurge_apply(self, entries, per_provider, skipped):
        try:
            with self.lock:
                old = set(self.vpn_ips)
                protected = set(self.flagged)
            new = set(entries)

            # clear the previous cached list (except IPs also flagged by lookups)
            stale = (old - new) - protected
            if stale:
                self._config_remove(stale, set())
            self._config_add_ips(new)

            try:
                with open(VPN_CACHE_FILE, "w", encoding="utf-8") as f:
                    for ip, provider in entries.items():
                        f.write("%s %s\n" % (ip, provider))
            except Exception as e:
                self.log("Could not write %s: %s", (VPN_CACHE_FILE, e))

            with self.lock:
                self.vpn_ips = dict(entries)
                self.checked -= new
                hits = [ip for ip in self.seen if ip in entries and ip not in self.flagged]

            for ip in hits:
                self._flag(ip, ["vpn list: %s" % entries[ip]])

            for provider, count in sorted(per_provider.items()):
                self._debug("vpurge: %s - %d IPs", provider, count)
            added = len(new - old)
            msg = ("vpurge FINISHED: added %d new IPs to the ban list (%d IPs total from %d provider "
                   "files; %d already on the list, %d stale IPs removed, %d lines skipped, "
                   "%d already-seen IPs actioned with their accounts)"
                   % (added, len(new), len(per_provider), len(new) - added, len(stale),
                      skipped, len(hits)))
            self._out(msg)
            self.log("%s", msg)
        finally:
            self.purging = False

    def _load_vpn_cache(self):
        try:
            with open(VPN_CACHE_FILE, encoding="utf-8") as f:
                for line in f:
                    parts = line.split(None, 1)
                    if parts:
                        self.vpn_ips[parts[0]] = parts[1].strip() if len(parts) > 1 else "?"
        except FileNotFoundError:
            pass
        except Exception as e:
            self.log("Could not read %s: %s", (VPN_CACHE_FILE, e))

    def _mark_safe(self, ip):
        self.checked.add(ip)
        try:
            with open(SAFE_LOG_FILE, "a", encoding="utf-8") as f:
                f.write("%s %d\n" % (ip, int(time.time())))
        except Exception as e:
            self.log("Could not write %s: %s", (SAFE_LOG_FILE, e))

    def _load_safe(self):
        now = time.time()
        try:
            with open(SAFE_LOG_FILE, encoding="utf-8") as f:
                for line in f:
                    parts = line.split()
                    if not parts:
                        continue
                    ip = parts[0]
                    try:
                        stamp = int(parts[1]) if len(parts) > 1 else 0
                    except ValueError:
                        stamp = 0
                    if SAFE_EXPIRY_DAYS and stamp and now - stamp > SAFE_EXPIRY_DAYS * 86400:
                        continue
                    if ip not in self.flagged:
                        self.checked.add(ip)
        except FileNotFoundError:
            pass
        except Exception as e:
            self.log("Could not read %s: %s", (SAFE_LOG_FILE, e))

    # -------------------------------------------------------------- utilities

    def _is_buddy(self, user):
        try:
            for entry in self.config.sections["server"]["userlist"]:
                name = entry[0] if isinstance(entry, (list, tuple)) else entry
                if name == user:
                    return True
        except Exception:
            pass
        for expr in (lambda: self.core.buddies.users,
                     lambda: self.core.userlist.buddies):
            try:
                if user in expr():
                    return True
            except Exception:
                pass
        return False

    def _notify_banned(self, user):
        now = time.time()
        with self.lock:
            if now - self.last_dm.get(user, 0) < DM_COOLDOWN:
                self._debug("Ban DM to %s skipped (cooldown)", user)
                return
            self.last_dm[user] = now
        try:
            try:
                self.send_private(user, BAN_MESSAGE, show_ui=False, switch_page=False)
            except TypeError:
                self.send_private(user, BAN_MESSAGE)
            self._debug("Ban DM sent to %s", user)
        except Exception as e:
            self._debug("Ban DM to %s FAILED: %s: %s", user, type(e).__name__, e)

    def _debug(self, msg, *args):
        text = msg % args if args else msg
        try:
            from pynicotine.logfacility import log
            log.add_debug("[Netify IP Ban] " + text)
        except Exception:
            try:
                self.log("[debug] %s", text)
            except Exception:
                pass

    def _main(self, fn, *args):
        """Run fn on Nicotine+'s main thread when possible."""
        try:
            from pynicotine.events import events
            events.invoke_main_thread(fn, *args)
        except Exception:
            fn(*args)

    def ipcheck_command(self, args, **kwargs):
        ip = (args or "").strip()
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            self._out("Usage: ipcheck <ip>")
            return

        if ip in self.vpn_ips:
            self._out("%s: ON THE VPN LIST (%s)" % (ip, self.vpn_ips[ip]))
            return

        def run():
            matched, detail = fetch_matches(ip)
            if matched is None:
                msg = "%s: lookup failed - %s" % (ip, detail)
            elif matched:
                msg = "%s: WOULD BE FLAGGED (matched: %s) - %s" % (ip, ", ".join(matched), detail)
            else:
                msg = "%s: clean (no keywords matched) - %s" % (ip, detail)
            self._main(self._out, msg)

        threading.Thread(target=run, daemon=True).start()

    def _out(self, text):
        try:
            self.output(text)
        except Exception:
            self.log("%s", text)