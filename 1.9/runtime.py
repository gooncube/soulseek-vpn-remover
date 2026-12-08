# Soulseek VPN Remover - runtime (loaded and integrity-checked by __init__.py, the bootloader)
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
# Settings (Nicotine+ plugin settings menu): IP checking on/off (automation only), and
#            centralized user identification on/off ([ID] tags on chatroom messages).
#            /vpip [-s] <username or ip>  read-only lookup: /vpurge cache + iplocation.net page details
#            (wrap a username that has spaces in "double" or 'single' quotes; -s sends the result
#            as chat messages to the room / private chat instead of printing it locally)
#            "Identify other plugin users": messages you send get an invisible marker (braille blank
#            + space) at the end; received messages carrying it are shown with [vp] before the [ID].
# Users on your buddy list are never looked up, never actioned, and an IP a buddy
# is using is never flagged. Actioned users who try to download get BAN_MESSAGE as a DM.
#
# Keywords are edited here, in the code. Reload the plugin after changing them.

import io
import ipaddress
import json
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
    "tor node",
    "tor network",
    "tor relay",
    "cloudflare",
    "data center",
    "datacenter",
    "airvpn",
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

# Centralized user identification: one plaintext file of {"username"}:{"id"} lines.
ID_REPO_ZIPS = [
    "https://github.com/gooncube/soulseek-centralized-user-id-system/archive/HEAD.zip",
    "https://github.com/gooncube/soulseek-centralized-user-id-system/archive/refs/heads/main.zip",
    "https://github.com/gooncube/soulseek-centralized-user-id-system/archive/refs/heads/master.zip",
]
ID_LIST_FILENAME = None             # set to the file's name if the repo ever holds several text files
ID_REFRESH_SECONDS = 2 * 60 * 60    # pulled at start, then every 2 hours while running
ID_CACHE_FILE = os.path.join(os.path.expanduser("~"), "nicotine_centralized_ids_cache.txt")

# Pattern identification (settings menu: "Pattern identification"). Edit these here.
PATTERN_KEYWORDS = [
    # case-insensitive; a chatroom message containing any of these triggers the action, e.g.
    # "example word",
    "leftists",
    "muslim terrorist",
    "卐",
    "homosexuals",
    "fuck jew",
    "invading muslim",
    "being raped",
    "muslim jihad",
    "jewy",
    "jewbot",
    "whoredom",
    "whore offspring",
    "goyim",
    "moral decay",
    "moral corruption",
    "bastard children",
    "leftoid",
    "ugly black",
]
CAPS_PERCENT = 70       # a message counts when MORE than this % of its letters are capitals
CAPS_MAX_IN_ROW = 5     # act when a user sends MORE than this many such messages in a row in one room
CAPS_MIN_LENGTH = 5     # messages shorter than this are ignored by the caps rule
CAPS_RESET_BELOW = 2    # this many under-threshold messages in a row reset the count
PATTERN_LOG_FILE = os.path.join(os.path.expanduser("~"), "nicotine_pattern_actions.log")

LOOKUP_URL = "https://www.netify.ai/resources/ips/"

# If the netify page says this, its result is ignored and iplocation.net is used instead.
PAYWALL_MARKER = "Oops. You stumbled upon a page that requires a subscription"
FALLBACK_URL = "https://iplocation.net/ip-lookup?query="
# iplocation.net shows these three fields; the IP is safe only if ALL say "Not detected".
FALLBACK_FIELDS = ["VPN", "Proxy", "TOR"]

# /vpip Lookup #1 reads these labelled cards from the iplocation.net page (the same page
# as Lookup #2, fetched once): (label on the page, label shown to the user).
LOOKUP1_FIELDS = [
    ("Country", "Country"),
    ("Region", "Region"),
    ("City", "City"),
    ("ORG/ISP", "Organization / ISP"),
    ("Network Type", "Network type"),
    ("ASN", "ASN"),
    ("Time Zone", "Time zone"),
    ("Postal Code", "Postal code"),
]
# /vpip -s sends its result as chat messages: pause between messages, and Lookup #1 labels to
# leave out of what gets sent to other people (use the labels shown in the output).
SEND_LINE_DELAY = 1.0
SEND_HIDE_FIELDS = []   # e.g. ["Postal code", "City"]

FETCH_DELAY = 1.5       # seconds between page fetches (be polite / avoid rate limits)
REQUEST_TIMEOUT = 15    # seconds
USER_AGENT = ("Mozilla/5.0 (X11; Linux x86_64; rv:128.0) "
              "Gecko/20100101 Firefox/128.0")
# ----------------------------------------------------------------------------


_ID_LINE_RE = re.compile(r'^\{"(.*)"\}:\{"([^"]*)"\}\s*$')
_ME_NOW_RE = re.compile(r"^/(me|now)(\s|$)", re.I)
VP_MARKER = "\u2800"                 # braille blank
VP_SUFFIX = VP_MARKER + " "           # what "identify other plugin users" appends to sent messages


def has_vp_marker(line):
    """True if a message ends with the braille blank (a trailing space after it may have been trimmed)."""
    return str(line or "").rstrip().endswith(VP_MARKER)


def parse_vpip_args(args):
    """Parses '/vpip' arguments: optional -s, then a username (wrap it in "" or '' if it has
    spaces) or an IP. Returns (send, target, error)."""
    rest = str(args or "").strip()
    send = False
    m = re.match(r"^-s(\s+|$)", rest)
    while m:
        send = True
        rest = rest[m.end():]
        m = re.match(r"^-s(\s+|$)", rest)
    if not rest:
        return send, None, "missing"
    if rest[0] in "\"'":
        end = rest.find(rest[0], 1)
        if end == -1:
            return send, None, "unterminated quote"
        target, tail = rest[1:end], rest[end + 1:].strip()
    else:
        parts = rest.split(None, 1)
        target, tail = parts[0], (parts[1] if len(parts) > 1 else "")
    if tail == "-s":
        send = True
    target = target.strip()
    return send, (target or None), (None if target else "empty name")


def parse_id_list(text):
    """Parses lines like {"username"}:{"id"} into {username: id}."""
    ids = {}
    for raw in text.lstrip("\ufeff").splitlines():
        m = _ID_LINE_RE.match(raw.strip())
        if m:
            ids.setdefault(m.group(1), m.group(2))
    return ids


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


def http_get(url, extra_headers=None):
    """Returns (status, body, error). error is None on success."""
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml",
        "Accept-Language": "en-US,en;q=0.9",
    }
    headers.update(extra_headers or {})
    req = urllib.request.Request(url, headers=headers)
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


def fetch_iplocation_fields(ip, backoff=True, labels=None):
    """Reads labelled fields (default: VPN / Proxy / TOR) from iplocation.net. Returns
    (values, detail): values maps each label to its plain text (None if that field wasn't
    on the page), or is None if the page couldn't be fetched at all."""
    status, body, err = http_get(FALLBACK_URL + ip)
    if status is None:
        return None, "iplocation.net request error: %s" % err
    if status == 429:
        if backoff:
            time.sleep(30)
        return None, "iplocation.net HTTP 429 (rate limited%s)" % (", waited 30s" if backoff else "")
    if status >= 400:
        return None, "iplocation.net HTTP %s %s" % (status, err)
    values = {}
    for label in (labels or FALLBACK_FIELDS):
        m = re.search(
            r'(?is)<p[^>]*class="[^"]*site-eyebrow[^"]*"[^>]*>\s*' + re.escape(label) +
            r'\s*</p>\s*<p[^>]*>(.*?)</p>', body)
        values[label] = (re.sub(r"\s+", " ", unescape(re.sub(r"(?s)<[^>]+>", " ", m.group(1)))).strip()
                         if m else None)
    return values, "iplocation.net HTTP %s" % status


def fetch_fallback(ip):
    """iplocation.net check. Returns (problems, detail): problems is [] if VPN, Proxy
    and TOR all say "Not detected", a list of what was detected otherwise, or None
    if the page couldn't be read/understood (retry later)."""
    values, detail = fetch_iplocation_fields(ip)
    if values is None:
        return None, detail + " (will retry later)"
    missing = [k for k, v in values.items() if v is None]
    if missing:
        return None, ("iplocation.net page not recognised, missing fields: %s (will retry later)"
                      % ", ".join(missing))
    problems = ["iplocation.net %s: %s" % (k, v) for k, v in values.items()
                if v.lower() != "not detected"]
    return problems, "%s, %s" % (detail, ", ".join("%s=%s" % kv for kv in values.items()))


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
            "vpip": {
                "callback": self.vpip_command,
                "description": "Look up a username or IP: /vpurge cache and iplocation.net details (read-only). "
                               "-s sends the result as chat messages; wrap names with spaces in quotes",
                "parameters": ["[-s] <username or ip>"],
            }
        }

        # Shown in Nicotine+'s plugin settings menu. Read live (never cached) so toggles apply at once.
        self.settings = {
            "ip_checking": True, "ip_check_ban": True, "ip_check_ignore": True,
            "pattern_enabled": False, "pattern_ban": True, "pattern_ignore": True,
            "centralized_ids": False, "identify_plugin_users": True,
        }
        self.metasettings = {
            "ip_checking": {
                "description": "IP checking: automatically look up every IP the client sees and act on "
                               "matches. Turning this off only stops the automation: existing bans, "
                               "/vpurge, /vpclear, /vpip and the ban DM keep working",
                "type": "bool",
            },
            "ip_check_ban": {
                "description": "IP checking action: BAN the offending IP and the users on it",
                "type": "bool",
            },
            "ip_check_ignore": {
                "description": "IP checking action: IGNORE the offending IP and the users on it "
                               "(turn on both for ban + ignore; also used by /vpurge)",
                "type": "bool",
            },
            "pattern_enabled": {
                "description": "Pattern identification: act on a user who sends more than 5 chatroom "
                               "messages in a row over 70% capital letters (messages under 5 characters "
                               "ignored, 2 under-threshold messages in a row reset the count), or whose "
                               "message contains a keyword from PATTERN_KEYWORDS in runtime.py",
                "type": "bool",
            },
            "pattern_ban": {
                "description": "Pattern identification action: BAN the user and their IP",
                "type": "bool",
            },
            "pattern_ignore": {
                "description": "Pattern identification action: IGNORE the user and their IP",
                "type": "bool",
            },
            "centralized_ids": {
                "description": "Centralized user identification (shows [ID] before each chatroom message, "
                               "after it for /me and /now messages, [?] if the user has no ID; list is "
                               "pulled from GitHub at start and every 2 hours)",
                "type": "bool",
            },
            "identify_plugin_users": {
                "description": "Identify other plugin users: adds an invisible marker (a braille blank and a "
                               "space) to the end of every message you send, and shows [vp] before the [ID] "
                               "on received chatroom and private messages that carry the marker",
                "type": "bool",
            },
        }
        self.caps = {}             # (room, user) -> {"over": n, "below": n}
        self.pattern_hits = {}     # user -> {"ip": ip or None, "reason": text}
        self.pattern_pending = {}  # user -> (ban, ignore), waiting for the user's IP
        self.central_ids = {}        # username -> id
        self.central_ids_lower = {}  # lowercase username -> id
        self.ids_stop = threading.Event()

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
        self.resolved = {}    # user -> last IP the server told us (any source)
        self.vpip_waiting = set()  # users /vpip is waiting on (no side effects for them)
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

        self._load_pattern_log()
        self._load_id_cache()
        threading.Thread(target=self._ids_loop, daemon=True).start()

    # ------------------------------------------------------------------ hooks

    def disable(self):
        self.running = False
        self.ids_stop.set()
        self.queue.put(None)

    def _setting(self, key, default=False):
        try:
            return bool(self.settings.get(key, default))
        except Exception:
            return default

    def _checking_enabled(self):
        return self._setting("ip_checking", True)

    def incoming_public_chat_event(self, room, user, line):
        if not user or user == self._my_name():
            return None
        new = self._decorate(user, line, private=False)
        return (room, user, new) if new is not None else None

    def incoming_private_chat_event(self, user, line):
        if not user or user == self._my_name():
            return None
        new = self._decorate(user, line, private=True)
        return (user, new) if new is not None else None

    def outgoing_public_chat_event(self, room, line):
        new = self._mark_outgoing(line)
        return (room, new) if new is not None else None

    def outgoing_private_chat_event(self, user, line):
        new = self._mark_outgoing(line)
        return (user, new) if new is not None else None

    def user_resolve_notification(self, user, ip_address, port=None, country=None):
        self.resolved[user] = ip_address
        if user in self.pattern_pending:
            self._pattern_ip_arrived(user, ip_address)
        if user in self.vpip_waiting:
            return  # /vpip is a read-only lookup: don't trigger checks or bans from it
        self._note_ip(user, ip_address)

    def incoming_public_chat_notification(self, room, user, line):
        try:
            self._check_patterns(room, user, line)
        except Exception as e:
            self._debug("pattern check crashed: %s: %s", type(e).__name__, e)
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
        if not self._checking_enabled():
            return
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
        if not self._checking_enabled():
            return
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
            if not self._checking_enabled():
                with self.lock:
                    self.pending.discard(ip)
                self._main(self._debug, "IP checking is off, dropped queued lookup for %s", ip)
                continue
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
        if not self._checking_enabled():
            with self.lock:
                self.pending.discard(ip)
            self._debug("IP checking is off, ignored lookup result for %s", ip)
            return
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

    def _ip_check_actions(self):
        return self._setting("ip_check_ban", True), self._setting("ip_check_ignore", True)

    def _pattern_actions(self):
        return self._setting("pattern_ban", True), self._setting("pattern_ignore", True)

    def _apply_ip(self, ip, ban=None, ignore=None):
        if ban is None and ignore is None:
            ban, ignore = self._ip_check_actions()
        if not (ban or ignore):
            self._debug("No IP action taken for %s: ban and ignore are both switched off", ip)
            return
        nf = getattr(self.core, "network_filter", None)
        if nf is not None:
            for name, verb, on in (("block_ip", "IP ban", ban), ("ignore_ip", "IP ignore", ignore)):
                if not on:
                    continue
                fn = getattr(nf, name, None)
                if fn is None:
                    self._debug("ACTION API missing: network_filter.%s (using config fallback)", name)
                else:
                    self._try("%s %s" % (verb, ip), fn, ip)
        try:
            server = self.config.sections["server"]
            for key, on in (("ipblocklist", ban), ("ipignorelist", ignore)):
                if not on:
                    continue
                lst = server[key]
                if isinstance(lst, dict):
                    lst.setdefault(ip, "")
                elif ip not in lst:
                    lst.append(ip)
            self.config.write_configuration()
            self._debug("ACTION OK: config IP lists updated for %s (ban=%s, ignore=%s)", ip, ban, ignore)
        except Exception as e:
            self._debug("ACTION FAILED: config IP lists for %s: %s: %s", ip, type(e).__name__, e)

    def _apply_user(self, user, ip=None, ban=None, ignore=None, track=True):
        if self._is_buddy(user):
            self._debug("NOT actioning %s: user is on the buddy list", user)
            return
        if ban is None and ignore is None:
            ban, ignore = self._ip_check_actions()
        if not (ban or ignore):
            self._debug("No account action taken for %s: ban and ignore are both switched off", user)
            return
        if track and ban:
            self.actioned.add(user)   # these get the "banned for VPN" DM if they try to download
        nf = getattr(self.core, "network_filter", None)
        if nf is not None:
            for name, verb, on in (("block_user", "account ban", ban),
                                   ("ignore_user", "account ignore", ignore)):
                if not on:
                    continue
                fn = getattr(nf, name, None)
                if fn is None:
                    self._debug("ACTION API missing: network_filter.%s (using config fallback)", name)
                else:
                    self._try("%s %s" % (verb, user), fn, user)
        try:
            server = self.config.sections["server"]
            for key, on in (("banlist", ban), ("ignorelist", ignore)):
                if on and user not in server[key]:
                    server[key].append(user)
            if ip:
                for key, on in (("ipblocklist", ban), ("ipignorelist", ignore)):
                    lst = server[key]
                    if on and isinstance(lst, dict) and not lst.get(ip):
                        lst[ip] = user
            self.config.write_configuration()
            self._debug("ACTION OK: config account lists updated for %s (ban=%s, ignore=%s, IP %s)",
                        user, ban, ignore, ip)
        except Exception as e:
            self._debug("ACTION FAILED: config account lists for %s: %s: %s", user, type(e).__name__, e)

    # ---------------------------------------------------- pattern identification

    @staticmethod
    def _clean_ip(ip):
        try:
            addr = ipaddress.ip_address(str(ip).strip())
        except ValueError:
            return None
        if (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast
                or addr.is_unspecified or addr.is_reserved):
            return None
        return str(addr)

    def _check_patterns(self, room, user, line):
        if not self._setting("pattern_enabled") or not user or not line:
            return
        if user == self._my_name() or self._is_buddy(user):
            return
        text = str(line)

        # keyword rule (any length, case-insensitive)
        low = text.casefold()
        for kw in PATTERN_KEYWORDS:
            needle = str(kw).casefold().strip()
            if needle and needle in low:
                self._pattern_action(user, "keyword %r in room %s" % (kw, room))
                return

        # capitals rule
        stripped = text.strip()
        if len(stripped) < CAPS_MIN_LENGTH:
            return
        letters = [c for c in stripped if c.isalpha()]
        pct = 100.0 * sum(1 for c in letters if c.isupper()) / len(letters) if letters else 0.0
        with self.lock:
            st = self.caps.setdefault((room, user), {"over": 0, "below": 0})
            if pct > CAPS_PERCENT:
                st["over"] += 1
                st["below"] = 0
            else:
                st["below"] += 1
                if st["below"] >= CAPS_RESET_BELOW:
                    st["over"] = 0
                    st["below"] = 0
            over, below = st["over"], st["below"]
            triggered = over > CAPS_MAX_IN_ROW
            if triggered:
                st["over"] = 0
                st["below"] = 0
        self._debug("caps: %s in %s: %.0f%% capitals -> %d in a row (%d under threshold in a row)",
                    user, room, pct, over, below)
        if triggered:
            self._pattern_action(user, "caps spam: more than %d messages in a row over %d%% capitals "
                                 "in room %s" % (CAPS_MAX_IN_ROW, CAPS_PERCENT, room))

    def _pattern_action(self, user, reason):
        ban, ignore = self._pattern_actions()
        if not (ban or ignore):
            self._debug("Pattern hit by %s (%s) but pattern ban and ignore are both off", user, reason)
            return
        ip = self._clean_ip(self._known_ip(user) or self.resolved.get(user) or self.user_ip.get(user) or "")
        self._apply_user(user, ip, ban, ignore, track=False)
        if ip and ip not in self.buddy_ips:
            self._apply_ip(ip, ban, ignore)
        elif not ip:
            self.pattern_pending[user] = (ban, ignore)
            self._request_ip(user)
        with self.lock:
            self.pattern_hits[user] = {"ip": ip, "reason": reason}
        self._write_pattern_log()
        msg = "PATTERN ACTION against %s (IP %s): %s [ban=%s, ignore=%s]" % (
            user, ip or "not known yet, requested", reason, ban, ignore)
        self.log("%s", msg)
        self._debug("%s", msg)

    def _pattern_ip_arrived(self, user, ip_address):
        ban, ignore = self.pattern_pending.pop(user, (None, None))
        ip = self._clean_ip(ip_address)
        if ban is None or not ip or ip in self.buddy_ips:
            return
        self._apply_ip(ip, ban, ignore)
        self._apply_user(user, ip, ban, ignore, track=False)
        with self.lock:
            hit = self.pattern_hits.setdefault(user, {"ip": None, "reason": "pattern"})
            hit["ip"] = ip
        self._write_pattern_log()
        self._debug("Pattern action: got IP %s for %s and applied it", ip, user)

    def _write_pattern_log(self):
        try:
            with self.lock, open(PATTERN_LOG_FILE, "w", encoding="utf-8") as f:
                for user, hit in self.pattern_hits.items():
                    f.write(json.dumps({"user": user, "ip": hit.get("ip"),
                                        "reason": hit.get("reason")}) + "\n")
        except Exception as e:
            self.log("Could not write %s: %s", (PATTERN_LOG_FILE, e))

    def _load_pattern_log(self):
        try:
            with open(PATTERN_LOG_FILE, encoding="utf-8") as f:
                for line in f:
                    try:
                        d = json.loads(line)
                        self.pattern_hits[d["user"]] = {"ip": d.get("ip"), "reason": d.get("reason")}
                    except (ValueError, KeyError):
                        continue
        except FileNotFoundError:
            pass
        except Exception as e:
            self.log("Could not read %s: %s", (PATTERN_LOG_FILE, e))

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

    # ------------------------------------------- centralized user identification

    def _id_text(self, user):
        ident = self.central_ids.get(user)
        if ident is None:
            ident = self.central_ids_lower.get(user.lower())
        return "[%s]" % (ident if ident else "?")

    def _tag_line(self, user, line, vp=False, with_id=True):
        tag = ("[vp]" if vp else "") + (self._id_text(user) if with_id else "")
        if not tag:
            return None
        if _ME_NOW_RE.match(line.lstrip()):
            return "%s %s" % (line, tag)
        return "%s %s" % (tag, line)

    def _decorate(self, user, line, private):
        """Returns the message with its [vp][ID] tag added, or None to leave it untouched.
        Chatrooms: [ID] on every message (if centralized IDs are on) plus [vp] before it for plugin
        users. Private chats: only messages carrying the plugin-user marker are tagged."""
        if not line:
            return None
        vp = self._setting("identify_plugin_users", True) and has_vp_marker(line)
        with_id = self._setting("centralized_ids")
        if private and not vp:
            return None
        return self._tag_line(user, str(line), vp=vp, with_id=with_id)

    def _mark_outgoing(self, line):
        """Adds the invisible plugin-user marker to a message you send."""
        if not self._setting("identify_plugin_users", True) or not line or has_vp_marker(line):
            return None
        text = str(line).rstrip()
        return text + VP_SUFFIX if text else None

    def _set_ids(self, ids):
        self.central_ids = ids
        self.central_ids_lower = {k.lower(): v for k, v in ids.items()}

    def _load_id_cache(self):
        try:
            with open(ID_CACHE_FILE, encoding="utf-8") as f:
                ids = parse_id_list(f.read())
            if ids:
                self._set_ids(ids)
                self._debug("ids: loaded %d IDs from the local cache", len(ids))
        except FileNotFoundError:
            pass
        except Exception as e:
            self._debug("ids: could not read cache %s: %s: %s", ID_CACHE_FILE, type(e).__name__, e)

    def _fetch_ids(self):
        data, err = None, None
        for url in ID_REPO_ZIPS:
            self._main(self._debug, "ids: downloading %s", url)
            data, err = http_get_bytes(url, timeout=60, limit=20 * 1024 * 1024)
            if data:
                break
            self._main(self._debug, "ids: %s failed: %s", url, err)
        if not data:
            self._main(self._debug, "ids: list download FAILED (%s), keeping the current list", err)
            return False
        best, best_name, best_text = {}, None, ""
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for info in zf.infolist():
                    if info.is_dir() or "/.git" in info.filename or info.file_size > 20 * 1024 * 1024:
                        continue
                    if ID_LIST_FILENAME and os.path.basename(info.filename) != ID_LIST_FILENAME:
                        continue
                    text = zf.read(info).decode("utf-8", errors="replace")
                    parsed = parse_id_list(text)
                    if len(parsed) > len(best):
                        best, best_name, best_text = parsed, info.filename, text
        except Exception as e:
            self._main(self._debug, "ids: could not read the downloaded repo: %s: %s", type(e).__name__, e)
            return False
        if not best:
            self._main(self._debug, "ids: no {\"username\"}:{\"id\"} lines found in the repo, keeping the current list")
            return False
        self._main(self._set_ids, best)
        try:
            with open(ID_CACHE_FILE, "w", encoding="utf-8") as f:
                f.write(best_text)
        except Exception as e:
            self._main(self._debug, "ids: could not write cache: %s", e)
        self._main(self._debug, "ids: loaded %d IDs from %s", len(best), best_name)
        return True

    def _ids_loop(self):
        """Pulls the list at start (once the toggle is on) and every ID_REFRESH_SECONDS after."""
        last = 0.0
        self.ids_stop.wait(5)   # let Nicotine+ load the saved settings first
        while not self.ids_stop.is_set():
            if self._setting("centralized_ids") and time.time() - last >= ID_REFRESH_SECONDS:
                last = time.time()
                if not self._fetch_ids():
                    last = time.time() - ID_REFRESH_SECONDS + 300   # retry in 5 minutes
            self.ids_stop.wait(30)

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

    def _config_add_ips(self, ips, ban=None, ignore=None):
        if ban is None and ignore is None:
            ban, ignore = self._ip_check_actions()
        if not (ban or ignore):
            self._debug("Not adding %d IPs: ban and ignore are both switched off", len(ips))
            return False
        try:
            server = self.config.sections["server"]
            for key, on in (("ipblocklist", ban), ("ipignorelist", ignore)):
                if not on:
                    continue
                lst = server[key]
                if isinstance(lst, dict):
                    for ip in ips:
                        lst.setdefault(ip, "")
                else:
                    have = set(lst)
                    lst.extend(ip for ip in ips if ip not in have)
            self.config.write_configuration()
            self._debug("Added %d IPs to the config lists (ban=%s, ignore=%s)", len(ips), ban, ignore)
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
            flagged_ips = set(self.flagged) | {h["ip"] for h in self.pattern_hits.values() if h.get("ip")}
            ips = flagged_ips | set(self.vpn_ips)
            users = set(self.actioned) | set(self.pattern_hits)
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
            self.pattern_hits.clear()
            self.pattern_pending.clear()
            self.caps.clear()

        for path in (LOG_FILE, SAFE_LOG_FILE, VPN_CACHE_FILE, PATTERN_LOG_FILE):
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
            ban, ignore = self._ip_check_actions()
            action = " + ".join(x for x, on in (("IP ban", ban), ("IP ignore", ignore)) if on) \
                or "NO ban/ignore action: both are switched off in the plugin settings"
            msg = ("vpurge FINISHED: added %d new IPs to the VPN list (%s; %d IPs total from %d provider "
                   "files; %d already on the list, %d stale IPs removed, %d lines skipped, "
                   "%d already-seen IPs actioned with their accounts)"
                   % (added, action, len(new), len(per_provider), len(new) - added, len(stale),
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
            log.add_debug("[Soulseek VPN Remover] " + text)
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

    # ------------------------------------------------------------------ /vpip

    def vpip_command(self, args="", **kwargs):
        send, target, err = parse_vpip_args(args)
        if not target:
            self._out('Usage: /vpip [-s] <username or ip>   (wrap a name that has spaces in "quotes" or '
                      "'quotes'; -s sends the result as chat messages)")
            return
        # where the command was run, so results can be printed (or sent) back there
        ctx = {"room": kwargs.get("room"), "user": kwargs.get("user"), "send": False}
        if send:
            if ctx["room"] or ctx["user"]:
                ctx["send"] = True
            else:
                self._out("vpip: -s only works inside a chatroom or private chat; showing the result locally")

        user = None
        try:
            ip = str(ipaddress.ip_address(target))
        except ValueError:
            user, ip = target, None
            self.resolved.pop(user, None)
            self.vpip_waiting.add(user)
            if not self._request_ip(user):
                self.vpip_waiting.discard(user)
                self._out("vpip: could not ask the server for %s's address" % user)
                return

        self._out("vpip: looking up %s%s..." % (target, " (will send the result as messages)" if ctx["send"] else ""))
        threading.Thread(target=self._vpip_worker, args=(user, ip, ctx), daemon=True).start()

    def _echo(self, ctx, lines):
        """Print lines client-side in the chat where /vpip was run (no popup)."""
        for line in lines:
            done = False
            try:
                if ctx.get("room"):
                    self.core.chatrooms.echo_message(ctx["room"], line)
                    done = True
                elif ctx.get("user"):
                    self.core.privatechat.echo_message(ctx["user"], line)
                    done = True
            except Exception as e:
                self._debug("vpip: echo_message failed (%s: %s), falling back to output()",
                            type(e).__name__, e)
            if not done:
                self._out(line)

    def _send_one(self, ctx, line):
        """Sends one line as a real chat message to the room / private chat /vpip was run in."""
        try:
            if ctx.get("room"):
                self.send_public(ctx["room"], line)
            elif ctx.get("user"):
                try:
                    self.send_private(ctx["user"], line, show_ui=True, switch_page=False)
                except TypeError:
                    self.send_private(ctx["user"], line)
            else:
                self._out(line)
        except Exception as e:
            self._debug("vpip: sending %r failed (%s: %s), showing it locally", line, type(e).__name__, e)
            self._out(line)

    def _vpip_worker(self, user, ip, ctx):
        def warn(*lines):
            """Problems and notes: always shown locally, never sent to other people."""
            self._main(self._echo, dict(ctx, send=False), list(lines))

        def say(*lines):
            """Results: printed locally, or sent as chat messages with /vpip -s."""
            if not ctx.get("send"):
                self._main(self._echo, ctx, list(lines))
                return
            for line in lines:
                text = line.strip()
                if text.split(":", 1)[0] in SEND_HIDE_FIELDS:
                    continue
                self._main(self._send_one, ctx, text)
                time.sleep(SEND_LINE_DELAY)

        try:
            if ip is None:
                deadline = time.time() + 10
                while time.time() < deadline and not self.resolved.get(user):
                    time.sleep(0.4)
                ip = self.resolved.get(user) or self._known_ip(user) or self.user_ip.get(user)
                if not ip:
                    warn("vpip: could not get an IP for %s (user offline, unknown, or the server "
                         "did not answer)" % user)
                    return
                try:
                    ip = str(ipaddress.ip_address(str(ip).strip()))
                except ValueError:
                    warn("vpip: got an unusable address for %s: %r" % (user, ip))
                    return

            if not self.vpn_ips and not os.path.exists(VPN_CACHE_FILE):
                cache_line = "No /vpurge cache"
            elif ip in self.vpn_ips:
                cache_line = "Listed on /vpurge cache under: %s" % self.vpn_ips[ip]
            else:
                cache_line = "Not found on /vpurge"
            say("vpip %s%s" % (ip, " (user: %s)" % user if user else ""), cache_line)

            addr = ipaddress.ip_address(ip)
            if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
                warn("Private/local address, online lookups skipped")
                return

            # One iplocation.net page fetch feeds both Lookup #1 (details) and Lookup #2 (VPN/Proxy/Tor).
            labels = [page for page, _ in LOOKUP1_FIELDS] + FALLBACK_FIELDS
            values, detail = fetch_iplocation_fields(ip, backoff=False, labels=labels)
            if values is None:
                warn("Lookup #1: failed (%s)" % detail, "Lookup #2: failed (%s)" % detail)
            else:
                nf = "not found on the page"
                say("Lookup #1:",
                    *["  %s: %s" % (shown, values.get(page) or nf) for page, shown in LOOKUP1_FIELDS])
                say("Lookup #2:",
                    "  VPN: %s" % (values["VPN"] or nf),
                    "  Proxy: %s" % (values["Proxy"] or nf),
                    "  Tor: %s" % (values["TOR"] or nf))
        except Exception as e:
            self._debug("vpip crashed: %s: %s", type(e).__name__, e)
            warn("vpip failed: %s: %s" % (type(e).__name__, e))
        finally:
            if user:
                self.vpip_waiting.discard(user)

    def _out(self, text):
        try:
            self.output(text)
        except Exception:
            self.log("%s", text)