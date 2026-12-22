from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Callable
from typing import Any

from piigex.detectors import get_registry, register
from piigex.detectors.base import VALUE_CAP, Detector
from piigex.detectors.secrets._keys import KEYWORD
from piigex.detectors.secrets._placeholder import is_placeholder

# Passwords given as command-line arguments: --password x, --token x, --api-key x and
# the like after a space (secrets_assignment reads the = form), and the short options
# of known commands: curl -u user:pass, mysql -px, sshpass -p x, docker login -p x,
# redis-cli -a x, mongosh -p x, twine upload -p x. The pattern only finds commands and
# options; _value_spans reads the shell word after them. Only the secret is redacted.
# The password string of an SQL statement (CREATE USER u PASSWORD 'x') and of
# PowerShell's ConvertTo-SecureString is read by _strings.

_LONG = (
    r"--(?!(?:no|with|show|ask|use|skip)-"
    r"|(?:one|two|multi|single|first|second|max|min|render)[_-]pass[ \t]"
    r"|(?:next|page|continuation|pagination|start|stop|end|pad|eos|bos|unk|cls|sep|mask|image)"
    r"[_-]token[ \t])(?:[A-Za-z0-9_-]{0,64}?"
    r"(?:(?i:passw(?:or)?d|passphrase|token|secret|api[_-]?key|oauth2-bearer"
    r"|(?:access|secret|encryption|signing|account|auth)[_-]?key)"
    r"|(?i:private[_-]?key)(?=[ \t]{1,8}[\"']?(?:0x)?[A-Fa-f0-9]{32})"
    r"|(?<=[-_])(?i:pass|pwd(?![ \t]{1,8}[\"']?[./~]))))"
)
_COMMAND = (
    r"(?:curl|mysql(?:dump|admin|import|show|check|slap|sh|pump)?|mariadb(?:-[a-z]{1,8})?"
    r"|docker|podman|nerdctl|buildah|skopeo|helm|oras|crane|az|oc"
    r"|redis-cli|mongo(?:sh|dump|restore|export|import)?|twine[ \t]{1,8}(?:upload|register))"
)
_GLUED_COMMAND = re.compile(rf"(?:{_COMMAND}(?:\.exe)?|sshpass|twine)\Z", re.ASCII)
# sshpass takes its options before the command it runs, whose own -p is a port.
_SSHPASS = r"sshpass[ \t]{1,8}(?:-v[ \t]{1,8}|-P[ \t]{0,8}[^\s\"']{1,64}[ \t]{1,8}){0,2}-v?p"
_BEFORE = r"(?<![^\s\"'`(\[])"

# The arguments of one command: up to an unquoted ;, | or &, or the end of the line
# unless a backslash or backtick continues it. _SEPARATOR finds the same operators in a
# word, and skips what is escaped or quoted.
_ARGS = re.compile(
    r"(?:\\\"(?:(?!\\\")[^\r\n]){0,2048}\\\"|[\\`]\r?\n|\\[^\r\n]"
    r"|\"(?:[^\"\\]|\\[\s\S]){0,2048}\"|'[^']{0,2048}'|&(?![&\s])|[^\r\n;|&\\]){0,4096}"
)
_SEPARATOR = re.compile(r"\\[\s\S]|'[^']*'|\"[^\"]*\"|(?P<op>[;|]+|&&+|&(?=\s|\Z))")
# login as the subcommand: docker --config x login, helm registry login.
_GAP = r"(?:\s|\\(?=\r?\n)){1,64}"
_LOGIN = re.compile(
    rf"(?:{_GAP}(?:registry|auth|acr"
    r"|-(?:[^\s\\]|\\(?!\r?\n)){1,256}(?:[ \t]{1,8}(?!login\s)[^\s\\-][^\s\\]{0,256})?)){0,8}"
    rf"{_GAP}login\s",
    re.ASCII,
)
_SPACED = r"[ \t]{1,8}"
# In front of u only the short options of curl that take no argument.
_USERPASS = re.compile(
    rf"-(?:-(?:proxy-)?user(?:{_SPACED}|=)|[0-46aBfgGiIjJklLMnNOpqRsSvVZ#]{{0,8}}[uU][ \t]{{0,8}})"
)
_SHORT: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("curl", _USERPASS),
    ("mysql", re.compile(r"-p(?=\S)")),
    ("mariadb", re.compile(r"-p(?=\S)")),
    ("redis-cli", re.compile(rf"-a{_SPACED}")),
    ("mongo", re.compile(rf"-p{_SPACED}")),
    ("twine", re.compile(r"-p[ \t]{0,8}(?=\S)")),
    ("", re.compile(r"-p[ \t]{0,8}")),
)

_QUOTED = re.compile(
    r"(\\?[\"'])((?:(?!\1)(?:[^\r\n\\]|\\[^\r\n])){1,4096})(?:\1|(?=\r?\n|\Z))", re.ASCII
)
_PLAIN = re.compile(r"(?:\\ |[^\s\"'`]){1,4096}")
# What the shell joins to the word before it: 'it'\''s', user:'pass word'.
_JOINED = re.compile(
    r"(?:\\'|'[^\s'\",.)\]}][^'\r\n]{0,256}'|\"[\w$][^\"\r\n]{0,256}\"|`(?=\w)"
    r"|[^\s\"'`;|&<>(),\]}\\]){1,4096}",
    re.ASCII,
)

_NOT_SECRET = re.compile(
    r"-|--?[A-Za-z][A-Za-z0-9-]*(?:=.*)?"  # another option, or stdin
    r"|\$\(.*|\$env:\w+|\$[0-9@*#]|%\w+%|%s|\$\{.*|\$\w+"
    r"|<[A-Za-z /._-]*>?|\{[\w .-]*\}?|\[[A-Za-z _-]*|\.{2,}|\u2026"
    r"|(?:[A-Z0-9]+[_-])*(?:PASS|PASSWORD|PASSWD|PWD|PASSPHRASE|TOKEN|KEY|APIKEY|SECRET"
    r"|CREDENTIALS?|STRING|STR|TEXT|VALUE)(?:[_-]HERE)?"
    r"|(?i:your)[A-Za-z_-]*"
    r"|[0-9.:]*:[0-9]+(?:/(?:tcp|udp))?",  # a port mapping
    re.ASCII,
)
_OPTION = re.compile(r"--[A-Za-z][A-Za-z0-9-]{0,64}(?![^\s=])", re.ASCII)
# Words that follow an option name in prose and help text, not values.
_WORDS = (
    "is are was were be to and or for the a an in on at by of with without from into if as "
    "so but not then than when where which that this it its instead has have must may can "
    "cannot should will would does option options flag flags argument arguments parameter "
    "parameters string stringarray strings str text value values key name required optional "
    "requires means takes accepts sets authentication auth based support usage before after "
    "only also each here prompt together needed yes both either any every again still just "
    "already now"
)
_PROSE = frozenset(_WORDS.split())
# What a long option may take that is no secret: docker build --secret id=x and the rest
# of a sentence (--token doesn't work); after --signing-key and similar, a key file.
_OTHER_VALUE = re.compile(r"(?:id|type|src|source)=|[A-Za-z]{2,6}n't(?!\w)", re.ASCII)
_KEY_FILE = re.compile(
    r"[\"']?(?:(?:~|\.\.?)/"
    r"|[\w./~-]{1,256}\.(?:pem|key|p12|pfx|jks|asc|gpg|crt|cer|ppk|pub)(?![\w.-]))",
    re.ASCII,
)
# Userinfo where the user part is the secret: curl -u <key>: and similar.
_NO_PASSWORD = frozenset({"", "x", "X", "x-oauth-basic", "api_token"})
_DOC_PASSWORD = frozenset({"password", "passwd", "pass"})

# A statement start, and what stands between it and the opening quote of a password.
_STATEMENT = (
    r"(?i:(?:create|alter)\s{1,16}(?:user|role|login|group)|grant"
    r"|set\s{1,16}password\s{1,16}for|convertto-securestring)"
)
# Line breaks may be written \n, as in raw JSON.
_S = r"(?:\s|\\[rnt]){1,16}"
_NAME = r"(?:\\{0,3}[\"'`\[][^\"'`\\\]\r\n]{1,2048}\\{0,3}[\"'`\]]|[^\s\"'`;,@()]{1,2048})"
_ACCOUNT = rf"(?:if{_S}(?:not{_S})?exists{_S})?{_NAME}(?:@{_NAME})?"
_IDENTIFIED = (
    rf"{_S}identified{_S}(?:(?:with|via){_S}{_NAME}{_S})?(?:by|as|using){_S}(?:password{_S})?"
)
_CLAUSE = (
    r"(?:with|(?:un)?encrypted|(?:no)?(?:login|superuser|createdb|createrole|inherit"
    rf"|replication|bypassrls)|connection{_S}limit{_S}-?[0-9]{{1,9}}"
    rf"|valid{_S}until{_S}'[^'\r\n]{{0,64}}'|in{_S}(?:role|group){_S}{_NAME})"
)
_TO_PASSWORD = re.compile(
    rf"(?:(?:create|alter)\s{{1,16}}[a-z]{{4,5}}{_S}{_ACCOUNT}"
    rf"(?:{_IDENTIFIED}|(?:{_S}{_CLAUSE}){{0,12}}{_S}password(?:\s{{0,16}}=\s{{0,16}}(?=[en]')|{_S}))"
    rf"|grant(?=[^;]{{1,256}}?\son\s)[^;]{{1,512}}?{_S}to{_S}{_ACCOUNT}{_IDENTIFIED}"
    rf"|set{_S}password{_S}for{_S}{_ACCOUNT}\s{{0,16}}=\s{{0,16}}(?:(?:old_)?password\s?\(\s?)?"
    r"|convertto-securestring(?:[ \t]{1,8}-(?:string|asplaintext|force)){0,3}[ \t]{1,8})",
    re.ASCII | re.IGNORECASE,
)
# A second account, or the old password of ALTER USER.
_TO_NEXT = re.compile(
    rf"(?:\s{{0,16}},\s{{0,16}}{_ACCOUNT}{_IDENTIFIED}|{_S}replace{_S})", re.ASCII | re.IGNORECASE
)
# A doubled quote inside the text stands for one, and a backslash before the last quote
# is text. '\'' quotes a quote for the shell.
_STRING = re.compile(
    r"(?:'\\{1,2}')?[eEnN]?(\\{0,3}[\"'])"
    r"((?:\1\1(?![\s;,)\"'`\\]|\Z)|\\(?=\1(?:[\s;,)]|\Z))|(?!\1)(?:[^\r\n\\]|\\[^\r\n])){1,4096})(?:\1|(?=\r?\n|\Z))",
    re.ASCII,
)
# '" + pw + "', '%(pw)s', '#{pw}', '{pw!r}', ':pw' and the like.
_TEMPLATE = re.compile(
    r"\\?[\"']{1,3}\s?[+.,&|)%].*|%\(.*|%[-a-z0-9]{1,4}|[#$]\{.*|\{[^{}]*\}|<[%?].*|[:&?]\w*|\$\(.*",
    re.ASCII,
)

_OPEN = re.compile(r"[\"'`(\[{]")
_KEYED = re.compile(KEYWORD + r"[A-Za-z0-9_.-]{0,128}\\?[\"']?[ \t]{0,8}[:=]", re.ASCII)

_Spans = list[tuple[int, int, bool, bool]]


def _word(text: str, v: int) -> tuple[int, int] | None:
    # The shell word at v, without its quotes unless more text is joined to it.
    q = _QUOTED.match(text, v)
    if q is not None:
        joined = _JOINED.match(text, q.end())
        return q.span(2) if joined is None else (v, joined.end())
    m = _PLAIN.match(text, v)
    if m is None:
        return None
    e = m.end()
    joined = _JOINED.match(text, e)
    if joined is not None:
        return v, joined.end()
    if text[e - 1] == "\\":
        e -= 1
    return (v, e) if e > v else None


def _pieces(text: str, s: int, e: int) -> list[tuple[int, int]]:
    # The word text[s:e] cut at its unquoted command separators. They stay in the
    # output, so a command ends at the same place before and after redaction.
    out = []
    for m in _SEPARATOR.finditer(text, s, e):
        if m.group("op"):
            out.append((s, m.start()))
            s = m.end()
    # A command name glued to the last separator starts a command of its own.
    if not out or _GLUED_COMMAND.match(text, s, e) is None:
        out.append((s, e))
    return [(a, b) for a, b in out if a < b]


def _extent(text: str, at: int, memo: dict[str, Any]) -> int:
    # Where the arguments that start at `at` end. secrets_assignment redacts a
    # separator inside its value, so there the command goes on.
    lo = at
    while True:
        args = _ARGS.match(text, at)
        end = at if args is None else args.end()
        if end >= len(text) or text[end] not in ";|&":
            return end
        at = _assigned(text, lo, end, memo, "extent")
        if at <= end:
            return end


def _seen(
    pattern: re.Pattern[str], text: str, lo: int, p: int, memo: dict[str, Any], lane: str
) -> bool:
    # pattern.search(text, lo, p) is not None, for _OPEN and _KEYED. Each lane asks with
    # one lo and a growing p, so only the new text is searched. A match is shorter than
    # 256 characters and depends on nothing after its end.
    seen = memo.setdefault(lane, {})
    at, upto, first = seen.get(pattern, (-1, 0, -1))
    if at != lo:
        upto, first = lo, -1
    if first < 0 and p > upto:
        m = pattern.search(text, max(lo, upto - 256), p)
        upto, first = p, -1 if m is None else m.end()
    seen[pattern] = (lo, upto, first)
    return bool(0 <= first <= p)


def _assigned(text: str, lo: int, p: int, memo: dict[str, Any], lane: str) -> int:
    # The end of the secrets_assignment value over text[p], or -1.
    # After a space only an open bracket or quote can hold it.
    if text[p - 1] in " \t" and not _seen(_OPEN, text, lo, p, memo, lane):
        return -1
    if not _seen(_KEYED, text, lo, p, memo, lane):
        return -1
    det = get_registry()["secrets_assignment"]
    scan = memo.setdefault("scan", {"pos": 0, "spans": [], "memo": {}})
    if scan["pos"] < lo:
        scan["pos"] = lo
        scan["spans"] = []
    while scan["pos"] <= p:
        m = det.pattern.search(text, scan["pos"])
        if m is None:
            scan["pos"] = len(text) + 1
            break
        pos = max(m.end(), m.start() + 1)
        for s, e, ok, _ in det._value_spans(text, m, det.validate, scan["memo"]):
            if ok:
                scan["spans"].append((s, e))
            elif m.start() < s < pos:
                pos = s
        scan["pos"] = pos
    i = bisect_right(scan["spans"], (p, len(text) + 1))
    return max((e for _, e in scan["spans"][max(0, i - 4) : i] if e > p), default=-1)


def _inside(text: str, p: int, memo: dict[str, Any]) -> int:
    # The end of the redacted value over text[p] in the arguments of a command, or -1.
    # What starts there is gone afterwards, so it is no command or option before either.
    _, args_at, end = memo.get("command", ("", 0, 0))
    if p < memo.get("done", 0):
        return int(memo["done"])
    return _assigned(text, args_at, p, memo, "inside") if args_at <= p < end else -1


def _strings(text: str, start: int) -> _Spans:
    # The password strings of the statement at start: (s, e, not a template, True).
    out: _Spans = []
    m = _TO_PASSWORD.match(text, start)
    while m is not None and len(out) < 64:
        q = _STRING.match(text, m.end())
        if q is None:
            break
        s, e = q.span(2)
        out.append((s, e, _TEMPLATE.fullmatch(text, s, e) is None, True))
        m = _TO_NEXT.match(text, q.end())
    return out


def _in_quotes(text: str, span: tuple[int, int] | None) -> bool:
    return span is not None and span[0] > 0 and text[span[0] - 1] in "\"'"


def _short(span: tuple[int, int]) -> bool:
    return span[1] - span[0] < 4


def _password(text: str, s: int, e: int) -> tuple[int, int] | None:
    # The secret part of user:password in text[s:e].
    colon = text.find(":", s, e)
    if colon < 0:
        return None
    p = colon + 1
    if text[p:e] in _NO_PASSWORD:
        return (s, colon) if colon - s >= 16 else None
    if e - p > 2 and text[p] in "\"'" and text[e - 1] == text[p]:
        p, e = p + 1, e - 1
    return None if text[p:e].lower() in _DOC_PASSWORD else (p, e)


def _reach(text: str, start: int, s: int, e: int, memo: dict[str, Any]) -> int:
    # secrets_assignment may read a value that starts inside this one and runs
    # past it. The first span wins an overlap, so it is widened to cover both.
    det = get_registry()["secrets_assignment"]
    inner = memo.setdefault("assignment", {})
    pos = start
    while _KEYED.search(text, max(s, pos), e) is not None:
        m = det.pattern.search(text, pos, min(len(text), e + 2 * VALUE_CAP))
        if m is None or m.start() >= e:
            break
        for s2, e2, ok, _ in det._value_spans(text, m, det.validate, inner):
            if ok and s2 < e:
                e = max(e, e2)
        pos = max(m.end(), pos + 1)
    return e


class CliPasswordDetector(Detector):
    name = "secrets_cli_password"
    token = "SECRETS_CLI_PASSWORD"
    region = "secrets"
    feasibility = "high"
    default_enabled = False
    value_group = "secrets_cli_password_value"

    pattern = re.compile(
        # The first lookahead only saves time.
        r"(?<![A-Za-z0-9_.-])(?=[-abcdghmnoprstACGS])"
        rf"(?:{_COMMAND}(?:\.exe)?(?=[ \t])"
        rf"|(?:{_SSHPASS}[ \t]{{0,8}}|{_BEFORE}{_LONG}[ \t]{{1,8}}(?![:= \t])"
        rf"|{_BEFORE}-(?:[A-Za-z0-9#]|-(?:proxy-)?user(?=[ \t=]))|{_STATEMENT}(?=\s))"
        # Read ahead, not consumed: the next option may follow a value that is left.
        # When _value_spans fails, the engine redacts this group.
        r"(?=(?P<secrets_cli_password_value>[^\r\n]{0,512})))",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        if candidate.strip("()[].,;:!?|").lower() in _PROSE:
            return False
        value = candidate.rstrip(")]},.;:|") or candidate
        if _NOT_SECRET.fullmatch(value):
            return False
        return not is_placeholder(value)

    def _value_spans(
        self, text: str, m: re.Match[str], check: Callable[[str], bool], memo: dict[str, Any]
    ) -> _Spans:
        v = m.start("secrets_cli_password_value")
        if v < 0:
            # A command inside another one's arguments (docker exec db mysql ...)
            # shares the end of the line it is on.
            if _inside(text, m.start(), memo) >= 0:
                return []
            end = memo["command"][2] if "command" in memo else 0
            if m.end() >= end:
                end = _extent(text, m.end(), memo)
            memo["command"] = (m.group(), m.end(), end)
            return []
        start = m.start()
        head = m.group()
        if head.startswith("sshpass"):
            k = _inside(text, start, memo)
            if k >= 0:
                return [(k, k, False, False)]  # its -p may be an option of this command
        elif start < memo.get("done", 0):
            return []
        if head[0] != "-" and not head.startswith("sshpass"):
            out: _Spans = []
            for s, e, ok, _ in _strings(text, start):
                if s < memo.get("done", 0):
                    continue
                if not (ok and check(text[s:e])):
                    out.append((s, e, False, True))
                    continue
                memo["done"] = _reach(text, s, s, e, memo)
                out.append((s, memo["done"], True, True))
            return out
        quoted = False
        command, args_at, end = memo.get("command", ("", 0, 0))
        if head.startswith("sshpass"):
            word = _word(text, v)
        elif head[1] != "-" or head in ("--user", "--proxy-user"):
            if start >= end:
                return []
            option = next(p for name, p in _SHORT if command.startswith(name))
            found = option.match(text, start)
            if found is None:
                return []
            if option is _SHORT[-1][1] and _LOGIN.match(text, args_at, start) is None:
                return []
            word = _word(text, found.end())
            quoted = _in_quotes(text, word)
            if word is not None and option is _USERPASS:
                word = _password(text, *word)
        else:
            if _OTHER_VALUE.match(text, v):
                return []
            if head.rstrip()[-3:].lower() == "key" and _KEY_FILE.match(text, v):
                return []
            word = _word(text, v)
            # Two spaces before a plain word is an aligned help text.
            if word and head[-2:].isspace() and text[word[0] : word[1]].isalpha():
                return []
        if word is None:
            return []
        s, e = word
        if _OPTION.match(text, s):
            return []
        keyed = _KEYED.search(text, s, e) is not None
        quoted = quoted or _in_quotes(text, word)
        pieces = [word] if keyed or quoted else _pieces(text, s, e)
        if not pieces or (head[:2] == "--" and head[-1] in " \t" and _short(pieces[0])):
            return []
        if not check(text[slice(*pieces[0])]):
            return [(*pieces[0], False, True)]
        if keyed:
            e = _reach(text, start, s, e, memo)
            pieces = [(s, e)]
            if start < end < e:
                memo["command"] = (command, args_at, _extent(text, e, memo))
        else:
            e = pieces[-1][1]
        memo["done"] = e
        return [(a, b, True, True) for a, b in pieces]

    def normalize(self, candidate: str) -> str:
        return candidate


register(CliPasswordDetector())
