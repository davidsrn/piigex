from __future__ import annotations

import bisect
import json
import re
import unicodedata
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal
from urllib.parse import quote, quote_plus

from piigex._fold import fold_text
from piigex._valuemap import MAP_WARNING, TOKEN_RE
from piigex._version import PIIGEX_VERSION
from piigex.core import Scrubber
from piigex.detectors import get_registry
from piigex.detectors.base import Detector
from piigex.tokens import TokenMap
from piigex.transcript import capture
from piigex.transcript import lexicon as lx
from piigex.transcript.capture import (
    AccountCandidate,
    Captures,
    HostCandidate,
    NameCandidate,
    Order,
    Strength,
)
from piigex.transcript.segments import Segment

ENCODED_ONLY_NOTE = "encoded-only account, not registered"
REGISTRY_KINDS = {"person": "PERSON", "user": "USER", "host": "HOST"}

_WS = re.compile(r"[ \t ]+")
_ENC = re.compile(r"[^A-Za-z0-9]")
# Left word boundary, escape-aware. capture._ESC and capture._CSI describe the same terminal
# sequences for prompt capture; keep the two in step when adding a sequence.
_LEFT = (
    r"(?:(?<![^\W_])|(?<=\\[nrtbfvae0])|(?<=\\u[0-9A-Fa-f]{4})|(?<=\\U[0-9A-Fa-f]{8})"
    r"|(?<=\\x[0-9A-Fa-f]{2})|(?<=%[0-9A-Fa-f]{2})|(?<=%u[0-9A-Fa-f]{4})"
    r"|(?<=[\[;?0-9][@-~])|(?<=\x1b[0-9=>])|(?<=[()][AB0-2])|(?<=\\e[0-9=>])"
    r"|(?<=\\x1[bB][0-9=>])|(?<=\\u001[bB][0-9=>])|(?<=\\033[0-9=>])|(?<=\\[0-7]{3}))"
)
_DOMAIN_SUFFIX = re.compile(r"(?P<base>[^.]{1,64})\.(?P<dom>[A-Z0-9][A-Z0-9-]{1,14})")
_STRENGTH_RANK: dict[str, int] = {"seed": 0, "strong": 1, "weak": 1, "confirm": 2}
Twin = tuple[tuple[str, ...], tuple[str, ...], bool, bool]
_SUFFIX = re.compile(r"['’][^\W\d_]{1,9}(?![^\W_])")


def _norm(text: str) -> str:
    return lx.key(_WS.sub(" ", text))


def name_key(entry: str) -> str:
    return _norm(" ".join(entry.split()))


def _sepless(text: str) -> str:
    return re.sub(r"[\s._-]", "", lx.key(text))


@dataclass(frozen=True)
class ValueEntry:
    kind: str
    value: str
    aliases: tuple[str, ...] = ()


class ValueStore:
    def __init__(self) -> None:
        self._entries: dict[str, ValueEntry] = {}
        self._links: dict[str, int] = {}
        self._person_tokens: dict[int, str] = {}

    def record(self, token: str, kind: str, value: str, aliases: Sequence[str] = ()) -> None:
        if token not in self._entries:
            self._entries[token] = ValueEntry(kind, value, tuple(aliases))

    # A USER token whose account is linked to a person. The map names the person's token
    # only when that token was written too (note_person_token follows its record), and the
    # link never allocates one.
    def link(self, token: str, person: int) -> None:
        self._links.setdefault(token, person)

    def note_person_token(self, person: int, token: str) -> None:
        self._person_tokens.setdefault(person, token)

    def get(self, token: str) -> ValueEntry | None:
        return self._entries.get(token)

    def __contains__(self, token: object) -> bool:
        return token in self._entries

    def __len__(self) -> int:
        return len(self._entries)

    def items(self) -> list[tuple[str, ValueEntry]]:
        return sorted(self._entries.items())

    def to_map(self) -> dict[str, Any]:
        tokens: dict[str, dict[str, Any]] = {}
        for tok, entry in self.items():
            item: dict[str, Any] = {"kind": entry.kind, "value": entry.value}
            if entry.kind == "person":
                item["aliases"] = list(entry.aliases)
            pid = self._links.get(tok)
            person = self._person_tokens.get(pid) if pid is not None else None
            if person is not None:
                item["person"] = person
            tokens[tok] = item
        return {
            "piigex_map": 1,
            "piigex_version": PIIGEX_VERSION,
            "warning": MAP_WARNING,
            "tokens": tokens,
        }


@dataclass
class Person:
    index: int
    name: str
    tokens: tuple[str, ...]
    words: tuple[str, ...]
    seed: bool
    aliases: tuple[str, ...] = ()
    cap_common: bool = False
    # Set only when every candidate came from a pack cue. merged holds the single-word groups
    # folded into this person: (word, seed, whether any of its candidates came from an
    # existing cue).
    packs: frozenset[str] = frozenset()
    merged: tuple[tuple[str, bool, bool], ...] = ()
    # Words a TR pack cue saw with a case suffix that was cut ("Yılmaz'dır").
    uncut: tuple[str, ...] = ()
    # Names an existing cue gave before a suffix was cut: (tokens, words, cap_common, False).
    # Each keeps every variant it had, so the cut never redacts less. A written twin (True)
    # holds the name as an identity line wrote it (with initials or reordered) and the name
    # words it gave.
    twins: tuple[Twin, ...] = ()

    @property
    def key(self) -> str:
        return lx.key(self.name)

    def common_like(self, word: str) -> bool:
        # For a pack-only person a word of its packs counts as a common word, unless a cue
        # saw that word alone as a name and it was merged into this person.
        if lx.is_common_like(word):
            return True
        if not self.packs:
            return False
        k = lx.key(word)
        return k in capture.pack_keys(self.packs) and all(lx.key(m[0]) != k for m in self.merged)

    def weak_core(self, word: str) -> bool:
        return self.common_like(word) or lx.is_hard_stop(word)

    def handles(self) -> set[str]:
        first = lx.key(self.words[0])
        last = lx.key(self.words[-1])
        out = {first, last}
        if len(self.words) >= 2:
            out |= {first + last, first[:1] + last}
            out |= {first + sep + last for sep in "._- "}
        return out


@dataclass
class Account:
    index: int
    value: str
    person: int | None = None
    spread: bool = False
    variants: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        return self.value.casefold()


@dataclass
class Host:
    index: int
    value: str
    always_spread: bool
    spread: bool = False
    same_as: Host | None = None

    @property
    def key(self) -> str:
        return self.value.casefold()

    @property
    def canonical(self) -> Host:
        return self.same_as if self.same_as is not None else self


_Kind = Literal["person", "user", "host"]


@dataclass(slots=True)
class _Hit:
    start: int
    end: int
    kind: _Kind
    persons: tuple[int, ...] = ()
    account: Account | None = None
    host: Host | None = None


@dataclass
class _Candidates:
    names: list[NameCandidate] = field(default_factory=list)
    accounts: list[AccountCandidate] = field(default_factory=list)
    hosts: list[HostCandidate] = field(default_factory=list)


def _seed_candidate(name: str, order: Order) -> NameCandidate | None:
    toks = tuple(name.split())
    if not toks:
        return None
    words = tuple(t for t in toks if t not in lx.PARTICLES) or toks
    return NameCandidate(toks, words, "seed", order, "seed")


def _alternation(variants: dict[str, bool]) -> re.Pattern[str] | None:
    if not variants:
        return None
    parts: list[str] = []
    firsts: set[str] = set()
    for alias in sorted(variants, key=lambda a: (-len(a), a)):
        body = _WS.sub(" ", alias)
        esc = "[ \\t\\u00a0]{1,3}".join(re.escape(p) for p in body.split(" "))
        insensitive = variants[alias]
        parts.append(f"(?i:{esc})" if insensitive else esc)
        c = body[0]
        firsts.add(c)
        if insensitive:
            firsts |= {c.lower(), c.upper(), c.casefold()}
    cls = "".join(re.escape(c) for c in sorted(firsts))
    return re.compile(_LEFT + r"(?=[" + cls + r"])(?:" + "|".join(parts) + r")(?![^\W_])")


class Registry:
    def __init__(self) -> None:
        self.persons: list[Person] = []
        self.accounts: list[Account] = []
        self.hosts: list[Host] = []
        self.notes: list[str] = []
        self.kept = 0
        self._accounts_by_key: dict[str, Account] = {}
        self._hosts_by_key: dict[str, Host] = {}
        self._alias_index: dict[str, tuple[int, ...]] = {}
        self._alias_re: re.Pattern[str] | None = None
        self._spread_index: dict[str, Account | Host] = {}
        self._spread_re: re.Pattern[str] | None = None
        self._recency: dict[int, int] = {}
        self._clock = 0
        self._scrubber: Scrubber | None = None
        self._dets: dict[str, Detector] | None = None
        self._encoded: list[tuple[str, Account]] = []
        self._plain: list[tuple[str, Account]] = []
        self._struct_ci: dict[str, tuple[int, ...]] = {}
        self._struct_cs: dict[str, tuple[int, ...]] = {}
        self._accounts_folded: dict[str, Account] = {}
        self._hosts_folded: dict[str, Host] = {}

    # --- pass 1 ---------------------------------------------------------------------------

    @classmethod
    def build(
        cls,
        segments: Sequence[Segment],
        *,
        names: Iterable[str] = (),
        keep: Iterable[str] = (),
        self_identity: bool = False,
        redact_remotes: bool = False,
    ) -> Registry:
        reg = cls()
        cand = _Candidates()
        for i, name in enumerate(names):
            seed = _seed_candidate(name, (0, i, 0))
            if seed is not None:
                cand.names.append(seed)
        if self_identity:
            reg._add_self(cand)
        caps = capture.capture(segments)
        cand.names.extend(caps.names)
        cand.accounts.extend(caps.accounts)
        cand.hosts.extend(caps.hosts)
        for host in cand.hosts:
            n = capture.mac_host_person(host.value)
            if n is not None:
                toks = (n,)
                if capture.acceptable(toks, lexicon=True):
                    cand.names.append(NameCandidate(toks, toks, "weak", host.order, "mac_host"))
        cand.names.extend(reg._confirm_mailboxes(caps, cand.names))
        reg._merge(cand.names, keep)
        ordered = sorted(cand.accounts, key=lambda a: a.order)
        plain = [a for a in ordered if a.rule != "encoded"]
        confirmed = {_wsfold(a.value) for a in plain if a.rule != "context_end" and _ends(a)}
        plain = [
            a
            for a in plain
            if a.rule != "context_end" or not any(_covers(v, a.value) for v in confirmed)
        ]
        longer = sorted({_wsfold(a.value) for a in plain}, key=lambda v: (-len(v), v))
        added: set[str] = set()
        for acc in plain:
            low, own = _wsfold(acc.tail), _wsfold(acc.value)
            if own in added:
                continue
            if not any(len(v) > len(own) and _prefix(low, v) for v in longer):
                reg._add_account(acc.value)
                added.add(own)
        reg._refresh_lookups()
        if any(a.rule == "encoded" and reg._encoded_match(a.tail) is None for a in ordered):
            reg.notes.append(ENCODED_ONLY_NOTE)
        hosts = sorted(cand.hosts, key=lambda h: h.order)
        for host in hosts:
            reg._add_host(host.value, host.always_spread)
        reg._add_host_labels(hosts)
        reg._alias_suffix_hosts()
        reg._add_remotes(caps.remotes, redact_remotes)
        reg._link_accounts()
        reg._compile()
        return reg

    def _add_self(self, cand: _Candidates) -> None:
        ident = capture.read_self_identity()
        self.notes.extend(ident.notes)
        if ident.git_name:
            seed = _seed_candidate(ident.git_name, (1, 0, 0))
            if seed is not None:
                cand.names.append(seed)
        if ident.account:
            if lx.is_excluded_account(ident.account):
                self.notes.append("self: OS account name is a generic account, skipped")
            else:
                cand.accounts.append(AccountCandidate(ident.account, (1, 0, 1), "self"))
        if ident.host:
            cand.hosts.append(
                HostCandidate(
                    ident.host,
                    (1, 0, 2),
                    bool(capture.WINDOWS_HOST.fullmatch(ident.host))
                    or bool(capture.SUFFIX_HOST.fullmatch(ident.host)),
                    "self",
                )
            )

    def _confirm_mailboxes(
        self, caps: Captures, names: Sequence[NameCandidate]
    ) -> list[NameCandidate]:
        known = {lx.key(w) for c in names for w in c.words}
        ordered = sorted(names, key=lambda c: c.order)
        sources: dict[tuple[str, str], tuple[str, ...]] = {}
        # A name word not seen in the text (from --name or --self) counts as a spelling too.
        extra: dict[str, dict[str, None]] = {}
        for c in ordered:
            if len(c.words) >= 2:
                sources.setdefault((lx.key(c.words[0]), lx.key(c.words[-1])), c.words)
            for w in c.words:
                forms = extra.setdefault(lx.key(w), {})
                if len(forms) <= capture.SPELLINGS:
                    forms[w] = None
        spellings: dict[str, dict[str, int]] = {}

        def spelled(k: str) -> dict[str, int]:
            got = spellings.get(k)
            if got is None:
                got = dict(caps.written.get(k, {}))
                for w in extra.get(k, {}):
                    if w in got:
                        continue
                    if capture.is_ascii_case(w):
                        if not any(capture.is_ascii_case(v) for v in got):
                            got[w] = 0
                    elif sum(not capture.is_ascii_case(v) for v in got) < capture.SPELLINGS:
                        got[w] = 0
                spellings[k] = got
            return got

        # One redaction adds at most _TWIN_BUDGET twins, in the order the mailboxes are
        # confirmed; past it a mailbox gets no twins, as before, so the person alternation
        # stays bounded.
        budget = _TWIN_BUDGET
        emitted: set[tuple[tuple[str, ...], tuple[str, ...]]] = set()
        out: list[NameCandidate] = []
        for mb in caps.mailboxes:
            if lx.is_mailbox_stop(mb.first) or lx.is_mailbox_stop(mb.last):
                continue
            local = (mb.first.capitalize(), mb.last.capitalize())
            kf, kl = lx.key(local[0]), lx.key(local[1])
            seen = (spelled(kf), spelled(kl))
            words = _mailbox_words(local, sources.get((kf, kl)), seen)
            if not capture.acceptable(words, lexicon=True):
                continue
            keys = {kf, kl}
            if not (keys & caps.capitalized or keys & known):
                continue
            out.append(NameCandidate(words, words, "confirm", mb.order, "mailbox"))
            # Every other spelling seen for a word, and the local part when its letter case
            # differs, is a twin: the same person, matched in that spelling too.
            alts: list[tuple[str, ...]] = []
            for i in (0, 1):
                for w in seen[i]:
                    if w != words[i] and not w.isascii() and not w.isupper():
                        alts.append(words[:i] + (w,) + words[i + 1 :])
            if tuple(lx.fold(w) for w in words) != local:
                alts.append(local)
            for alt in dict.fromkeys(alts):
                if (words, alt) in emitted:
                    continue
                if budget <= 0:
                    break
                budget -= 1
                emitted.add((words, alt))
                out.append(
                    NameCandidate(
                        words, words, "confirm", mb.order, "mailbox", raw_tokens=alt, raw_words=alt
                    )
                )
        return out

    def _merge(self, names: Sequence[NameCandidate], keep: Iterable[str] = ()) -> None:
        kept = {k for k in map(name_key, keep) if k}
        # A candidate made only of core titles ("Mr", "Frau Dr") is no person, unless it is a
        # seed. A candidate holding any other word is left as it is, so no name word is lost.
        names = [c for c in names if c.strength == "seed" or not lx.is_title_only(c.words)]
        groups: dict[str, list[NameCandidate]] = {}
        for c in sorted(names, key=lambda c: c.order):
            groups.setdefault(_norm(c.name), []).append(c)
        multi = [(k, g) for k, g in groups.items() if len(g[0].words) >= 2]
        single = [(k, g) for k, g in groups.items() if len(g[0].words) < 2]
        # Persons found only through identity anchors. A one-word name an existing cue gave
        # that folds into one of them keeps the alias it would get as a person of its own.
        identity_only: set[int] = set()
        # A kept name holding no seed gives no person. One word is dropped only where it
        # would be a person of its own, so a longer person never loses a variant.
        for key, group in multi:
            if key in kept and all(c.strength != "seed" for c in group):
                self.kept += 1
                continue
            # A group with any existing-cue candidate is built from those candidates only, so
            # it is the same person it is without the packs. Identity anchors only add to a
            # group that other cues found: the person keeps their packs and marks.
            core = [c for c in group if c.rule not in capture.IDENTITY_RULES] or group
            if core is group and all(c.rule in capture.IDENTITY_RULES for c in group):
                identity_only.add(len(self.persons))
            basis = [c for c in core if not c.packs] or core
            best = min(basis, key=lambda c: (_STRENGTH_RANK[c.strength], c.order))
            seed = any(c.strength == "seed" for c in basis)
            cap_common = any(c.cap_common for c in basis)
            self.persons.append(
                Person(
                    len(self.persons),
                    best.name,
                    best.tokens,
                    best.words,
                    seed,
                    cap_common=cap_common,
                    packs=_group_packs(core),
                    uncut=_group_uncut(group),
                    twins=_group_twins(group),
                )
            )
        for key, group in single:
            word = lx.key(group[0].words[0])
            seed = any(c.strength == "seed" for c in group)
            matches = [
                p
                for p in self.persons
                if not p.packs
                and len(p.words) >= 2
                and word in (lx.key(p.words[0]), lx.key(p.words[-1]))
            ]
            # A kept word gets no alias of its own from an identity-only person, as it gets
            # none as a person of its own.
            absorbed = [p for p in matches if p.index in identity_only]
            if absorbed and key in kept and not seed:
                self.kept += 1
            elif any(not c.packs for c in group):
                for p in absorbed:
                    p.merged += ((group[0].words[0], seed, True),)
            if len(matches) == 1:
                matches[0].seed = matches[0].seed or seed
                matches[0].uncut += _group_uncut(group)
                matches[0].twins += _group_twins(group)
                continue
            if len(matches) > 1:
                # The word is already an alias of each match. A form it was seen in before a
                # suffix cut ("Deniz'ım") is kept for each of them in the same way.
                for p in matches:
                    p.uncut += _group_uncut(group)
                    p.twins += _group_twins(group)
                continue
            found = [
                p
                for p in self.persons
                if p.packs
                and len(p.words) >= 2
                and word in (lx.key(p.words[0]), lx.key(p.words[-1]))
            ]
            if len(found) == 1:
                target = found[0]
                target.seed = target.seed or seed
                existing = any(not c.packs for c in group)
                target.merged += ((group[0].words[0], seed, existing),)
                target.uncut += _group_uncut(group)
                target.twins += _group_twins(group)
                continue
            if key in kept and not seed and not found:
                self.kept += 1
                continue
            basis = [c for c in group if not c.packs] or group
            best = min(basis, key=lambda c: (_STRENGTH_RANK[c.strength], c.order))
            self.persons.append(
                Person(
                    len(self.persons),
                    best.name,
                    best.tokens,
                    best.words,
                    seed,
                    packs=_group_packs(group),
                    uncut=_group_uncut(group),
                    twins=_group_twins(group),
                )
            )

    def _add_account(self, value: str) -> Account | None:
        if not value or lx.is_excluded_account(value):
            return None
        existing = self._accounts_by_key.get(value.casefold())
        if existing is not None:
            return existing
        dm = _DOMAIN_SUFFIX.fullmatch(value)
        if dm is not None:
            base = self._add_account(dm.group("base"))
            if base is not None:
                base.variants.append(value)
                self._accounts_by_key[value.casefold()] = base
            return base
        acc = Account(len(self.accounts), value)
        self.accounts.append(acc)
        self._accounts_by_key[acc.key] = acc
        return acc

    def _add_host(self, value: str, always: bool) -> None:
        if not value or lx.is_excluded_host(value) or lx.is_excluded_host(value.split(".")[0]):
            return
        existing = self._hosts_by_key.get(value.casefold())
        if existing is not None:
            existing.always_spread = existing.always_spread or always
            return
        host = Host(len(self.hosts), value, always)
        self.hosts.append(host)
        self._hosts_by_key[host.key] = host

    # The first label of a dotted host names the machine too ("build-07" for
    # build-07.example.internal). It is added for the --self host always, and for any other
    # host only when it holds a digit and a letter: a word label ("printer.lan") would redact
    # the word in prose, and a digit-only label ("2024.lan") a year.
    def _add_host_labels(self, hosts: Sequence[HostCandidate]) -> None:
        for host in hosts:
            if "." not in host.value:
                continue
            label = host.value.split(".", 1)[0]
            if host.rule == "self" or (
                any(ch.isdigit() for ch in label) and any(ch.isalpha() for ch in label)
            ):
                self._add_host(label, False)

    def _alias_suffix_hosts(self) -> None:
        for host in list(self.hosts):
            label = host.value.split(".", 1)[0].casefold()
            if "." not in host.value or label == host.key:
                continue
            target = self._hosts_by_key.get(label)
            if target is not None and target is not host and target.same_as is None:
                host.same_as = target

    def _add_remotes(self, remotes: Sequence[AccountCandidate], redact_all: bool) -> None:
        known: dict[str, Account | None] = {_sepless(a.value): a for a in self.accounts}
        for p in self.persons:
            for h in p.handles():
                known.setdefault(_sepless(h), None)
        for rem in sorted(remotes, key=lambda r: r.order):
            k = _sepless(rem.value)
            if lx.is_excluded_account(rem.value) or not k:
                continue
            if k in known:
                target = known[k]
                if target is not None:
                    self._accounts_by_key.setdefault(rem.value.casefold(), target)
                    continue
            elif not redact_all:
                continue
            acc = self._add_account(rem.value)
            if acc is not None:
                known[k] = acc

    def _link_accounts(self) -> None:
        handles = [(p.index, p.handles()) for p in self.persons]
        for acc in self.accounts:
            k = lx.key(acc.value)
            owners = [pid for pid, hs in handles if k in hs]
            if len(owners) == 1:
                acc.person = owners[0]
            acc.spread = len(acc.value) >= 4 and not lx.is_common(acc.value)
        for host in self.hosts:
            host.spread = host.always_spread or (
                len(host.value) >= 4 and not lx.is_common(host.value)
            )

    # --- aliases --------------------------------------------------------------------------

    @staticmethod
    def _word_variants(
        word: str,
        seed: bool,
        out: dict[str, bool],
        weak: Callable[[str], bool] | None = None,
    ) -> bool:
        weak = weak or _weak_core
        if " " in word:
            if not weak(word.split()[-1]):
                _put(out, _expand(word, upper=True), True)
                return True
            titled = " ".join(w[:1].upper() + w[1:] for w in word.split())
            _put(out, _dedupe(_expand(word, upper=True) + _expand(titled, upper=True)), False)
            return True
        if len(word) < 2:
            return False
        if weak(word):
            if not seed:
                return False
            cap = word[:1].upper() + word[1:]
            _put(out, _expand(cap, upper=False), False)
            return True
        if len(word) >= 3:
            _put(out, _expand(word, upper=True), True)
            return True
        _put(out, _expand(word, upper=True), False)
        return True

    def _person_aliases(self, p: Person) -> tuple[dict[str, bool], list[str]]:
        variants: dict[str, bool] = {}
        base: list[str] = []
        toks = p.tokens
        weak = p.weak_core if p.packs else None
        if len(p.words) >= 2:
            full = " ".join(toks)
            insensitive = not all(p.common_like(w) for w in p.words)
            shown = toks
            if not insensitive:
                shown = tuple(
                    t if t.casefold() in lx.PARTICLES else t[:1].upper() + t[1:] for t in toks
                )
            for sep in (" ", "_", "-", ".", ""):
                _put(variants, _expand(sep.join(shown), upper=True), insensitive)
            first = p.words[0]
            last_at = len(toks) - 1
            while last_at > 0 and toks[last_at - 1].casefold() in lx.PARTICLES:
                last_at -= 1
            last = " ".join(toks[last_at:])
            core = toks[-1] if last_at < len(toks) - 1 else last
            # A core title that leads the name ("Mr Popescu") is no alias of its own, so a later
            # "Mr Ion" keeps its "Mr". In the surname place ("Ion Frau") it is a name word, and
            # a seed keeps every alias it had.
            leads = (first,) if not p.seed and lx.is_core_title(first) else ()
            for w in dict.fromkeys((first, last, core)):
                if w in leads:
                    continue
                # Only a person found through the common-surname exception loses the
                # single-word alias; anyone else keeps the alias they had before it.
                if (
                    not p.seed
                    and p.cap_common
                    and lx.is_noalias_surname(w)
                    and lx.is_common_like(w)
                ):
                    continue
                seedish = p.seed or (p.cap_common and lx.is_common_surname(w))
                if w not in base and w != full and self._word_variants(w, seedish, variants, weak):
                    base.append(w)
        else:
            word = p.words[0]
            self._word_variants(word, p.seed or p.common_like(word), variants, weak)
        # A single-word group from an existing cue that was folded into a pack-only person
        # keeps the alias it would get as a person of its own.
        for word, seed, existing in p.merged:
            if (
                existing
                and self._word_variants(word, seed or lx.is_common_like(word), variants)
                and word not in base
            ):
                base.append(word)
        # A word seen with a cut case suffix is redacted whole too, so a wrong cut never leaves
        # the rest of the name in clear. When the stem is a weak word ("Deniz" is a TR word),
        # the whole word is matched capitalized only, as the stem would be.
        for word in dict.fromkeys(p.uncut):
            if (weak or _weak_core)(capture.cut_suffix(word)):
                self._word_variants(word, True, variants, lambda _w: True)
            else:
                self._word_variants(word, p.seed, variants, weak)
        for toks, words, cap_common, written in dict.fromkeys(p.twins):
            if written:
                self._written_aliases(p, toks, words, cap_common, variants)
                continue
            twin = Person(p.index, " ".join(toks), toks, words, p.seed, cap_common=cap_common)
            for v, insensitive in self._person_aliases(twin)[0].items():
                _put(variants, (v,), insensitive)
        _apostrophes(variants)
        return variants, base

    # The written form is one full-span alias (separators, case, folds, escapes); every
    # single-word alias comes from the name words, never from an initial or a reordered token.
    def _written_aliases(
        self,
        p: Person,
        toks: tuple[str, ...],
        words: tuple[str, ...],
        cap_common: bool,
        variants: dict[str, bool],
    ) -> None:
        insensitive = not all(p.common_like(w) for w in words)
        for sep in (" ", "_", "-", ".", ""):
            _put(variants, _expand(sep.join(toks), upper=True), insensitive)
        twin = Person(p.index, " ".join(words), words, words, p.seed, cap_common=cap_common)
        for v, ins in self._person_aliases(twin)[0].items():
            _put(variants, (v,), ins)

    def _compile(self) -> None:
        person_variants: dict[str, bool] = {}
        index: dict[str, set[int]] = {}
        struct_ci: dict[str, set[int]] = {}
        struct_cs: dict[str, set[int]] = {}
        for p in self.persons:
            variants, base = self._person_aliases(p)
            p.aliases = tuple(base)
            for v, insensitive in variants.items():
                person_variants[v] = person_variants.get(v, False) or insensitive
                index.setdefault(_norm(v), set()).add(p.index)
                if lx.is_common_like(v):
                    continue
                if insensitive:
                    struct_ci.setdefault(_norm(v), set()).add(p.index)
                else:
                    struct_cs.setdefault(unicodedata.normalize("NFC", v), set()).add(p.index)
        self._struct_ci = {k: tuple(sorted(v)) for k, v in struct_ci.items()}
        self._struct_cs = {k: tuple(sorted(v)) for k, v in struct_cs.items()}
        spread: dict[str, bool] = {}
        for acc in self.accounts:
            plain, escaped = _account_forms(acc)
            for v in (plain if acc.spread else []) + escaped:
                spread[v] = True
                self._spread_index.setdefault(_norm(v), acc)
        for host in self.hosts:
            if host.spread:
                spread[host.value] = True
                self._spread_index.setdefault(_norm(host.value), host)
        self._alias_index = {k: tuple(sorted(v)) for k, v in index.items()}
        self._alias_re = _alternation(person_variants)
        self._spread_re = _alternation(spread)
        self._refresh_lookups()

    def _refresh_lookups(self) -> None:
        enc: dict[str, Account] = {}
        plain: dict[str, Account] = {}
        folded: dict[str, Account] = {}
        for acc in self.accounts:
            for v in (acc.value, *acc.variants):
                enc.setdefault(_ENC.sub("-", v).casefold(), acc)
                plain.setdefault(v.casefold(), acc)
                folded.setdefault(lx.key(v), acc)
        self._encoded = sorted(enc.items(), key=lambda kv: (-len(kv[0]), kv[0]))
        self._plain = sorted(plain.items(), key=lambda kv: (-len(kv[0]), kv[0]))
        self._accounts_folded = folded
        self._hosts_folded = {lx.key(h.value): h for h in self.hosts}

    def _encoded_match(
        self, tail: str, table: list[tuple[str, Account]] | None = None
    ) -> tuple[int, Account] | None:
        low = tail.casefold()
        for form, acc in self._encoded if table is None else table:
            if _prefix(low, form):
                return len(form), acc
        return None

    @property
    def patterns(self) -> tuple[re.Pattern[str], ...]:
        return tuple(p for p in (self._alias_re, self._spread_re) if p is not None)

    # --- pass 2 ---------------------------------------------------------------------------

    def _context_hits(self, text: str) -> tuple[list[_Hit], list[_Hit]]:
        accounts: list[_Hit] = []
        hosts: list[_Hit] = []
        for ctx in capture.iter_contexts(text):
            if ctx.kind == "host":
                host = self._hosts_by_key.get(ctx.value.casefold())
                if host is not None:
                    hosts.append(_Hit(ctx.start, ctx.end, "host", host=host))
                continue
            acc: Account | None = None
            end = ctx.end
            if ctx.tail:
                em = self._encoded_match(ctx.tail, None if ctx.encoded else self._plain)
                if em is not None:
                    end, acc = ctx.start + em[0], em[1]
            if acc is None:
                acc = self._accounts_by_key.get(ctx.value.casefold())
            if acc is None:
                continue
            accounts.append(_Hit(ctx.start, end, "user", account=acc))
        return accounts, hosts

    def _alias_hits(self, sub: str, base: int) -> list[_Hit]:
        hits: list[_Hit] = []
        if self._alias_re is not None:
            last = 0
            for m in self._alias_re.finditer(sub):
                if m.start() < last:
                    continue
                pids = self._alias_index.get(_norm(m.group()))
                if pids:
                    last = self._suffix_end(self._alias_re, sub, m.start(), m.end())
                    hits.append(_Hit(base + m.start(), base + last, "person", pids))
        return hits

    # A hit whose last word goes on with a case suffix that is itself a variant ("Sol Nielsen"
    # before "'dır" when "Nielsen'dır" is known, or the account in "C:\Users\Yılmaz'dir")
    # takes the suffix too, so a shorter hit never leaves part of a longer variant in clear.
    @staticmethod
    def _suffix_end(pattern: re.Pattern[str], sub: str, start: int, end: int) -> int:
        sm = _SUFFIX.match(sub, end)
        if sm is None or not sm.group()[1:].islower():
            return end
        word_at = end
        while word_at > start and sub[word_at - 1].isalpha():
            word_at -= 1
        word = pattern.match(sub, word_at)
        return sm.end() if word is not None and word.end() == sm.end() else end

    def _spread_hits(self, sub: str, base: int) -> list[_Hit]:
        hits: list[_Hit] = []
        if self._spread_re is not None:
            for m in self._spread_re.finditer(sub):
                item = self._spread_index.get(_norm(m.group()))
                if isinstance(item, Account):
                    hits.append(_Hit(base + m.start(), base + m.end(), "user", account=item))
                elif isinstance(item, Host):
                    hits.append(_Hit(base + m.start(), base + m.end(), "host", host=item))
        return hits

    def _fill(
        self,
        text: str,
        gaps: list[tuple[int, int]],
        found: list[_Hit],
        *,
        spread: bool,
        clean: set[tuple[int, int]],
    ) -> None:
        work = list(gaps)
        while work:
            gs, ge = work.pop()
            sub = text[gs:ge]
            hits: list[_Hit] = []
            if (gs, ge) not in clean:
                hits = self._alias_hits(sub, gs)
            if not hits and spread:
                hits = self._spread_hits(sub, gs)
            if not hits:
                clean.add((gs, ge))
                continue
            found.extend(hits)
            pos = gs
            for h in hits:
                if h.start > pos:
                    work.append((pos, h.start))
                pos = h.end
            if pos < ge:
                work.append((pos, ge))

    def registry_hits(self, text: str, occupied: Sequence[tuple[int, int]]) -> list[_Hit]:
        n = len(text)
        occ = sorted(occupied)
        account_ctx, host_ctx = self._context_hits(text)
        # An account in a path, prompt or folder name keeps its own token, so it is accepted
        # before the person aliases. An account hit for a person that stops before a case
        # suffix or possessive in the same folder name ("C:\\Users\\Yılmaz’dır",
        # "D’arvenne’s") takes it too: the whole folder name is the account, as it is when
        # no person owns it.
        for h in account_ctx:
            if h.account is None or h.account.person is None:
                continue
            sm = _SUFFIX.match(text, h.end)
            if sm is not None and sm.group()[1:].islower():
                h.end = sm.end()
        # A cut account is handled as before the token split: a linked one is a person hit,
        # any other is accepted after the person aliases.
        first: list[_Hit] = []
        later: list[_Hit] = []
        for h in account_ctx:
            if not self._cut_account(text, h):
                first.append(h)
            elif h.account is not None and h.account.person is not None:
                first.append(_Hit(h.start, h.end, "person", (h.account.person,)))
            else:
                later.append(h)
        found = _accept(first, _SpanSet(occ))
        clean: set[tuple[int, int]] = set()
        self._fill(text, _gaps(sorted(occ + _spans(found)), n), found, spread=False, clean=clean)
        taken = sorted(occ + _spans(found))
        others = _accept(later + host_ctx, _SpanSet(taken))
        found.extend(others)
        self._fill(text, _gaps(sorted(taken + _spans(others)), n), found, spread=True, clean=clean)
        return found

    # An account hit is cut when the text goes on with a letter or digit (the ASCII-only
    # /home/ pattern reads "m.n" in "/home/m.núñez/") or when a person variant that starts
    # at a word start inside it runs past its end ("Yılmaz'dır" from the "Y" of
    # "/home/Yılmaz'dır/"). Taking it first would leave the rest of the name in clear.
    def _cut_account(self, text: str, h: _Hit) -> bool:
        if h.end < len(text) and text[h.end].isalnum():
            return True
        alias_re = self._alias_re
        if alias_re is None:
            return False
        for i in range(h.start, h.end):
            if i > h.start and (text[i - 1].isalnum() or not text[i].isalnum()):
                continue
            m = alias_re.match(text, i)
            if m is not None and m.end() > h.end:
                return True
        return False

    def _structural_hit(self, text: str) -> _Hit | None:
        if not text or TOKEN_RE.fullmatch(text):
            return None
        k = _norm(text)
        pids = self._struct_cs.get(unicodedata.normalize("NFC", text)) or self._struct_ci.get(k)
        if pids:
            return _Hit(0, len(text), "person", pids)
        if lx.is_common_like(text):
            return None
        acc = self._accounts_folded.get(k)
        if acc is not None:
            return _Hit(0, len(text), "user", account=acc)
        host = self._hosts_folded.get(k)
        if host is not None:
            return _Hit(0, len(text), "host", host=host)
        return None

    def _resolve(self, pids: tuple[int, ...]) -> int:
        if len(pids) == 1:
            return pids[0]
        seen = [(self._recency[p], p) for p in pids if p in self._recency]
        if seen:
            return max(seen)[1]
        return min(pids)

    def redact(
        self,
        text: str,
        token_map: TokenMap,
        scrubber: Scrubber,
        values: ValueStore,
        *,
        structural: bool = False,
    ) -> str:
        self._scrubber = scrubber
        if not text:
            return text
        if structural:
            hit = self._structural_hit(text)
            return text if hit is None else self._token_for(hit, text, token_map, values)
        existing = [m.span() for m in TOKEN_RE.finditer(text)]
        if self._dets is None:
            self._dets = get_registry()
        dets = self._dets
        spans: list[tuple[int, int, str]] = []
        taken = _SpanSet(existing)
        for m in scrubber.scan(text):
            if not m.valid or m.end <= m.start or taken.overlaps(m.start, m.end):
                continue
            det = dets.get(m.name)
            normalized = det.normalize(fold_text(m.value)) if det is not None else m.value
            tok = "{{" + f"{m.token}_{token_map.get(m.name, normalized)}" + "}}"
            values.record(tok, m.name, m.value)
            spans.append((m.start, m.end, tok))
        occupied = existing + [(s, e) for s, e, _ in spans]
        hits = sorted(self.registry_hits(text, occupied), key=lambda h: h.start)
        for h in hits:
            spans.append((h.start, h.end, self._token_for(h, text, token_map, values)))
        spans.sort()
        parts: list[str] = []
        pos = 0
        for s, e, tok in spans:
            parts.append(text[pos:s])
            parts.append(tok)
            pos = e
        parts.append(text[pos:])
        return "".join(parts)

    def _token_for(self, h: _Hit, text: str, token_map: TokenMap, values: ValueStore) -> str:
        raw = text[h.start : h.end]
        if h.kind == "person":
            pid = self._resolve(h.persons)
            if len(h.persons) == 1:
                self._clock += 1
                self._recency[pid] = self._clock
            p = self.persons[pid]
            tok = "{{PERSON_" + str(token_map.get("person", p.key)) + "}}"
            values.record(tok, "person", p.name, p.aliases)
            values.note_person_token(pid, tok)
            return tok
        if h.kind == "user" and h.account is not None:
            tok = "{{USER_" + str(token_map.get("user", h.account.key)) + "}}"
            values.record(tok, "user", raw)
            if h.account.person is not None:
                values.link(tok, h.account.person)
            return tok
        assert h.host is not None
        tok = "{{HOST_" + str(token_map.get("host", h.host.canonical.key)) + "}}"
        values.record(tok, "host", raw)
        return tok

    # --- audit ----------------------------------------------------------------------------

    def audit(
        self, text: str, *, scrubber: Scrubber | None = None, structural: bool = False
    ) -> int:
        if structural:
            return int(self._structural_hit(text) is not None)
        sc = scrubber if scrubber is not None else self._scrubber
        if sc is None:
            raise ValueError("audit needs a Scrubber: pass scrubber= or call redact() first")
        tokens = [m.span() for m in TOKEN_RE.finditer(text)]
        free = _SpanSet(tokens)
        spans: list[tuple[int, int]] = []
        for m in sc.scan(text):
            if m.valid and not free.overlaps(m.start, m.end):
                spans.append((m.start, m.end))
        spans.extend((h.start, h.end) for h in self.registry_hits(text, tokens))
        count = 0
        last_end = -1
        for s, e in sorted(spans):
            if s >= last_end:
                count += 1
                last_end = e
        return count


class _SpanSet:
    def __init__(self, spans: Sequence[tuple[int, int]]) -> None:
        self._starts = [st for st, _ in spans]
        self._ends = [en for _, en in spans]

    def overlaps(self, start: int, end: int) -> bool:
        i = bisect.bisect_right(self._starts, start)
        if i > 0 and self._ends[i - 1] > start:
            return True
        return i < len(self._starts) and self._starts[i] < end


def _spans(hits: Iterable[_Hit]) -> list[tuple[int, int]]:
    return [(h.start, h.end) for h in hits]


def _accept(hits: Iterable[_Hit], taken: _SpanSet) -> list[_Hit]:
    out: list[_Hit] = []
    last_end = -1
    for h in sorted(hits, key=lambda h: (h.start, -h.end)):
        if h.end <= h.start or h.start < last_end or taken.overlaps(h.start, h.end):
            continue
        out.append(h)
        last_end = h.end
    return out


def _gaps(spans: Sequence[tuple[int, int]], n: int) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    pos = 0
    for st, en in spans:
        if st > pos:
            out.append((pos, st))
        pos = max(pos, en)
    if pos < n:
        out.append((pos, n))
    return out


def _weak_core(word: str) -> bool:
    return lx.is_common_like(word) or lx.is_hard_stop(word)


def _group_uncut(group: Sequence[NameCandidate]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(u for c in group for u in c.uncut))


# A variant with an apostrophe is also matched with the other spelling ("Yılmaz'dır" and
# "Yılmaz’dır"), so a suffix written either way extends a hit (_suffix_end).
def _apostrophes(variants: dict[str, bool]) -> None:
    for v, insensitive in list(variants.items()):
        if "'" in v or "’" in v:
            for other in (v.replace("’", "'"), v.replace("'", "’")):
                _put(variants, (other,), insensitive)


_TR_LETTERS = frozenset("ğĞıİşŞ")
_TWIN_BUDGET = 64


def _tr_title(word: str) -> str:
    return word[:1] + word[1:].replace("I", "ı").replace("İ", "i").lower()


# A mailbox person is spelled as the earliest name with the same two keys, unless both its
# words are ASCII (the local part then, as before). An all-caps name, or no name at all, takes
# each word from the spellings seen: the most frequent one not all upper case wins (the first
# seen on a tie), else the all-caps form is title-cased (the Turkish way when a spelling of
# the pair holds a Turkish letter). A word whose pick is ASCII keeps the local part.
def _mailbox_words(
    local: tuple[str, str],
    source: tuple[str, ...] | None,
    seen: tuple[dict[str, int], dict[str, int]],
) -> tuple[str, str]:
    if source is not None:
        pair = (source[0], source[-1])
        if all(w.isascii() for w in pair) and not any(w.isupper() for w in pair):
            return local
        if not any(w.isupper() for w in pair):
            return pair
    turkish = any(ch in _TR_LETTERS for forms in seen for w in forms for ch in w)
    out: list[str] = []
    for i in (0, 1):
        forms = seen[i]
        mixed = _most_seen(w for w in forms.items() if not w[0].isupper())
        upper = _most_seen(w for w in forms.items() if w[0].isupper())
        if mixed is not None:
            out.append(local[i] if mixed.isascii() else mixed)
        elif upper is not None and turkish:
            out.append(_tr_title(upper))
        elif upper is not None and not upper.isascii():
            out.append(upper[:1] + upper[1:].lower())
        else:
            out.append(local[i])
    return out[0], out[1]


def _most_seen(items: Iterable[tuple[str, int]]) -> str | None:
    best: tuple[str, int] | None = None
    for item in items:
        if best is None or item[1] > best[1]:
            best = item
    return None if best is None else best[0]


def _group_twins(group: Sequence[NameCandidate]) -> tuple[Twin, ...]:
    return tuple(
        dict.fromkeys(
            (c.raw_tokens, c.raw_words, c.cap_common, c.written) for c in group if c.raw_tokens
        )
    )


def _group_packs(group: Sequence[NameCandidate]) -> frozenset[str]:
    if any(not c.packs for c in group):
        return frozenset()
    return frozenset(code for c in group for code in c.packs)


def _covers(confirmed: str, value: str) -> bool:
    folded = _wsfold(value)
    return folded == confirmed or folded.startswith(confirmed + " ")


def _wsfold(text: str) -> str:
    return _WS.sub(" ", text).casefold()


def _ends(acc: AccountCandidate) -> bool:
    rest = acc.tail[len(acc.value) :].lstrip(" \t")
    return not rest or rest[0] in "\\/>\"'`)]\r\n"


def _prefix(low: str, form: str) -> bool:
    return low.startswith(form) and (len(low) == len(form) or not low[len(form)].isalnum())


def _dedupe(items: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(i for i in items if i))


def _escaped_forms(form: str) -> list[str]:
    if form.isascii():
        return []
    esc = json.dumps(form)[1:-1]
    upper = re.sub(r"\\u([0-9a-f]{4})", lambda m: "\\u" + m.group(1).upper(), esc)
    return [esc, upper, quote(form, safe=""), quote_plus(form, safe="")]


def _expand(alias: str, *, upper: bool) -> list[str]:
    bases = _dedupe([alias, lx.fold(alias), lx.fold_german(alias)])
    if upper:
        bases = _dedupe(bases + [b.upper() for b in bases])
    forms = _dedupe(_nfs(bases))
    out = list(forms)
    for f in forms:
        out.extend(_escaped_forms(f))
    return _dedupe(out)


def _nfs(items: Iterable[str]) -> list[str]:
    out: list[str] = []
    for b in items:
        out.append(unicodedata.normalize("NFC", b))
        out.append(unicodedata.normalize("NFD", b))
    return out


def _account_forms(acc: Account) -> tuple[list[str], list[str]]:
    plain = _dedupe(_nfs((acc.value, *acc.variants)))
    escaped = _dedupe(e for f in plain for e in _escaped_forms(f))
    return plain, escaped


def _put(out: dict[str, bool], forms: Iterable[str], insensitive: bool) -> None:
    for v in forms:
        if insensitive:
            out[v] = True
        else:
            out.setdefault(v, False)


__all__ = [
    "MAP_WARNING",
    "REGISTRY_KINDS",
    "TOKEN_RE",
    "Account",
    "Host",
    "Person",
    "Registry",
    "Strength",
    "ValueEntry",
    "ValueStore",
]
