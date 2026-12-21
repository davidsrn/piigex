"""Command-line interface for piigex."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import stat
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from piigex._version import PIIGEX_VERSION, stdnum_version
from piigex.core import Scrubber, map_format_error
from piigex.detectors import SelectionError
from piigex.tokens import TokenMap


def _csv(value: str | None) -> list[str] | None:
    # Empty entries are dropped: "es_dni," is es_dni. Nothing left means the option
    # was not given, as for an empty string.
    entries = [v.strip() for v in value.split(",")] if value else []
    return [v for v in entries if v] or None


def _detectors_arg(args: argparse.Namespace) -> list[str] | None:
    # An empty list for "--detectors ,": the other checks still run on it, and
    # _selection_message then adds "no detectors selected".
    return [] if _no_detectors(args) else _csv(args.detectors)


def _selection_message(args: argparse.Namespace, exc: SelectionError | None) -> str | None:
    parts = [exc.cli] if exc is not None else []
    if _no_detectors(args):
        parts.append("no detectors selected")
    return "; ".join(parts) or None


def _build_scrubber(args: argparse.Namespace) -> Scrubber:
    return Scrubber(
        detectors=_detectors_arg(args),
        exclude=_csv(args.exclude),
        regions=_csv(args.regions),
        min_feasibility=args.min_feasibility,
        validate=not args.no_validate,
        stable_tokens=getattr(args, "stable_tokens", False)
        or bool(getattr(args, "map_path", None)),
        token_format=getattr(args, "token_format", "{{{name}}}"),
        prefer=_csv(args.prefer),
    )


def _no_detectors(args: argparse.Namespace) -> bool:
    # "--detectors ," names an empty set on purpose; "--detectors ''" is not given.
    value: str | None = args.detectors
    return value is not None and "," in value and _csv(value) is None


class _InputError(Exception):
    pass


def _read_scrub_input(path: str, *, as_json: bool, suffix: str) -> tuple[str, str]:
    # The text to scan and the encoding to write it back in. Text is decoded as the
    # transcript command decodes it; JSON is UTF-8, or UTF-16 or UTF-32 with a BOM.
    # Line endings are kept as they are.
    from piigex._encoding import BOMS, bom_run, decode_bytes, decode_input

    try:
        if path == "-" and getattr(sys.stdin, "buffer", None) is None:
            text, encoding = sys.stdin.read(), "utf-8"
        else:
            data = _read_input(path)
            if not as_json:
                return decode_input(data)
            if any(data.startswith(bom) for bom, _, _ in BOMS):
                # UTF-16 or UTF-32, with the transcript messages for a bad length.
                text = decode_bytes(data)[0]
            else:
                text = data.decode("utf-8")
            encoding = "utf-8"
    except OSError as exc:
        raise _InputError(f"cannot read {path}: {exc.strerror or exc}") from None
    except UnicodeDecodeError:
        # RFC 8259: JSON exchanged between systems is UTF-8.
        raise _InputError(f"JSON input must be UTF-8{suffix}") from None
    except ValueError as exc:
        raise _InputError(f"{exc}{suffix}") from None
    if as_json:
        text = text[len(bom_run(text)) :]
    return text, encoding


def _is_dir(path: str) -> bool:
    try:
        return Path(path).is_dir()
    except (OSError, ValueError):
        return False


def _path_error(
    *,
    read: str | None = None,
    read_map: str | None = None,
    write: str | None = None,
    write_map: str | None = None,
) -> str | None:
    # Checked before anything is read or staged, so the message names the path
    # instead of a bare "Permission denied" (what Windows says for a directory).
    for what, path in (("", read), ("map ", read_map)):
        if path and path != "-" and _is_dir(path):
            return f"cannot read {what}{path}: is a directory"
    for what, path in (("", write), ("map ", write_map)):
        if not path or path == "-":
            continue
        if _is_dir(path):
            return f"cannot write {what}{path}: is a directory; nothing written"
        if not _is_dir(os.path.dirname(os.path.abspath(path))):
            return f"cannot write {what}{path}: no such directory; nothing written"
    return None


def _load_json(text: str, what: str = "invalid JSON input") -> tuple[Any, str | None]:
    # The parsed value, or None and the error for "piigex: <what> ...".
    try:
        return json.loads(text), None
    except json.JSONDecodeError as exc:
        return None, f"{what} at line {exc.lineno}, column {exc.colno}: {exc.msg}"
    except ValueError:
        # int() refuses more than sys.get_int_max_str_digits() digits (4300 by default).
        return None, f"{what}: number too long"
    except RecursionError:
        return None, f"{what}: nesting too deep"


def _stream_is(fd: int, path: str) -> bool:
    # Whether a standard stream is redirected from or to this existing file.
    try:
        st = os.fstat(fd)
        return stat.S_ISREG(st.st_mode) and os.path.samestat(st, os.stat(path))
    except (OSError, ValueError):
        return False


def _closed_stream(source: str, *, to_file: bool = False, hint: str = "") -> str | None:
    # Python sets a standard stream to None when it was closed at startup (<&- or >&-).
    if source == "-" and sys.stdin is None:
        return "standard input is closed; give a file to read"
    if not to_file and sys.stdout is None:
        return f"standard output is closed{hint}"
    return None


def _path_refusal(args: argparse.Namespace, *, reads_map: bool = False) -> str | None:
    # For the commands with -o and --map. restore reads its map, the others write it.
    map_path: str | None = args.map_path
    output: str | None = args.output
    source: str = args.input
    from_stdin = source == "-"
    to_file = bool(output) and output != "-"
    if to_file and (_same_file(source, output) or (from_stdin and _stream_is(0, str(output)))):
        return "refusing to write the output over the input"
    closed = _closed_stream(source, to_file=to_file, hint="; use -o FILE")
    if closed:
        return closed
    if not map_path:
        return None
    if map_path == "-":
        return "--map needs a file path, not '-'"
    if reads_map:
        if _same_file(map_path, output) or (not to_file and _stream_is(1, map_path)):
            return "refusing to write the output over the map"
        return None
    if _same_file(map_path, output):
        return "the map and the output must be different files"
    if _same_file(map_path, source) or (from_stdin and _stream_is(0, map_path)):
        return "refusing to write the map over the input"
    if _stream_is(1, map_path):
        return "refusing to write the map over the file standard output goes to"
    return None


def _scrub_refusal(args: argparse.Namespace) -> str | None:
    refusal = _path_refusal(args)
    if refusal or not args.map_path:
        return refusal
    fmt_error = map_format_error(args.token_format)
    return fmt_error and fmt_error.replace("used with a token_map", "used with --map")


def _cmd_scrub(args: argparse.Namespace) -> int:
    from piigex._encoding import CP1252_NOTE, bom_run, encode_text

    refusal = _scrub_refusal(args)
    if refusal:
        _err(f"{refusal}; nothing written")
        return 2
    # Built before any read or write: a mistyped or opt-in-only selection must not
    # silently redact less.
    try:
        scrubber = _build_scrubber(args)
    except SelectionError as exc:
        _err(str(_selection_message(args, exc)))
        return 2
    message = _selection_message(args, None)
    if message:
        _err(message)
        return 2
    path_error = _path_error(read=args.input, write=args.output, write_map=args.map_path)
    if path_error:
        _err(path_error)
        return 2
    try:
        text, encoding = _read_scrub_input(
            args.input, as_json=args.json, suffix="; nothing written"
        )
    except _InputError as exc:
        _err(str(exc))
        return 2
    tm = TokenMap() if args.map_path else None
    if args.json:
        obj, json_error = _load_json(text)
        if json_error:
            _err(f"{json_error}; nothing written")
            return 2
        try:
            result = json.dumps(scrubber.clean_json(obj, token_map=tm))
        except RecursionError:
            _err("invalid JSON input: nesting too deep; nothing written")
            return 2
    else:
        if encoding == "cp1252":
            _err(f"note: {CP1252_NOTE}")
        # The byte order mark run is written back as it came and never scanned.
        bom = bom_run(text)
        result = bom + scrubber.clean(text[len(bom) :], token_map=tm)
    try:
        out = encode_text(result, encoding)
        map_data = None
        if tm is not None:
            from piigex.transcript.redactor import dump_map

            value_map = tm.to_map()
            if encoding != "utf-8":
                # Tells restore to read the reply in the input's encoding (with the
                # same stray bytes when it was mixed).
                value_map["source_encoding"] = encoding
            map_data = encode_text(dump_map(value_map), "utf-8")
    except UnicodeEncodeError:
        # A lone surrogate (from a JSON \ud800 escape, say) has no UTF-8 form.
        _err("a value cannot be written as UTF-8 (it holds a lone surrogate); nothing written")
        return 2
    return _write_result(args.output, args.map_path, result, out, map_data)


def _cmd_scan(args: argparse.Namespace) -> int:
    from piigex._encoding import bom_run

    closed = _closed_stream(args.input)
    if closed:
        _err(closed)
        return 2
    try:
        scrubber = _build_scrubber(args)
    except SelectionError as exc:
        _err(str(_selection_message(args, exc)))
        return 2
    message = _selection_message(args, None)
    if message:
        _err(message)
        return 2
    path_error = _path_error(read=args.input)
    if path_error:
        _err(path_error)
        return 2
    try:
        text, _ = _read_scrub_input(args.input, as_json=args.json, suffix="")
    except _InputError as exc:
        _err(str(exc))
        return 2
    if args.json:
        obj, json_error = _load_json(text)
        if json_error:
            _err(json_error)
            return 2
        try:
            matches = scrubber.scan_json(obj)
        except RecursionError:
            _err("invalid JSON input: nesting too deep")
            return 2
    else:
        # Offsets count code points after the byte order mark run.
        matches = scrubber.scan(text[len(bom_run(text)) :])
    output = [
        {
            "name": m.name,
            "token": m.token,
            "start": m.start,
            "end": m.end,
            "value": m.value,
            "valid": m.valid,
            "path": m.path,
        }
        for m in matches
    ]
    result = json.dumps(output)
    return _write_result(None, None, result, result.encode("ascii"))


# --- transcript and restore ---------------------------------------------------------------


def _err(message: str) -> None:
    _to_stderr(f"piigex: {message}\n")


def _to_stderr(text: str) -> None:
    if sys.stderr is not None:  # closed at startup (2>&-)
        sys.stderr.write(text)
        sys.stderr.flush()


def _same_file(a: str | None, b: str | None) -> bool:
    if not a or not b or a == "-" or b == "-":
        return False
    pa, pb = Path(a), Path(b)
    with contextlib.suppress(OSError):
        if pa.exists() and pb.exists():
            return os.path.samefile(pa, pb)
    ra, rb = os.path.realpath(pa), os.path.realpath(pb)
    if os.path.normcase(ra) == os.path.normcase(rb):
        return True
    # normcase folds case on Windows only. A new out.json and OUT.json in one
    # case-insensitive directory (the macOS default) are one file too.
    (da, na), (db, nb) = os.path.split(ra), os.path.split(rb)
    if na.casefold() != nb.casefold():
        return False
    try:
        return os.path.samefile(da, db) and (na == nb or _case_insensitive(da))
    except OSError:
        return False


def _case_insensitive(directory: str) -> bool:
    # A directory folds case when a case-swapped spelling of it stats as the same
    # directory. The last name is swapped first; one with no letters swaps the path.
    head, tail = os.path.split(directory)
    for spelling in (os.path.join(head, tail.swapcase()), directory.swapcase()):
        if spelling != directory:
            try:
                return os.path.samefile(spelling, directory)
            except OSError:
                return False
    return False


def _read_input(path: str) -> bytes:
    if path == "-":
        buf = getattr(sys.stdin, "buffer", None)
        if buf is not None:
            data: bytes = buf.read()
            return data
        return sys.stdin.read().encode("utf-8")
    return Path(path).read_bytes()


# A file's bytes and permission bits before this run replaced it, or None when it
# did not exist.
_Old = tuple[bytes, int] | None


def _old_file(path: str) -> _Old:
    try:
        return Path(path).read_bytes(), stat.S_IMODE(os.stat(path).st_mode)
    except FileNotFoundError:
        return None


def _stage(path: str, data: bytes, *, private: bool = False, mode: int | None = None) -> str:
    # A new map is 0600 (mkstemp), a new output follows the umask, and an output
    # that is replaced keeps its mode. mode puts a rolled-back file's mode back.
    target = Path(path)
    if mode is None and not private:
        with contextlib.suppress(OSError):
            mode = stat.S_IMODE(os.stat(target).st_mode)
    fd, tmp = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=target.parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if mode is not None and not _WINDOWS:
            os.chmod(tmp, mode)
        elif not private:
            mask = os.umask(0)
            os.umask(mask)
            os.chmod(tmp, 0o666 & ~mask)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    return tmp


class PartialWriteError(OSError):
    def __init__(self, path: str, cause: OSError) -> None:
        super().__init__(cause.errno, cause.strerror or str(cause))
        self.path = path


_WINDOWS = sys.platform == "win32"
_REPLACE_DELAYS = (0.01, 0.02, 0.04, 0.08, 0.16)


def _replace(src: str, dst: str) -> None:
    # On Windows a file that was just written can be held open for a moment by a
    # virus scanner or the search indexer, and renaming over it then fails with
    # "Access is denied". Retry for about 0.3 s before treating it as a failure.
    for delay in _REPLACE_DELAYS if _WINDOWS else ():
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            time.sleep(delay)
    os.replace(src, dst)


def _publish(staged: list[tuple[str, str]]) -> None:
    # Every file is fully written to a temporary file first; they are renamed into
    # place only after all of them were written. If a later rename fails, the
    # files already renamed get their old content and mode back (or are removed
    # when they did not exist), so an output never sits next to a map from another run.
    done: list[tuple[str, _Old]] = []
    try:
        while staged:
            tmp, path = staged[0]
            old = _old_file(path) if len(staged) > 1 else None
            _replace(tmp, path)
            staged.pop(0)
            done.append((path, old))
    except OSError:
        _roll_back(done)
        raise
    finally:
        for tmp, _ in staged:
            with contextlib.suppress(OSError):
                os.unlink(tmp)


def _roll_back(done: list[tuple[str, _Old]]) -> None:
    for path, old in reversed(done):
        try:
            if old is None:
                os.unlink(path)
            else:
                _publish([(_stage(path, old[0], private=True, mode=old[1]), path)])
        except OSError as exc:
            raise PartialWriteError(path, exc) from exc


def _emit(text: str, data: bytes) -> None:
    buf = getattr(sys.stdout, "buffer", None)
    if buf is None:
        sys.stdout.write(text)
        return
    sys.stdout.flush()
    buf.write(data)
    buf.flush()


def _discard_stdout() -> None:
    # What could not be written is still buffered. Python writes it again at exit,
    # fails again and exits with status 120, so it goes to the null device.
    with contextlib.suppress(OSError, ValueError, AttributeError):
        fd = sys.stdout.fileno()
        null = os.open(os.devnull, os.O_WRONLY)
        os.dup2(null, fd)
        os.close(null)


def _write_result(
    output: str | None, map_path: str | None, text: str, out: bytes, map_data: bytes | None = None
) -> int:
    # The output, to a file or standard output, and the map when there is one.
    to_file = output if output != "-" else None
    staged: list[tuple[str, str]] = []
    try:
        # The map goes first: when it cannot be replaced, the output is untouched.
        old_map: _Old = None
        if map_path and map_data is not None:
            if not to_file:
                old_map = _old_file(map_path)
            staged.append((_stage(map_path, map_data, private=True), map_path))
        if to_file:
            staged.append((_stage(to_file, out), to_file))
        _publish(staged)
        if not to_file:
            try:
                _emit(text, out)
            except (OSError, ValueError) as exc:
                _discard_stdout()
                kept = ""
                if map_path and map_data is not None:
                    # The map must never exist without its output, so it goes back.
                    _roll_back([(map_path, old_map)])
                    kept = "; no map was kept"
                detail = exc.strerror if isinstance(exc, OSError) and exc.strerror else exc
                _err(f"cannot write to standard output: {detail}{kept}")
                return 2
    except PartialWriteError as exc:
        _err(
            f"cannot write: {exc.strerror}; {exc.path} could not be put back and does not "
            "match the other files of this run; delete it"
        )
        return 2
    except OSError as exc:
        _err(f"cannot write: {exc.strerror or exc}; nothing written")
        return 2
    finally:
        for tmp, _ in staged:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
    return 0


class _ListFileError(Exception):
    pass


def _read_list_file(path: str, what: str) -> list[str]:
    # One entry per line; blank lines and # comments are skipped. The message names the
    # path only, never the content or the exception text.
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        raise _ListFileError(
            f"cannot read {what} {path}: {exc.strerror or 'cannot open the file'}"
        ) from None
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise _ListFileError(f"cannot read {what} {path}: not UTF-8") from None
    lines = (line.strip() for line in text.split("\n"))
    return [line for line in lines if line and not line.startswith("#")]


def _list_file_refusal(args: argparse.Namespace) -> str | None:
    for option, paths, what in (
        ("--names-file", args.names_files, "names file"),
        ("--keep-file", args.keep_files, "keep file"),
    ):
        for path in paths:
            if path == "-":
                return f"{option} needs a file path, not '-'"
            if _same_file(path, args.output):
                return f"the {what} {path} is also the output"
            if _same_file(path, args.map_path):
                return f"the {what} {path} is also the map"
    return None


def _overlap(names: list[str], keep: list[str]) -> int:
    from piigex.transcript.registry import name_key

    kept = {k for k in map(name_key, keep) if k}
    return len({k for k in map(name_key, names) if k} & kept)


def _cmd_transcript(args: argparse.Namespace) -> int:
    from piigex.transcript.redactor import (
        TranscriptRedactor,
        dump_map,
        encode_output,
        encode_text,
    )
    from piigex.transcript.segments import TranscriptFormatError

    selection: dict[str, Any] = {
        "detectors": _detectors_arg(args),
        "exclude": _csv(args.exclude),
        "regions": _csv(args.regions),
        "prefer": _csv(args.prefer),
        "secrets": not args.no_secrets,
    }
    try:
        # The selection is checked before any file is read, the name lists included.
        TranscriptRedactor(**selection)
    except SelectionError as exc:
        _err(str(_selection_message(args, exc)))
        return 2
    message = _selection_message(args, None)
    if message:
        _err(message)
        return 2
    refusal = _path_refusal(args)
    if refusal:
        _err(f"{refusal}; nothing written")
        return 2
    path_error = _path_error(read=args.input, write=args.output, write_map=args.map_path)
    if path_error:
        _err(path_error)
        return 2
    refusal = _list_file_refusal(args)
    if refusal:
        _err(f"{refusal}; nothing written")
        return 2
    names = list(args.names)
    keep = list(args.keep)
    try:
        for path in args.names_files:
            names += _read_list_file(path, "names file")
        for path in args.keep_files:
            keep += _read_list_file(path, "keep file")
    except _ListFileError as exc:
        _err(f"{exc}; nothing written")
        return 2
    both = _overlap(names, keep)
    if both:
        _err(f"warning: {both} name(s) are in both --name and --keep; they are redacted")
    redactor = TranscriptRedactor(
        names=names,
        keep=keep,
        self_identity=args.self_identity,
        redact_remotes=args.redact_remotes,
        **selection,
    )
    try:
        data = _read_input(args.input)
    except OSError as exc:
        _err(f"cannot read {args.input}: {exc.strerror or exc}")
        return 2
    filename = None if args.input == "-" else args.input
    try:
        result = redactor.redact_bytes(data, format=args.format, filename=filename)
    except TranscriptFormatError as exc:
        _err(f"{exc}; nothing written")
        return 2
    report: dict[str, Any] = result.report
    if args.report:
        _to_stderr(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    else:
        for note in report["notes"]:
            _err(f"note: {note}")
    failures = report["audit"]["failures"]
    stray = report["audit"]["failure_kinds"].get("stray_bytes", 0)
    if stray:
        _err(
            f"{stray} value(s) touch bytes that are not valid UTF-8; convert the file to "
            "UTF-8 (for example from Windows-1252) and run again"
        )
    if failures and not args.no_strict:
        _err(
            f"the leak audit found {failures} value(s) the redaction missed; nothing written "
            "(run with --report for the kinds, or --no-strict to write anyway)"
        )
        return 1
    try:
        out, _ = encode_output(result.text, result.encoding)
        map_data = encode_text(dump_map(result.token_map), "utf-8") if args.map_path else None
    except UnicodeEncodeError:  # pragma: no cover
        # Defensive: the input was decoded strictly in this encoding (or with
        # surrogateescape) and tokens are ASCII, so the output always encodes.
        _err(f"the output cannot be written as {result.encoding}; nothing written")
        return 2
    code = _write_result(args.output, args.map_path, result.text, out, map_data)
    if code:
        return code
    if failures:
        _err(f"warning: the leak audit found {failures} value(s) the redaction missed")
    warnings = report["audit"]["warnings"]
    if warnings and not args.report:
        _err(f"audit: {warnings} warning(s), see --report")
    if not args.map_path:
        _err("no map written (use --map FILE); tokens in this output cannot be restored")
    return 0


def _cmd_restore(args: argparse.Namespace) -> int:
    from piigex.transcript.redactor import decode_as, encode_output, restore
    from piigex.transcript.segments import TranscriptFormatError

    refusal = _path_refusal(args, reads_map=True)
    if refusal:
        _err(f"{refusal}; nothing written")
        return 2
    path_error = _path_error(read=args.input, read_map=args.map_path, write=args.output)
    if path_error:
        _err(path_error)
        return 2
    try:
        raw_map = Path(args.map_path).read_bytes().decode("utf-8-sig", errors="surrogateescape")
    except OSError as exc:
        _err(f"cannot read map {args.map_path}: {exc.strerror or exc}")
        return 2
    token_map, json_error = _load_json(raw_map, "the map is not valid JSON")
    if json_error:
        _err(json_error)
        return 2
    try:
        data = _read_input(args.input)
    except OSError as exc:
        _err(f"cannot read {args.input}: {exc.strerror or exc}")
        return 2
    try:
        source = token_map.get("source_encoding") if isinstance(token_map, dict) else None
        text, encoding, decode_note = decode_as(data, source)
        if decode_note:
            _err(f"note: {decode_note}")
        restored = restore(text, token_map)
    except TranscriptFormatError as exc:
        _err(f"{exc}; nothing written")
        return 2
    except ValueError as exc:
        _err(str(exc))
        return 2
    try:
        out, note = encode_output(str(restored), encoding)
    except UnicodeEncodeError:
        _err(f"a restored value cannot be written as {encoding}; nothing written")
        return 2
    code = _write_result(args.output, None, str(restored), out)
    if code:
        return code
    if note:
        _err(f"note: {note}")
    if restored.unknown:
        _err(f"{restored.unknown} token(s) are not in the map and were left as they are")
    return 0


def _add_selection_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--regions",
        default=None,
        metavar="es,it,intl",
        help="Use the default detectors of these regions only (case-insensitive).",
    )
    parser.add_argument(
        "--detectors",
        default=None,
        metavar="es_dni,intl_iban",
        help="Use exactly these detectors, opt-in ones included.",
    )
    parser.add_argument(
        "--exclude",
        default=None,
        metavar="es_phone,it_phone",
        help="Leave these detectors out.",
    )
    parser.add_argument(
        "--prefer",
        default=None,
        metavar="us,gb,us_npi",
        help="Break equal-length label ties in favour of these regions or detectors "
        "(case-insensitive).",
    )


def _add_common_args(parser: argparse.ArgumentParser) -> None:
    _add_selection_args(parser)
    parser.add_argument(
        "--min-feasibility",
        default="medium",
        choices=["high", "medium", "low"],
        dest="min_feasibility",
    )
    parser.add_argument("--no-validate", action="store_true", dest="no_validate")
    parser.add_argument(
        "--json",
        action="store_true",
        help="Parse the input as JSON, walk the structure, and scan string values only.",
    )


def _add_input_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "input",
        nargs="?",
        default="-",
        metavar="IN",
        help="File to read, or - for stdin (the default).",
    )


def _add_transcript_parser(sub: Any) -> None:
    p = sub.add_parser(
        "transcript",
        help="Redact an AI chat transcript (text, markdown, JSON or JSONL).",
        description="Redact names, accounts, hosts, IDs and secrets in a transcript. "
        "Roles and structure stay as they are.",
    )
    p.add_argument("input", metavar="IN", help="Transcript file, or - for stdin.")
    p.add_argument("-o", "--output", default=None, metavar="OUT", help="Default: stdout.")
    p.add_argument(
        "--map",
        default=None,
        dest="map_path",
        metavar="MAP",
        help="Write the token map here (contains the original values; keep it local).",
    )
    p.add_argument("--format", default="auto", choices=["auto", "text", "json", "jsonl"])
    p.add_argument(
        "--name",
        action="append",
        default=[],
        dest="names",
        metavar="FULL NAME",
        help="A person to redact in every form. Repeat for more people.",
    )
    p.add_argument(
        "--names-file",
        action="append",
        default=[],
        dest="names_files",
        metavar="FILE",
        help="A UTF-8 file of people to redact, one full name per line (# starts a comment).",
    )
    p.add_argument(
        "--keep",
        action="append",
        default=[],
        dest="keep",
        metavar="FULL NAME",
        help="A name automatic finding must not take for a person (a place, product or "
        "team). Matches the whole name. Repeat for more.",
    )
    p.add_argument(
        "--keep-file",
        action="append",
        default=[],
        dest="keep_files",
        metavar="FILE",
        help="A UTF-8 file of --keep names, one per line.",
    )
    p.add_argument(
        "--self",
        action="store_true",
        dest="self_identity",
        help="Also redact this machine's git user name, OS account and host name.",
    )
    p.add_argument(
        "--redact-remotes",
        action="store_true",
        dest="redact_remotes",
        help="Redact every git remote owner, not only known identities.",
    )
    p.add_argument(
        "--no-secrets",
        action="store_true",
        dest="no_secrets",
        help="Do not redact API keys, tokens, passwords and other secrets.",
    )
    p.add_argument(
        "--no-strict",
        action="store_true",
        dest="no_strict",
        help="Write the output even when the leak audit reports failures.",
    )
    p.add_argument("--report", action="store_true", help="Print the report as JSON to stderr.")
    _add_selection_args(p)
    p.set_defaults(func=_cmd_transcript)


def _add_restore_parser(sub: Any) -> None:
    p = sub.add_parser(
        "restore",
        help="Replace tokens from a transcript or scrub --map map with the original values.",
    )
    p.add_argument("input", metavar="IN", help="Text with tokens, or - for stdin.")
    p.add_argument(
        "--map",
        required=True,
        dest="map_path",
        metavar="MAP",
        help="The token map written by transcript --map or scrub --map.",
    )
    p.add_argument("-o", "--output", default=None, metavar="OUT", help="Default: stdout.")
    p.set_defaults(func=_cmd_restore)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="piigex", description="Detect and redact PII.")
    parser.add_argument(
        "--version",
        action="version",
        version=f"piigex {PIIGEX_VERSION} (python-stdnum {stdnum_version()})",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scrub_p = sub.add_parser(
        "scrub", help="Read IN or stdin, write scrubbed output to stdout or -o."
    )
    _add_input_arg(scrub_p)
    _add_common_args(scrub_p)
    scrub_p.add_argument("--token-format", default="{{{name}}}", dest="token_format")
    scrub_p.add_argument("--stable-tokens", action="store_true", dest="stable_tokens")
    scrub_p.add_argument("-o", "--output", default=None, metavar="OUT", help="Default: stdout.")
    scrub_p.add_argument(
        "--map",
        default=None,
        dest="map_path",
        metavar="MAP",
        help="Write the token map here for piigex restore (contains the original values; "
        "keep it local). Implies --stable-tokens.",
    )
    scrub_p.set_defaults(func=_cmd_scrub)

    scan_p = sub.add_parser("scan", help="Read IN or stdin, write JSON matches to stdout.")
    _add_input_arg(scan_p)
    _add_common_args(scan_p)
    scan_p.set_defaults(func=_cmd_scan)

    _add_transcript_parser(sub)
    _add_restore_parser(sub)

    args = parser.parse_args(argv)
    code = args.func(args)
    if code:
        raise SystemExit(code)


if __name__ == "__main__":  # pragma: no cover
    main()
