from __future__ import annotations

import base64
import codecs
import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

import piigex
from piigex._valuemap import map_values
from piigex.core import Scrubber
from piigex.detectors import get_registry
from piigex.presets import SECRET_DETECTORS
from piigex.transcript import capture, redactor
from piigex.transcript.capture import SelfIdentity
from piigex.transcript.redactor import (
    RestoredText,
    TranscriptRedactor,
    TranscriptResult,
    decode_bytes,
    dump_map,
    restore,
)
from piigex.transcript.registry import ENCODED_ONLY_NOTE, MAP_WARNING, REGISTRY_KINDS, TOKEN_RE
from piigex.transcript.segments import TranscriptFormatError
from piigex.types import Match

# All names, accounts, hosts and identifiers below are fictional.

FIXTURES = Path(__file__).parent / "fixtures" / "transcripts"
IBAN = "GB29NWBK60161331926819"
IBAN_ES = "ES91 2100 0418 4502 0005 1332"
DNI = "12345678Z"
ANTHROPIC = "sk-ant-api03-" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8_-Qr9"
CATASTRO = "9872023VH5797S0001WX"


def red(text: str, **kwargs: Any) -> TranscriptResult:
    fmt = kwargs.pop("format", "auto")
    return TranscriptRedactor(**kwargs).redact_text(text, format=fmt)


def blob(middle: str = "") -> str:
    head = base64.b64encode(bytes(range(256)) * 2).decode()[:240]
    return head + middle + "Zz9Yy8Xx7"


@pytest.fixture(autouse=True)
def no_real_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom() -> SelfIdentity:
        raise AssertionError("tests must never read the real identity")

    monkeypatch.setattr(capture, "read_self_identity", boom)


# --- package surface -----------------------------------------------------------------------


def test_public_exports_resolve_lazily() -> None:
    assert piigex.TranscriptRedactor is TranscriptRedactor
    assert piigex.TranscriptResult is TranscriptResult
    assert piigex.restore is restore
    assert "TranscriptRedactor" in dir(piigex)
    with pytest.raises(AttributeError):
        _ = piigex.NoSuchThing  # type: ignore[attr-defined]


def test_import_piigex_does_not_load_transcript() -> None:
    code = "import sys, piigex; print(any(m.startswith('piigex.transcript') for m in sys.modules))"
    out = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True, timeout=120
    )
    assert out.stdout.strip() == "False"


def test_token_strings_unique_across_detectors_and_registry_kinds() -> None:
    dets = get_registry()
    assert set(SECRET_DETECTORS) <= set(dets)
    tokens = [d.token for d in dets.values()] + list(REGISTRY_KINDS.values())
    assert len(tokens) == len(set(tokens))
    assert not set(REGISTRY_KINDS) & set(dets)


# --- two passes, ordering, shared map ------------------------------------------------------


def test_name_introduced_late_is_redacted_early() -> None:
    res = red("Turn 1: Ana said hi.\nTurn 40: my name is Ana Ruiz.\n")
    assert res.text == "Turn 1: {{PERSON_1}} said hi.\nTurn 40: my name is {{PERSON_1}}.\n"


def test_token_numbers_follow_pass_two_document_order() -> None:
    res = red("Jo Park wrote first. Later Ana Ruiz replied.", names=["Ana Ruiz", "Jo Park"])
    assert res.text == "{{PERSON_1}} wrote first. Later {{PERSON_2}} replied."
    tokens = res.token_map["tokens"]
    assert tokens["{{PERSON_1}}"]["value"] == "Jo Park"
    assert tokens["{{PERSON_2}}"]["value"] == "Ana Ruiz"


def test_shared_token_map_across_segments_and_kinds() -> None:
    doc = [
        {"role": "user", "content": f"Pay {IBAN} please, my name is Marta Núñez"},
        {"role": "assistant", "content": f"Paying {IBAN} for Marta, and {IBAN_ES} too."},
    ]
    res = red(json.dumps(doc, ensure_ascii=False))
    out = json.loads(res.text)
    assert out[0]["content"] == "Pay {{IBAN_1}} please, my name is {{PERSON_1}}"
    assert out[1]["content"] == "Paying {{IBAN_1}} for {{PERSON_1}}, and {{IBAN_2}} too."
    assert res.report["tokens"] == {"IBAN": 2, "PERSON": 1}
    assert res.report["replacements"] == {"IBAN": 3, "PERSON": 2}


def test_determinism_output_and_map_bytes() -> None:
    text = (FIXTURES / "claude_code_session.jsonl").read_text(encoding="utf-8")
    a = TranscriptRedactor(names=["Ana Ruiz"]).redact_text(text, filename="s.jsonl")
    b = TranscriptRedactor(names=["Ana Ruiz"]).redact_text(text, filename="s.jsonl")
    assert a.text == b.text
    assert a.map_json() == b.map_json()
    assert a.report == b.report


def test_redactor_is_reusable_with_fresh_state() -> None:
    r = TranscriptRedactor()
    first = r.redact_text(f"IBAN {IBAN}")
    second = r.redact_text(f"IBAN {IBAN_ES}")
    assert first.text == second.text == "IBAN {{IBAN_1}}"


# --- token reservation ---------------------------------------------------------------------


def test_reserved_person_token_shifts_numbering_and_survives_restore() -> None:
    text = "Earlier I wrote {{PERSON_1}} by hand. my name is Ana Ruiz."
    res = red(text)
    assert res.text == "Earlier I wrote {{PERSON_1}} by hand. my name is {{PERSON_2}}."
    assert res.report["reserved"] == {"PERSON": 1}
    back = restore(res.text, res.token_map)
    assert back == text
    assert back.unknown == 1
    assert back.restored == 1


def test_reservation_maps_token_kind_to_detector_name() -> None:
    res = red(f"Ref {{{{ES_CATASTRO_3}}}} and {CATASTRO}")
    assert res.text == "Ref {{ES_CATASTRO_3}} and {{ES_CATASTRO_4}}"
    assert res.report["reserved"] == {"ES_CATASTRO": 3}
    assert res.token_map["tokens"]["{{ES_CATASTRO_4}}"]["kind"] == "es_referencia_catastral"


def test_reservation_of_huge_number_is_fast_and_unknown_kinds_ignored() -> None:
    start = time.thread_time()
    res = red(f"{{{{IBAN_999999999}}}} {{{{NOT_A_KIND_4}}}} {IBAN}")
    assert time.thread_time() - start < 5
    assert res.text == "{{IBAN_999999999}} {{NOT_A_KIND_4}} {{IBAN_1000000000}}"
    assert res.report["reserved"] == {"IBAN": 999999999}


def test_reservation_of_a_number_too_long_for_int() -> None:
    literal = "{{IBAN_" + "1" * 5000 + "}}"
    res = red(f"{literal} {{{{PERSON_2}}}} {IBAN}")
    assert res.text == f"{literal} {{{{PERSON_2}}}} {{{{IBAN_1}}}}"
    assert res.report["reserved"] == {"PERSON": 2}


# --- segments: opaque, structural, numeric, key-aware secrets ------------------------------


def test_opaque_values_untouched_and_audited() -> None:
    doc = {
        "uuid": "8d5f3a2e-1b4c-4d6e-9f70-123456789abc",
        "timestamp": "2026-11-02T09:01:00.000Z",
        "signature": blob(f"/{IBAN}/mnunez/"),
        "cwd": "/home/mnunez/repo",
    }
    text = json.dumps(doc)
    res = red(text)
    out = json.loads(res.text)
    assert out["uuid"] == doc["uuid"]
    assert out["timestamp"] == doc["timestamp"]
    assert out["signature"] == doc["signature"]
    assert out["cwd"] == "/home/{{USER_1}}/repo"
    kinds = res.report["audit"]["warning_kinds"]
    assert kinds["match_in_opaque"] >= 1
    assert kinds["user_in_opaque"] == 1
    assert res.report["audit"]["failures"] == 0


def test_secret_key_beats_opacity() -> None:
    value = blob()
    res = red(json.dumps({"access_token": value, "signature": value}))
    out = json.loads(res.text)
    assert out["access_token"] == "{{SECRETS_ASSIGNMENT_1}}"
    assert out["signature"] == value


def test_structural_values_exact_match_only() -> None:
    doc = {
        "cwd": "/home/mnunez/x",
        "items": [
            {"type": "mnunez", "role": "user"},
            {"role": "Head of Payroll, Marta Núñez", "type": "text"},
        ],
    }
    res = red(json.dumps(doc, ensure_ascii=False), names=["Marta Núñez"])
    out = json.loads(res.text)
    # mnunez is a handle of the seeded person (first initial + last), so it links to her,
    # and it keeps its own token.
    assert out["items"][0] == {"type": "{{USER_1}}", "role": "user"}
    assert out["items"][1] == {"role": "Head of Payroll, {{PERSON_1}}", "type": "text"}


def test_numeric_segment_redacted_as_string() -> None:
    text = '{"npi": 1234567893, "count": 1234, "big": 123456, "f": 1.5e10}'
    res = red(text)
    out = json.loads(res.text)
    assert isinstance(out["npi"], str)
    assert TOKEN_RE.fullmatch(out["npi"])
    assert "1234567893" not in res.text
    assert out["count"] == 1234
    assert out["big"] == 123456
    assert res.report["audit"]["failures"] == 0


def test_key_aware_secret_in_tool_use_input() -> None:
    line = {
        "type": "assistant",
        "message": {
            "role": "assistant",
            "content": [
                {
                    "type": "tool_use",
                    "name": "Bash",
                    "input": {
                        "password": "hunter22",
                        "db": {"PGPASSWORD": "s3cr3t-value"},
                        "token": "${API_TOKEN}",
                        "api_keys": ["first-key-1", "second-key-2"],
                        "passport": "keep me",
                    },
                }
            ],
        },
    }
    res = red(json.dumps(line), format="jsonl")
    inp = json.loads(res.text)["message"]["content"][0]["input"]
    assert inp["password"] == "{{SECRETS_ASSIGNMENT_1}}"
    assert inp["db"]["PGPASSWORD"] == "{{SECRETS_ASSIGNMENT_2}}"
    assert inp["token"] == "${API_TOKEN}"
    assert inp["api_keys"] == ["{{SECRETS_ASSIGNMENT_3}}", "{{SECRETS_ASSIGNMENT_4}}"]
    assert inp["passport"] == "keep me"
    assert res.token_map["tokens"]["{{SECRETS_ASSIGNMENT_1}}"]["value"] == "hunter22"


def test_secrets_on_by_default_and_off() -> None:
    text = f"key {ANTHROPIC} and password=hunter22"
    on = red(text)
    assert on.text == "key {{SECRETS_ANTHROPIC_KEY_1}} and password={{SECRETS_ASSIGNMENT_1}}"
    off = red(text, secrets=False)
    assert off.text == text
    keyed = red('{"password": "hunter22"}', secrets=False)
    assert keyed.text == '{"password": "hunter22"}'


def test_detector_selection_options() -> None:
    text = f"IBAN {IBAN} DNI {DNI} key {ANTHROPIC}"
    only = red(text, detectors=["es_dni"])
    assert only.text == f"IBAN {IBAN} DNI {{{{ES_DNI_1}}}} key {{{{SECRETS_ANTHROPIC_KEY_1}}}}"
    excl = red(text, exclude=["es_dni", "secrets_anthropic_key"])
    assert excl.text == f"IBAN {{{{IBAN_1}}}} DNI {DNI} key {ANTHROPIC}"
    region = red(text, regions=["es"], secrets=False)
    assert region.text == f"IBAN {IBAN} DNI {{{{ES_DNI_1}}}} key {ANTHROPIC}"
    pref = red("NPI 1234567893", prefer=["us"])
    assert pref.text == "NPI {{US_NPI_1}}"


def test_zones_only_affect_capture_pass_two_runs_everywhere() -> None:
    lines = [
        {"type": "user", "message": {"role": "user", "content": "my name is Marta Núñez"}},
        {
            "type": "user",
            "message": {
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "content": f"Marta at /home/mnunez/x, my name is Jo Park, {IBAN}",
                    }
                ],
            },
        },
    ]
    text = "\n".join(json.dumps(x, ensure_ascii=False) for x in lines) + "\n"
    res = red(text)
    second = json.loads(res.text.splitlines()[1])["message"]["content"][0]["content"]
    assert second == "{{PERSON_1}} at /home/{{USER_1}}/x, my name is Jo Park, {{IBAN_1}}"


# --- formats -------------------------------------------------------------------------------


def test_bom_and_crlf_round_trip_text() -> None:
    text = "\ufeffMarta: hola\r\nAna: hi Marta\r\nMarta: my name is Marta Núñez\r\n"
    res = red(text)
    assert res.text.startswith("\ufeff")
    assert res.text.count("\r\n") == 3
    assert "Marta" not in res.text


def test_bom_and_crlf_round_trip_jsonl() -> None:
    lines = [
        json.dumps({"type": "user", "message": {"role": "user", "content": "my name is Ana Ruiz"}}),
        json.dumps({"cwd": "/home/mnunez/x"}),
    ]
    text = "\ufeff" + "\r\n".join(lines) + "\r\n"
    res = red(text)
    assert res.report["format"] == "jsonl"
    assert res.text.startswith("\ufeff")
    assert res.text.count("\r\n") == 2
    assert "Ana" not in res.text and "mnunez" not in res.text


def test_broken_jsonl_line_redacted_as_text_and_counted() -> None:
    good = json.dumps(
        {"type": "user", "message": {"role": "user", "content": "my name is Ana Ruiz"}}
    )
    text = good + "\n" + '{"broken": "Ana Ruiz at /home/mnunez/' + "\n" + good + "\n"
    res = red(text)
    assert res.report["unparsed_lines"] == 1
    assert res.text.splitlines()[1] == '{"broken": "{{PERSON_1}} at /home/{{USER_1}}/'
    assert res.report["audit"]["failures"] == 0


def test_jsonl_line_with_a_long_number_counts_as_parsed() -> None:
    good = json.dumps(
        {"type": "user", "message": {"role": "user", "content": "my name is Ana Ruiz"}}
    )
    long_line = '{"n": ' + "1" * 5000 + "}"
    res = red(good + "\n" + long_line + "\n")
    assert res.report["format"] == "jsonl"
    assert res.report["unparsed_lines"] == 0
    assert res.text.splitlines()[1] == long_line
    assert "Ana" not in res.text


def test_nested_json_inside_string() -> None:
    inner = json.dumps({"owner": "Marta Núñez", "path": "C:\\Users\\mnunez\\x"})
    doc = {"role": "user", "content": "my name is Marta Núñez", "tool": inner}
    res = red(json.dumps(doc))
    assert "Marta" not in res.text and "mnunez" not in res.text
    inner_out = json.loads(json.loads(res.text)["tool"])
    assert inner_out == {"owner": "{{PERSON_1}}", "path": "C:\\Users\\{{USER_1}}\\x"}
    assert res.report["audit"]["failures"] == 0


def test_forced_json_on_malformed_input_raises_with_position() -> None:
    with pytest.raises(TranscriptFormatError, match="line 1, column"):
        red('{"a": ', format="json")


def test_unknown_format_rejected() -> None:
    with pytest.raises(ValueError, match="unknown format"):
        red("x", format="xml")


def test_empty_input() -> None:
    res = red("")
    assert res.text == ""
    assert res.token_map == {
        "piigex_map": 1,
        "piigex_version": piigex.__version__,
        "warning": MAP_WARNING,
        "tokens": {},
    }
    assert res.report["segments"] == 0


def test_redact_json_returns_objects_with_keys_preserved() -> None:
    obj = {
        "messages": [
            {"role": "user", "content": f"my name is Marta Núñez, IBAN {IBAN}"},
            {"role": "assistant", "content": "Hello Marta"},
        ],
        "meta": ("Marta", 1, None, True, 2.5),
        7: "Núñez",
        "id": 1234567893,
    }
    res = TranscriptRedactor().redact_json(obj)
    data = res.data
    assert data["messages"][0] == {
        "role": "user",
        "content": "my name is {{PERSON_1}}, IBAN {{IBAN_1}}",
    }
    assert data["messages"][1]["content"] == "Hello {{PERSON_1}}"
    assert data["meta"] == ("{{PERSON_1}}", 1, None, True, 2.5)
    assert data[7] == "{{PERSON_1}}"
    assert isinstance(data["id"], str)
    assert list(data) == list(obj)
    assert obj["messages"][0]["content"].startswith("my name is Marta")
    assert json.loads(res.text)["7"] == "{{PERSON_1}}"


def test_redact_json_rejects_colliding_keys() -> None:
    with pytest.raises(ValueError, match="collide"):
        TranscriptRedactor().redact_json({1: "a", "1": "b"})


def test_redact_file_and_bytes_encodings(tmp_path: Path) -> None:
    p = tmp_path / "log.txt"
    p.write_bytes(b"\xff\xfe" + "my name is Marta Núñez\n".encode("utf-16-le"))
    res = TranscriptRedactor().redact_file(p)
    assert res.encoding == "utf-16-le"
    assert res.text == "\ufeffmy name is {{PERSON_1}}\n"
    assert res.to_bytes() == b"\xff\xfe" + "my name is {{PERSON_1}}\n".encode("utf-16-le")


def test_mixed_encoding_keeps_stray_byte_and_redacts_utf8_names() -> None:
    data = "Núñez approved it. Marta too.".encode() + b"\xe9\n"
    res = TranscriptRedactor(names=["Marta Núñez"]).redact_bytes(data)
    assert res.encoding == "utf-8+surrogateescape"
    assert res.to_bytes() == b"{{PERSON_1}} approved it. {{PERSON_1}} too.\xe9\n"
    assert res.report["notes"][-1].startswith("1 byte(s) are not valid UTF-8")
    assert res.report["audit"]["failures"] == 0


def test_utf32_bom_checked_before_utf16() -> None:
    data = "IBAN GB29NWBK60161331926819\n".encode("utf-32-le")
    res = TranscriptRedactor().redact_bytes(codecs.BOM_UTF32_LE + data)
    assert res.encoding == "utf-32-le"
    assert res.text == "\ufeffIBAN {{IBAN_1}}\n"
    assert res.to_bytes() == codecs.BOM_UTF32_LE + "IBAN {{IBAN_1}}\n".encode("utf-32-le")


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (codecs.BOM_UTF16_LE + b"a\x00b", "multiple of 2"),
        (codecs.BOM_UTF32_BE + b"\x00\x00\x00", "multiple of 4"),
        (codecs.BOM_UTF16_LE + b"\x00\xd8a\x00", "not valid UTF-16-LE"),
        (f"IBAN {IBAN}".encode("utf-16-le"), "NUL characters"),
        (f"IBAN {IBAN}".encode("utf-16-be"), "NUL characters"),
    ],
)
def test_undecodable_input_is_refused(data: bytes, message: str) -> None:
    with pytest.raises(TranscriptFormatError, match=message):
        TranscriptRedactor().redact_bytes(data)


def test_nul_in_text_is_refused() -> None:
    with pytest.raises(TranscriptFormatError, match="NUL"):
        red("a\x00b")


def test_decode_bytes() -> None:
    assert decode_bytes(b"\xfe\xff\x00a") == ("\ufeffa", "utf-16-be")
    assert decode_bytes("ñ".encode()) == ("ñ", "utf-8")
    assert decode_bytes(b"\xef\xbb\xbfx") == ("\ufeffx", "utf-8")


def _chat(role: str, content: Any) -> dict[str, Any]:
    return {"role": role, "content": content}


def _block(kind: str = "text", text: str = "My name is Ion Popescu.") -> dict[str, Any]:
    return {"type": kind, "text": text}


@pytest.mark.parametrize(
    "text",
    [
        json.dumps({"messages": [_chat("user", [_block()])]}),
        json.dumps({"messages": [_chat("assistant", [_block()])]}),
        json.dumps({"messages": [_chat("human", [_block()])]}),
        json.dumps({"messages": [_chat("user", [_block("input_text")])]}),
        json.dumps({"messages": [_chat("assistant", [_block("output_text")])]}),
        json.dumps([_chat("user", [_block()]), _chat("assistant", [_block("text", "Hi.")])]),
        json.dumps(_chat("user", [_block()])) + "\n" + json.dumps(_chat("assistant", ["Ok."])),
        json.dumps({"messages": [_chat("user", ["Hello.", _block(), "My name is Ion Popescu."])]}),
        json.dumps({"messages": [_chat("user", [_block()])]}, indent=2),
    ],
    ids=["user", "assistant", "human", "input", "output", "array", "jsonl", "mixed", "indent"],
)
def test_chat_content_blocks_register_names(text: str) -> None:
    res = red(text)
    assert res.text == text.replace("Ion Popescu", "{{PERSON_1}}")
    assert "Ion" not in res.text and "Popescu" not in res.text
    assert res.token_map["tokens"]["{{PERSON_1}}"]["value"] == "Ion Popescu"
    assert res.report["audit"]["failures"] == 0


def test_chat_content_blocks_in_system_message_register_nothing() -> None:
    text = json.dumps({"messages": [_chat("system", [_block(), "My name is Ion Popescu."])]})
    res = red(text)
    assert res.text == text
    assert res.report["tokens"] == {}


def test_chat_content_blocks_check_injected_tags_per_block() -> None:
    reminder = "<system-reminder>The user is Ion Popescu. My name is Ion Popescu.</system-reminder>"
    blocks = [_block("text", reminder), _block("text", "My name is Ana Ruiz.")]
    res = red(json.dumps({"messages": [_chat("user", blocks)]}))
    assert "Ion Popescu" in res.text
    assert "Ana" not in res.text and "Ruiz" not in res.text
    values = {t["value"] for t in res.token_map["tokens"].values()}
    assert values == {"Ana Ruiz"}


def test_chat_tool_result_blocks_stay_machine_but_identity_lines_redact() -> None:
    tool = {"type": "tool_result", "content": [_block()]}
    res = red(json.dumps({"messages": [_chat("user", [tool])]}))
    assert "Ion Popescu" in res.text
    assert res.report["tokens"] == {}
    tool = {"type": "tool_result", "content": [_block("text", "Ion Popescu <ip@example.com>")]}
    res = red(json.dumps({"messages": [_chat("user", [tool])]}))
    assert "Ion" not in res.text and "Popescu" not in res.text and "ip@example.com" not in res.text


# --- value map and restore -----------------------------------------------------------------


def test_value_map_shape_and_serialization() -> None:
    text = (
        "my name is Marta Núñez. Marta pays IBAN ES91 2100 0418 4502 0005 1332, "
        "path /home/mnunez/x, DNI 12345678Z"
    )
    res = red(text)
    m = res.token_map
    assert m["piigex_map"] == 1
    assert m["warning"] == "Contains the original values. Keep it local."
    assert list(m["tokens"]) == sorted(m["tokens"])
    assert m["tokens"]["{{IBAN_1}}"] == {"kind": "intl_iban", "value": IBAN_ES}
    assert m["tokens"]["{{PERSON_1}}"] == {
        "kind": "person",
        "value": "Marta Núñez",
        "aliases": ["Marta", "Núñez"],
    }
    dumped = res.map_json()
    assert dumped == dump_map(m)
    assert dumped.endswith("}\n")
    assert '\n  "piigex_map": 1' in dumped
    assert "Núñez" in dumped
    assert json.loads(dumped) == m


def test_restore_round_trip_is_exact_for_single_form_values() -> None:
    text = f"DNI {DNI}, IBAN {IBAN_ES}, again {DNI}, path /home/mnunez/x, key {ANTHROPIC}"
    res = red(text)
    assert DNI not in res.text
    back = restore(res.text, res.token_map)
    assert back == text
    assert isinstance(back, RestoredText)
    assert back.restored == 5
    assert back.unknown == 0


def test_restore_persons_to_canonical_name_not_byte_identical() -> None:
    text = "my name is Marta Núñez. Later: thanks Marta, and marta.nunez@ too."
    res = red(text)
    back = restore(res.text, res.token_map)
    assert back != text
    assert back.startswith("my name is Marta Núñez. Later: thanks Marta Núñez")


def test_restore_ai_reply_and_unknown_tokens() -> None:
    res = red(f"my name is Ana Ruiz, IBAN {IBAN}")
    reply = "Dear {{PERSON_1}}, the account {{IBAN_1}} is fine. {{PERSON_9}} {{X_1}}"
    back = restore(reply, res.token_map)
    assert back == f"Dear Ana Ruiz, the account {IBAN} is fine. {{{{PERSON_9}}}} {{{{X_1}}}}"
    assert (back.restored, back.unknown) == (2, 2)


@pytest.mark.parametrize(
    "bad",
    [
        {},
        {"piigex_map": 2, "tokens": {}},
        {"piigex_map": 1},
        {"piigex_map": 1, "tokens": {"{{A_1}}": {"kind": "a"}}},
        {"piigex_map": 1, "tokens": {"{{A_1}}": "x"}},
        [],
    ],
)
def test_restore_rejects_bad_maps(bad: Any) -> None:
    with pytest.raises(ValueError, match="not a piigex map"):
        restore("x", bad)


# --- linked accounts keep their own token ---------------------------------------------------

PRE = "my name is Marta Núñez\n"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            PRE + "cwd C:\\Users\\mnunez\\projects\\ledger\n",
            "my name is {{PERSON_1}}\ncwd C:\\Users\\{{USER_1}}\\projects\\ledger\n",
        ),
        (
            PRE + "cwd C:\\Users\\marta\\projects\n",
            "my name is {{PERSON_1}}\ncwd C:\\Users\\{{USER_1}}\\projects\n",
        ),
        (PRE + "cd /home/marta.nunez/x\n", "my name is {{PERSON_1}}\ncd /home/{{USER_1}}/x\n"),
        (PRE + "cd /home/nunez/x\n", "my name is {{PERSON_1}}\ncd /home/{{USER_1}}/x\n"),
        (PRE + "cd /home/marta/src\n", "my name is {{PERSON_1}}\ncd /home/{{USER_1}}/src\n"),
        (
            PRE + "folder C--Users-mnunez-projects-ledger and C:\\Users\\mnunez\\x\n",
            "my name is {{PERSON_1}}\n"
            "folder C--Users-{{USER_1}}-projects-ledger and C:\\Users\\{{USER_1}}\\x\n",
        ),
    ],
)
def test_linked_account_keeps_its_user_token(text: str, expected: str) -> None:
    res = red(text)
    assert res.text == expected
    assert restore(res.text, res.token_map) == text
    user = res.token_map["tokens"]["{{USER_1}}"]
    assert user["kind"] == "user"
    assert user["person"] == "{{PERSON_1}}"


def test_linked_account_map_names_the_person() -> None:
    res = red(PRE + "cwd C:\\Users\\mnunez\\projects\\ledger\n")
    assert res.token_map["tokens"] == {
        "{{PERSON_1}}": {"kind": "person", "value": "Marta Núñez", "aliases": ["Marta", "Núñez"]},
        "{{USER_1}}": {"kind": "user", "value": "mnunez", "person": "{{PERSON_1}}"},
    }
    assert {k for k in res.token_map if k != "tokens"} == {
        "piigex_map",
        "piigex_version",
        "warning",
    }


def test_account_without_its_person_in_the_map_has_no_person_field() -> None:
    res = red("cwd C:\\Users\\mnunez\\projects\n")
    assert res.text == "cwd C:\\Users\\{{USER_1}}\\projects\n"
    assert res.token_map["tokens"] == {"{{USER_1}}": {"kind": "user", "value": "mnunez"}}
    # The person is known from names= but never written in this text: no PERSON token is
    # allocated for the link, and the USER entry has no person field.
    res = red("cwd C:\\Users\\mnunez\\projects\n", names=["Marta Núñez"])
    assert res.text == "cwd C:\\Users\\{{USER_1}}\\projects\n"
    assert res.token_map["tokens"] == {"{{USER_1}}": {"kind": "user", "value": "mnunez"}}


def test_restore_reply_with_linked_account_and_person() -> None:
    res = red(PRE + "cwd C:\\Users\\mnunez\\projects\\ledger\nmnunez pushed\n")
    assert res.text == (
        "my name is {{PERSON_1}}\ncwd C:\\Users\\{{USER_1}}\\projects\\ledger\n{{USER_1}} pushed\n"
    )
    m = res.token_map
    reply = "Open C:\\Users\\{{USER_1}}\\projects\\ledger\\export.py and ask {{PERSON_1}}."
    assert restore(reply, m) == (
        "Open C:\\Users\\mnunez\\projects\\ledger\\export.py and ask Marta Núñez."
    )
    assert restore("ask {{USER_1}} about it", m) == "ask mnunez about it"


def test_person_field_does_not_change_restore_or_map_values() -> None:
    res = red(PRE + "cwd C:\\Users\\mnunez\\projects\\ledger\nmnunez pushed\n")
    m = res.token_map
    assert "person" in m["tokens"]["{{USER_1}}"]
    bare = {
        **m,
        "tokens": {
            tok: {k: v for k, v in entry.items() if k != "person"}
            for tok, entry in m["tokens"].items()
        },
    }
    assert map_values(m) == map_values(bare)
    back, back_bare = restore(res.text, m), restore(res.text, bare)
    assert back == back_bare
    assert (back.restored, back.unknown) == (back_bare.restored, back_bare.unknown)


TR_PRE = "my name is Ayşe Yılmaz\n"


# The ASCII-only /home/ and /Users/ patterns cut an account at the first other letter. A cut
# account, or one that a person variant runs past from a word start inside it, is handled as
# before the token split: the person token wins and nothing that was redacted before is left
# in clear.
@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (PRE + "cd /home/m.núñez/x\n", "cd /home/m.{{PERSON_1}}/x\n"),
        (PRE + "cd /home/m.núñez", "cd /home/m.{{PERSON_1}}"),
        (PRE + "cd /home/m_núñez/x\n", "cd /home/m_{{PERSON_1}}/x\n"),
        (PRE + "cd /home/x.núñez/x\n", "cd /home/x.{{PERSON_1}}/x\n"),
        (PRE + "cd /home/dev-núñez/x\n", "cd /home/dev-{{PERSON_1}}/x\n"),
        (PRE + "cd /Users/m.núñez/x\n", "cd /Users/m.{{PERSON_1}}/x\n"),
        (PRE + "cd /home/marta-núñez2/x\n", "cd /home/{{PERSON_1}}-núñez2/x\n"),
        (PRE + "cd /home/nunez.martá/x\n", "cd /home/{{PERSON_1}}.martá/x\n"),
        (TR_PRE + "cd /home/a.yılmaz/x\n", "cd /home/a.{{PERSON_1}}/x\n"),
        (TR_PRE + "cd /Users/a.yılmaz/x\n", "cd /Users/a.{{PERSON_1}}/x\n"),
        (TR_PRE + "cd /home/dev.yılmaz/x\n", "cd /home/dev.{{PERSON_1}}/x\n"),
    ],
)
def test_cut_account_keeps_the_person_token(text: str, expected: str) -> None:
    res = red(text)
    assert res.text.split("\n", 1)[1] == expected
    assert "{{USER_" not in res.text


def test_whole_account_with_a_person_variant_keeps_its_user_token() -> None:
    res = red(PRE + "C:\\Users\\m.núñez\\x\n")
    assert res.text == "my name is {{PERSON_1}}\nC:\\Users\\{{USER_1}}\\x\n"
    assert restore(res.text, res.token_map) == PRE + "C:\\Users\\m.núñez\\x\n"


def test_person_variant_past_the_account_end_keeps_the_person_token() -> None:
    # The /home/ pattern is ASCII-only and reads the account as "Y"; the person variant that
    # starts there runs past it, so the person hit wins and nothing is left in clear.
    res = red("my name is Ayşe Yılmaz'dır. cd /home/Yılmaz'dır/src\n")
    assert res.text == "my name is {{PERSON_1}}. cd /home/{{PERSON_1}}/src\n"


# --- report and audit ----------------------------------------------------------------------


def test_report_never_contains_values() -> None:
    text = (FIXTURES / "claude_code_session.jsonl").read_text(encoding="utf-8")
    res = TranscriptRedactor(names=["Ana Ruiz"]).redact_text(text + f"{IBAN} {DNI}\n")
    dumped = json.dumps(res.report, ensure_ascii=False)
    for raw in ("Marta", "Núñez", "mnunez", "Ana", "Ruiz", IBAN, DNI, "GB29"):
        assert raw not in dumped
    assert set(res.report) == {
        "format",
        "segments",
        "changed_segments",
        "tokens",
        "replacements",
        "audit",
        "kept",
        "unparsed_lines",
        "reserved",
        "notes",
        "piigex_version",
        "stdnum_version",
    }


def test_audit_catches_a_skipped_segment(monkeypatch: pytest.MonkeyPatch) -> None:
    real = redactor._redact_segment

    def buggy(seg: Any, *args: Any) -> str:
        out = real(seg, *args)
        return seg.text if "pays" in seg.text else out

    monkeypatch.setattr(redactor, "_redact_segment", buggy)
    res = red(f"my name is Ana Ruiz\n\n```\nAna pays {IBAN}\n```\n")
    audit = res.report["audit"]
    assert audit["failures"] == 2
    assert audit["failure_kinds"] == {"intl_iban": 1, "person": 1}
    assert IBAN not in json.dumps(res.report)


def test_audit_catches_a_splice_bug(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(redactor.formats, "write", lambda text, fmt, segs, new: text)
    res = red(json.dumps({"type": "tool_use", "password": "hunter22", "role": "mnunez"}))
    kinds = res.report["audit"]["failure_kinds"]
    assert kinds == {"secrets_assignment": 1}
    res = red(json.dumps({"cwd": "/home/mnunez/x", "role": "mnunez"}))
    assert res.report["audit"]["failure_kinds"] == {"structural": 1, "user": 1}


def test_audit_catches_segment_count_mismatch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(redactor.formats, "write", lambda text, fmt, segs, new: text + "\nextra")
    res = red("a\n\n```\nb\n```\n")
    assert res.report["audit"]["failure_kinds"].get("structure") == 1


def test_warnings_names_in_keys_and_unspread_aliases() -> None:
    res = red(json.dumps({"Marta Núñez": "x", "author": {"name": "Marta Núñez"}}))
    assert res.report["audit"]["warning_kinds"] == {"person_in_key": 1}
    res = red("my name is Will Ruiz. Will you check? Ruiz agreed.")
    assert res.text == "my name is {{PERSON_1}}. Will you check? {{PERSON_1}} agreed."
    assert res.report["audit"]["warning_kinds"] == {"unspread_alias": 1}
    res = red("dir /home/mark/x then mark the line")
    assert res.text == "dir /home/{{USER_1}}/x then mark the line"
    assert res.report["audit"]["warning_kinds"] == {"unspread_account": 1}


def test_notes_include_encoded_only_and_self(monkeypatch: pytest.MonkeyPatch) -> None:
    res = red("see ~/.claude/projects/C--Users-zzq-repo for memory")
    assert res.report["notes"] == [ENCODED_ONLY_NOTE]
    monkeypatch.setattr(
        capture,
        "read_self_identity",
        lambda: SelfIdentity(None, "jpark", "workbox", ("self: git is not available",)),
    )
    res = red("jpark logged in on workbox as jpark@workbox:~/x$ ls", self_identity=True)
    assert res.text == "{{USER_1}} logged in on {{HOST_1}} as {{USER_1}}@{{HOST_1}}:~/x$ ls"
    assert res.report["notes"] == ["self: git is not available"]


def test_self_identity_seeds_person(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        capture,
        "read_self_identity",
        lambda: SelfIdentity("Jo Park", "jpark", "DESKTOP-AB12CD3", ()),
    )
    res = red("Jo pushed from C:\\Users\\jpark on DESKTOP-AB12CD3", self_identity=True)
    assert res.text == "{{PERSON_1}} pushed from C:\\Users\\{{USER_1}} on {{HOST_1}}"


def test_redact_remotes_option() -> None:
    text = "remote https://github.com/workbox-team/repo.git"
    assert red(text).text == text
    assert red(text, redact_remotes=True).text == "remote https://github.com/{{USER_1}}/repo.git"


def test_salutation_does_not_swallow_im_contraction() -> None:
    res = red("Hi, I'm Ana Ruiz. I'm late, sorry.")
    assert res.text == "Hi, I'm {{PERSON_1}}. I'm late, sorry."
    assert res.report["tokens"] == {"PERSON": 1}


# --- fixtures end to end -------------------------------------------------------------------

# Values each fixture is designed to redact. Pedro Gil in the Claude Code fixture is
# only named by a cue inside a tool result (machine zone), and the bare handle
# "mnunez" in the generic list has no path or prompt around it; neither is captured
# by design, so neither is listed.
KNOWN = {
    "chat_log.md": ["Marta", "Núñez", "Nunez", "mnunez", "Pedro"],
    "chatgpt_conversations.json": ["Marta", "Núñez", "N\\u00fa\\u00f1ez"],
    "claude_ai_export.json": ["Marta", "Núñez", "N\\u00fa\\u00f1ez"],
    "claude_code_session.jsonl": ["Marta", "Núñez", "N\\u00fa\\u00f1ez", "mnunez"],
    "codex_session.jsonl": ["Marta", "Núñez", "N\\u00fa\\u00f1ez", "mnunez"],
    "generic_messages.json": ["Marta", "Núñez", "N\\u00fa\\u00f1ez"],
}


def _structure(text: str, fmt: str) -> list[Any]:
    docs = [json.loads(x) for x in text.splitlines() if x.strip()] if fmt == "jsonl" else []
    if fmt == "json":
        docs = [json.loads(text)]
    out: list[Any] = []

    def walk(node: Any, path: tuple[Any, ...]) -> None:
        if isinstance(node, dict):
            out.append((path, list(node)))
            for k, v in node.items():
                if k in ("role", "type", "sender", "content_type", "uuid", "signature", "data"):
                    out.append((path, k, v))
                walk(v, (*path, k))
        elif isinstance(node, list):
            out.append((path, len(node)))
            for i, v in enumerate(node):
                walk(v, (*path, i))

    for i, d in enumerate(docs):
        walk(d, (i,))
    return out


@pytest.mark.parametrize("name", sorted(KNOWN))
def test_fixture_end_to_end(name: str) -> None:
    path = FIXTURES / name
    original = path.read_text(encoding="utf-8")
    res = TranscriptRedactor().redact_file(path)
    for raw in KNOWN[name]:
        assert raw not in res.text, raw
    audit = res.report["audit"]
    assert audit["failures"] == 0
    fmt = res.report["format"]
    if fmt != "text":
        assert _structure(res.text, fmt) == _structure(original, fmt)
    assert res.token_map["tokens"]
    back = restore(res.text, res.token_map)
    assert back.unknown == 0
    assert "Marta Núñez" in back


def test_claude_code_fixture_details() -> None:
    path = FIXTURES / "claude_code_session.jsonl"
    original = path.read_text(encoding="utf-8").splitlines()
    res = TranscriptRedactor().redact_file(path)
    out = res.text.splitlines()
    assert len(out) == len(original)
    assert res.report["format"] == "jsonl"
    for before, after in zip(original, out, strict=True):
        b, a = json.loads(before), json.loads(after)
        assert a.get("uuid") == b.get("uuid")
        assert a.get("type") == b.get("type")
    assert "Meta Line" in res.text and "Hidden Note" in res.text
    assert json.loads(out[0])["cwd"] == "C:\\Users\\{{USER_1}}\\projects\\informe"


def test_chat_log_round_trip_lines() -> None:
    path = FIXTURES / "chat_log.md"
    res = TranscriptRedactor().redact_file(path)
    assert res.text.splitlines()[0] == "{{PERSON_1}}: Hola, me llamo {{PERSON_1}}."
    assert res.text.splitlines()[1] == "{{PERSON_2}}: Hi {{PERSON_1}}, paste the error."
    assert "my name is Inside Fence" in res.text


# --- performance smoke ---------------------------------------------------------------------


def _synthetic_session(size: int) -> str:
    out: list[str] = []
    total = 0
    i = 0
    while total < size:
        base: dict[str, Any] = {
            "parentUuid": f"8d5f3a2e-1b4c-4d6e-9f70-{i:012x}",
            "cwd": "C:\\Users\\mnunez\\projects\\informe",
            "sessionId": "3f2a9c1e-7b4d-4e8a-9c2f-1a2b3c4d5e6f",
            "uuid": f"8d5f3a2e-1b4c-4d6e-9f70-{i + 1:012x}",
            "timestamp": "2026-11-02T09:01:00.000Z",
        }
        if i % 3 == 0:
            base["type"] = "user"
            base["message"] = {
                "role": "user",
                "content": f"Hola, me llamo Marta Núñez. Step {i}: the build fails, look again?",
            }
        elif i % 3 == 1:
            base["type"] = "assistant"
            base["message"] = {
                "role": "assistant",
                "content": [
                    {"type": "text", "text": f"Sure Marta, reading the file. Iteration {i}."},
                    {
                        "type": "tool_use",
                        "name": "Read",
                        "input": {"file_path": "C:\\Users\\mnunez\\projects\\informe\\r.py"},
                    },
                ],
            }
        else:
            body = "\n".join(f"{n:4d}  def step_{n}(x):  # IBAN {IBAN}" for n in range(12))
            base["type"] = "user"
            base["message"] = {
                "role": "user",
                "content": [{"type": "tool_result", "content": body}],
            }
        line = json.dumps(base, ensure_ascii=False)
        out.append(line)
        total += len(line) + 1
        i += 1
    return "\n".join(out) + "\n"


def test_one_megabyte_session_within_relative_bound() -> None:
    text = _synthetic_session(1_000_000)
    sample = text[:100_000]
    start = time.perf_counter()
    Scrubber().clean(sample)
    baseline = (time.perf_counter() - start) * (len(text) / len(sample))
    start = time.perf_counter()
    res = TranscriptRedactor().redact_text(text, filename="session.jsonl")
    elapsed = time.perf_counter() - start
    assert res.report["audit"]["failures"] == 0
    assert "mnunez" not in res.text and "Marta" not in res.text and IBAN not in res.text
    assert elapsed < 4 * baseline + 10, (elapsed, baseline)


def test_single_name_string_is_one_seed() -> None:
    res = TranscriptRedactor(names="Ana Ruiz").redact_text("Ana and Ruiz")  # type: ignore[arg-type]
    assert res.text == "{{PERSON_1}} and {{PERSON_1}}"


def test_checksum_hits_inside_uuids_are_not_warnings() -> None:
    res = red(json.dumps({"uuid": "00000000-0000-4000-8000-000000000001"}))
    assert res.report["audit"]["warnings"] == 0


def test_opacity_is_by_shape_not_key_inside_tool_results() -> None:
    line = {
        "type": "user",
        "message": {
            "role": "user",
            "content": [
                {
                    "type": "tool_result",
                    "content": [
                        {"customer_id": IBAN, "data": f"DNI {DNI} on file", "signature": "x1"}
                    ],
                }
            ],
        },
    }
    res = red(json.dumps(line), format="jsonl")
    item = json.loads(res.text)["message"]["content"][0]["content"][0]
    assert item == {
        "customer_id": "{{IBAN_1}}",
        "data": "DNI {{ES_DNI_1}} on file",
        "signature": "x1",
    }


def test_structural_values_still_run_detectors() -> None:
    res = red(json.dumps({"type": "ES9121000418450200051332", "role": "user"}))
    assert json.loads(res.text) == {"type": "{{IBAN_1}}", "role": "user"}
    assert res.report["audit"]["failures"] == 0


def test_structural_values_skip_alias_propagation() -> None:
    doc = [
        {"role": "user", "content": "my name is Ana Ruiz"},
        {"type": "ana_report", "role": "user"},
        {"type": "Ana", "role": "assistant"},
    ]
    res = red(json.dumps(doc))
    out = json.loads(res.text)
    assert out[1] == {"type": "ana_report", "role": "user"}
    assert out[2] == {"type": "{{PERSON_1}}", "role": "assistant"}


def test_structural_audit_counts_scrubber_hits(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(redactor.formats, "write", lambda text, fmt, segs, new: text)
    res = red(json.dumps({"type": "ES9121000418450200051332"}))
    assert res.report["audit"]["failure_kinds"] == {"intl_iban": 1}


def test_identifiers_in_keys_are_warnings() -> None:
    res = red(json.dumps({"marta.nunez@example.com": 1, "ES9121000418450200051332": 2}))
    kinds = res.report["audit"]["warning_kinds"]
    assert kinds["match_in_key:intl_email"] == 1
    assert kinds["match_in_key:intl_iban"] == 1
    assert res.report["audit"]["failures"] == 0
    assert "example.com" not in json.dumps(res.report)


def test_reservation_reads_json_escaped_tokens() -> None:
    raw = (
        '[{"role": "user", "content": "\\u007b\\u007bPERSON_1\\u007d\\u007d said: '
        'my name is Ana Ruiz"}, {"\\u007B\\u007BIBAN_3\\u007D\\u007D": "x", '
        f'"v": "{IBAN}"}}]'
    )
    res = red(raw)
    out = json.loads(res.text)
    assert out[0]["content"] == "{{PERSON_1}} said: my name is {{PERSON_2}}"
    assert out[1]["v"] == "{{IBAN_4}}"
    assert res.report["reserved"] == {"IBAN": 3, "PERSON": 1}


CP1252_BYTES = b"my name is Marta N\xfa\xf1ez, IBAN GB29NWBK60161331926819 \x80 5\n"


def test_pure_cp1252_file_is_read_as_windows_1252() -> None:
    res = TranscriptRedactor().redact_bytes(CP1252_BYTES)
    assert res.encoding == "cp1252"
    assert res.report["encoding"] == "cp1252"
    assert "input read as Windows-1252" in res.report["notes"]
    assert res.to_bytes() == b"my name is {{PERSON_1}}, IBAN {{IBAN_1}} \x80 5\n"
    assert restore(res.text, res.token_map).encode("cp1252") == CP1252_BYTES


def test_mixed_file_with_stray_ff_keeps_surrogateescape() -> None:
    data = "Núñez approved it.".encode() + b"\xff\n"
    res = TranscriptRedactor(names=["Marta Núñez"]).redact_bytes(data)
    assert res.encoding == "utf-8+surrogateescape"
    assert res.to_bytes() == b"{{PERSON_1}} approved it.\xff\n"


@pytest.mark.parametrize("byte", [0x81, 0x8D, 0x8F, 0x90, 0x9D])
def test_bytes_undefined_in_cp1252_keep_surrogateescape(byte: int) -> None:
    data = b"IBAN GB29NWBK60161331926819 " + bytes([byte]) + b"\n"
    text, encoding = decode_bytes(data)
    assert encoding == "utf-8+surrogateescape"
    res = TranscriptRedactor().redact_bytes(data)
    assert res.to_bytes() == b"IBAN {{IBAN_1}} " + bytes([byte]) + b"\n"


def test_encode_output_falls_back_to_utf8() -> None:
    assert redactor.encode_output("caf\xe9", "cp1252") == (b"caf\xe9", None)
    data, note = redactor.encode_output("caf\xe9 \u0141ukasz", "cp1252")
    assert data == "caf\xe9 \u0141ukasz".encode()
    assert note is not None and "UTF-8" in note
    result = TranscriptResult("\u0141", {}, {}, None, "cp1252")
    assert result.to_bytes() == "\u0141".encode()


# --- legacy and mixed encodings (review round 2) -------------------------------------------

CP1252_INTRO = "User: Je suis Marta Núñez. CAFÉ\u00a0: oui\n"
CP1252_SUBJECT = "User: Je suis Marta Núñez.\nSubject: “NOTE FOR JOSÉ”\n"


@pytest.mark.parametrize("sample", [CP1252_INTRO, CP1252_SUBJECT])
@pytest.mark.parametrize("names", [(), ("Marta Núñez",)])
def test_cp1252_with_one_valid_utf8_sequence_is_cp1252(sample: str, names: tuple[str, ...]) -> None:
    data = sample.encode("cp1252")
    assert data.decode("utf-8", errors="replace").count("\ufffd") >= 2
    res = TranscriptRedactor(names=names).redact_bytes(data)
    assert res.encoding == "cp1252"
    assert res.token_map["source_encoding"] == "cp1252"
    out = res.to_bytes()
    assert b"Marta" not in out and b"N\xfa\xf1ez" not in out
    assert out.startswith(b"User: Je suis {{PERSON_1}}.")
    assert res.report["audit"]["failures"] == 0
    assert restore(res.text, res.token_map).encode("cp1252") == data


def test_utf8_bom_with_cp1252_body() -> None:
    data = codecs.BOM_UTF8 + "Je suis Marta Núñez.\n".encode("cp1252")
    res = TranscriptRedactor().redact_bytes(data)
    assert res.encoding == "cp1252"
    assert res.to_bytes() == codecs.BOM_UTF8 + b"Je suis {{PERSON_1}}.\n"


CP1252_TAIL = "Jo Park: \u201chola\u201d \u00bfqu\u00e9 tal? se\u00f1or\n".encode("cp1252")


@pytest.mark.parametrize(
    ("utf8", "names"),
    [
        ("Ana Ruiz: Je suis Marta Núñez.\n", ()),
        ("I spoke with Marta Núñez.\n", ("Marta Núñez",)),
        ("mail marta.núñez@example.com\n", ()),
    ],
)
def test_utf8_name_in_cp1252_file_fails_closed(utf8: str, names: tuple[str, ...]) -> None:
    # More Windows-1252 bytes than UTF-8 sequences: the file is read as
    # Windows-1252, and the UTF-8 parts are audited read as UTF-8.
    data = utf8.encode() + CP1252_TAIL
    res = TranscriptRedactor(names=names).redact_bytes(data)
    assert res.encoding == "cp1252"
    assert res.report["audit"]["failure_kinds"]["stray_bytes"] >= 1


def test_utf8_check_passes_harmless_sequences_in_cp1252_file() -> None:
    data = "CAFÉ\u00a0: oui. ".encode("cp1252") + "Je suis Marta Núñez.\n".encode("cp1252")
    res = TranscriptRedactor().redact_bytes(data + CP1252_TAIL)
    assert res.encoding == "cp1252"
    assert res.report["audit"]["failures"] == 0


def test_utf8_check_fails_closed_when_output_is_unreadable(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(text: str, fmt: object) -> list[object]:
        raise ValueError("unreadable")

    data = "Je suis Marta Núñez. ".encode("cp1252") + "CAFÉ\u00a0: oui\n".encode("cp1252")
    red = TranscriptRedactor()
    monkeypatch.setattr(redactor.formats, "read_segments", broken)
    assert red._utf8_hits(data.decode("utf-8", "surrogateescape"), "x", "text", None, None) == 1  # type: ignore[arg-type]


MIXED_PREFIX = "café über naïve: ".encode()


@pytest.mark.parametrize("names", [(), ("Marta Núñez",)])
def test_mixed_file_with_name_in_cp1252_bytes_fails_closed(names: tuple[str, ...]) -> None:
    data = MIXED_PREFIX + b"Je suis Marta N\xfa\xf1ez.\n"
    res = TranscriptRedactor(names=names).redact_bytes(data)
    assert res.encoding == "utf-8+surrogateescape"
    assert res.report["encoding"] == res.token_map["source_encoding"]
    assert res.report["audit"]["failure_kinds"].get("stray_bytes", 0) >= 1
    assert "Marta" not in json.dumps(res.report, ensure_ascii=False)


@pytest.mark.parametrize("names", [(), ("Marta Núñez",)])
def test_cp1252_with_undefined_byte_fails_closed(names: tuple[str, ...]) -> None:
    data = b"Je suis Marta N\xfa\xf1ez \x81\n"
    res = TranscriptRedactor(names=names).redact_bytes(data)
    assert res.encoding == "utf-8+surrogateescape"
    assert res.report["audit"]["failure_kinds"].get("stray_bytes", 0) >= 1


def test_stray_bytes_in_json_keys_fail_closed() -> None:
    doc = b'{"note": "' + MIXED_PREFIX + b'", "Marta N\xfa\xf1ez": 2}'
    res = TranscriptRedactor(names=["Marta Núñez"]).redact_bytes(doc)
    assert res.report["format"] == "json"
    assert res.encoding == "utf-8+surrogateescape"
    assert res.report["audit"]["failure_kinds"] == {"stray_bytes": 1}


def test_mixed_file_with_harmless_stray_bytes_passes() -> None:
    data = MIXED_PREFIX + b"build ok \xff\xfe\n"
    res = TranscriptRedactor(names=["Marta Núñez"]).redact_bytes(data)
    assert res.encoding == "utf-8+surrogateescape"
    assert res.report["audit"]["failures"] == 0
    assert res.to_bytes() == data


def test_shadow_keeps_positions() -> None:
    text = "a\udcfa\udcf1b\udc81"
    shadow = redactor._shadow(text)
    assert shadow == "aúñb\ufffd"
    assert len(shadow) == len(text)
    folded, index = redactor._fold_map("Núñez ß")
    assert folded == "Nunez ss"
    assert index == [0, 1, 2, 3, 4, 5, 6, 6]


def test_stray_check_counts_detector_hits_in_the_cp1252_reading() -> None:
    class Fake(Scrubber):
        def scan(self, text: str) -> list[Match]:
            if "\xfa" in text:
                return [Match("x", "X", 0, len(text), text, True)]
            return []

    check = redactor._StrayCheck([redactor.Registry()], Fake(detectors=[]))
    assert check.count("a\udcfab") == 1
    assert check.count("plain") == 0


def test_stray_letter_glued_to_a_token_fails_closed() -> None:
    data = MIXED_PREFIX + b"mail marta.n\xfa\xf1ez@example.com, IBAN " + IBAN.encode() + b"\xa0\n"
    res = TranscriptRedactor().redact_bytes(data)
    assert res.encoding == "utf-8+surrogateescape"
    assert res.report["audit"]["failure_kinds"] == {"stray_bytes": 1}
