"""Regenerate docs/coverage.md from the live detector registry.

Run from the repo root:

    python scripts/gen_coverage.py > docs/coverage.md
"""

from __future__ import annotations

import sys

from piigex.detectors import get_registry

REGION_NAMES = {
    "at": "Austria",
    "au": "Australia",
    "be": "Belgium",
    "bg": "Bulgaria",
    "ca": "Canada",
    "ch": "Switzerland",
    "cz": "Czech Republic",
    "de": "Germany",
    "dk": "Denmark",
    "ee": "Estonia",
    "es": "Spain",
    "fi": "Finland",
    "fr": "France",
    "gb": "United Kingdom",
    "gr": "Greece",
    "hr": "Croatia",
    "hu": "Hungary",
    "ie": "Ireland",
    "is": "Iceland",
    "it": "Italy",
    "lt": "Lithuania",
    "lv": "Latvia",
    "nl": "Netherlands",
    "no": "Norway",
    "nz": "New Zealand",
    "pl": "Poland",
    "pt": "Portugal",
    "ro": "Romania",
    "se": "Sweden",
    "si": "Slovenia",
    "sk": "Slovakia",
    "us": "United States",
    "intl": "International",
    "ar": "Argentina",
    "br": "Brazil",
    "cl": "Chile",
    "cn": "China",
    "il": "Israel",
    "in": "India",
    "kr": "South Korea",
    "mx": "Mexico",
    "tr": "Turkey",
    "za": "South Africa",
    "secrets": "Secrets (API keys, tokens)",
}

# A short mark next to "on" in the detector tables.
DEFAULT_MARKS: dict[str, str] = {
    "intl_bic": "all-letter form needs a keyword",
}

DETECTOR_NOTES: dict[str, str] = {
    "es_nie": (
        "NIE numbers appear on both the standalone NIE document and the TIE "
        "(Tarjeta de Identidad de Extranjero) card. The detector covers both because "
        "the number format and checksum are identical."
    ),
    "intl_bic": (
        "A BIC with a digit in the location or branch code (`CITIUS33`) matches anywhere. "
        "One made only of letters (`DEUTDEDB`) also spells code words such as `DATABASE` "
        "and `USERNAME`, so it counts only after `BIC`, `SWIFT`, `bank` or `IBAN` on the "
        "same line, or under a JSON key with one of those words (`bic_code`, not `bicCode`)."
    ),
    "intl_credit_card": (
        "Visa (16 or 19 digits), Mastercard, Amex, Discover, JCB, Diners Club (14 digits), "
        "UnionPay `62` (16 to 19 digits), Maestro (`5018`, `5020`, `5038`, `5893`, `6304`, "
        "`6759` and `6761` to `6763`, 16 to 19 digits), and the RuPay `5085` to `5089`, Elo "
        "and Troy ranges. All need a valid Luhn check digit, which one random number in ten "
        "has, so the wider Maestro ranges and its 12 to 15 digit numbers are left out. A bare "
        "14-digit number that is also a valid SIRET is labelled `FR_SIRET`."
    ),
    "intl_email": (
        "The pattern covers common real-world addresses (RFC 5321 practical subset). "
        "Letters of any common script are read in the local part, the domain and the TLD. "
        "`'` and `&` are read only between two letters or digits (`sean.o'brien`, `r&d`), "
        "and `&` never in a query string. The other RFC 5322 signs (`/`, `!`, `#`, `$`, `*`, "
        "`=`, `?`, `^`, `` ` ``, `{`, `|`, `}`, `~`), quoted local parts and IP literals are "
        "not matched: what comes after the sign is redacted. Chinese, Japanese, Korean, "
        "Thai, Lao, Burmese and Khmer letters are read in the local part only before a "
        "domain that starts in another script than Latin, because prose in them has no "
        "space before an `@`."
    ),
    "intl_ipv4": (
        "Addresses that never name a host are left alone: `0.0.0.0`, loopback "
        "`127.0.0.0/8`, `255.255.255.255`, netmasks such as `255.255.255.0`, multicast "
        "`224.0.0.0/4` and reserved `240.0.0.0/4`. Private, CGNAT, link-local and "
        "documentation addresses are still redacted."
    ),
    "intl_ipv6": (
        "An address that ends in dotted IPv4 (`::ffff:203.0.113.77`) is redacted whole, also "
        "when an octet is out of range."
    ),
    "intl_mac": (
        "MAC addresses can identify network hardware and, under GDPR Article 4(1), "
        "constitute personal data when linkable to an individual (e.g. device logs, "
        "network traffic records). The all-zero and all-`f` addresses "
        "(`00:00:00:00:00:00`, `ff:ff:ff:ff:ff:ff`) are left alone."
    ),
}

REGION_NOTES: dict[str, str] = {
    "at": (
        "Austrian VAT ID (UID) and Firmenbuchnummer are not currently implemented; "
        "contributions welcome."
    ),
    "au": (
        "`au_tfn` and `au_acn` are opt-in. Both are bare 8- or 9-digit numbers with a weak "
        "check digit, and that shape is shared with `us_ssn`, `fr_siren`, `nl_bsn` and "
        "others. `au_abn` matches only the spaced `NN NNN NNN NNN` form."
    ),
    "is": (
        "The detector package lives in `piigex/detectors/is_` because `is` is a Python "
        "keyword. Individual kennitalas share the `DDMMYY-NNNN` shape with Danish CPR "
        "numbers, and `dk_cpr` wins the alphabetical tie-break. The value is still "
        'redacted. Pass `prefer=["is"]`, or write the keyword before the value, to get '
        "the `IS_KENNITALA` label."
    ),
    "in": (
        "The detector package lives in `piigex/detectors/in_` because `in` is a Python "
        "keyword. `in_aadhaar` matches only the grouped `NNNN NNNN NNNN` and "
        "`NNNN-NNNN-NNNN` forms; the bare 12-digit form is shared with `be_eid` and "
        "`es_nss`, and its single Verhoeff check digit is too weak on its own."
    ),
    "il": (
        "`il_idnr` is opt-in. It is a bare 9-digit number with the same Luhn check as "
        "`fr_siren`, so every valid compact number is also a valid SIREN."
    ),
    "tr": (
        "About a fifth of valid T.C. Kimlik numbers also pass an older 11-digit "
        "detector such as `hr_oib`, `pt_niss` or `pl_pesel`, which wins the "
        'alphabetical tie-break. The value is still redacted. Pass `prefer=["tr"]`, '
        "or write the keyword before the value, to get the `TR_TCKIMLIK` label."
    ),
}


def main() -> None:
    reg = get_registry()
    by_region: dict[str, list[tuple[str, str, str, bool]]] = {}
    for name, d in sorted(reg.items()):
        by_region.setdefault(d.region, []).append((name, d.token, d.feasibility, d.default_enabled))

    total = len(reg)
    default_on = sum(1 for _, d in reg.items() if d.default_enabled)
    opt_in = total - default_on

    out = sys.stdout
    out.write("# Coverage\n\n")
    out.write(
        f"piigex has {total} detectors across {len(by_region)} regions. "
        f"{default_on} of them are on by default. The other {opt_in} are opt-in: "
        "phone numbers, shape-only identifiers, bare digit IDs with a weak check "
        "digit, two Canadian IDs (`ca_bn`, `ca_bc_phn`) and secrets, kept off because "
        "they produce "
        "more false positives.\n\n"
    )
    out.write(
        "Each detector pairs a pre-compiled regex with a checksum validator. "
        "Validators delegate to `python-stdnum` where possible and are hand-rolled "
        "otherwise. With `validate=True` (the default), only checksum-valid matches "
        "are redacted.\n\n"
    )

    out.write("## Feasibility tiers\n\n")
    out.write(
        "- high: distinctive shape and a strong checksum. Very low false-positive risk.\n"
        "- medium: distinctive shape but weak or absent checksum, or a strong checksum "
        "with an ambiguous shape. Phone numbers and shape-only IDs fall here and are off "
        "by default.\n"
        "- low: reserved for future detectors with high false-positive risk.\n\n"
    )

    out.write("## Summary by region\n\n")
    out.write("| Region | Detectors | Default-on | Opt-in |\n")
    out.write("|---|---|---|---|\n")
    for region in sorted(by_region):
        dets = by_region[region]
        region_name = REGION_NAMES.get(region, region.upper())
        on = sum(1 for _, _, _, e in dets if e)
        off = len(dets) - on
        out.write(f"| {region_name} (`{region}`) | {len(dets)} | {on} | {off} |\n")
    out.write("\n")

    out.write("## Detectors by region\n")
    ordering = ["intl"] + [r for r in sorted(by_region) if r != "intl"]
    for region in ordering:
        dets = by_region[region]
        region_name = REGION_NAMES.get(region, region.upper())
        out.write(f"\n### {region_name} (`{region}`)\n\n")
        out.write("| Detector name | Token | Feasibility | Default |\n")
        out.write("|---|---|---|---|\n")
        for name, token, feas, enabled in sorted(dets):
            default = "on" if enabled else "off"
            if name in DEFAULT_MARKS:
                default += f" ({DEFAULT_MARKS[name]})"
            out.write(f"| `{name}` | `{{{{{token}}}}}` | {feas} | {default} |\n")

    if DETECTOR_NOTES:
        out.write("\n## Detector notes\n\n")
        for det_name, note in sorted(DETECTOR_NOTES.items()):
            out.write(f"**`{det_name}`**: {note}\n\n")

    if REGION_NOTES:
        out.write("## Region notes\n\n")
        for region, note in sorted(REGION_NOTES.items()):
            region_name = REGION_NAMES.get(region, region.upper())
            out.write(f"**{region_name} (`{region}`)**: {note}\n\n")

    out.write(
        "## Notes on opt-in detectors\n\n"
        "Phone numbers and shape-only identifiers (passports, vehicle plates, French CNI, "
        "Belgian payment references) are off by default. They either lack a strong checksum "
        "or share a shape with plenty of non-PII strings. Bare digit IDs with a weak "
        "check digit (`au_tfn`, `au_acn`, `no_orgnr`, `il_idnr`) are off too: a mod-10 or mod-11 "
        "check on an 8- or 9-digit number passes by chance too often, and these shapes "
        "overlap `us_ssn`, `fr_siren` and `nl_bsn`. Enable them by name:\n\n"
        "```python\n"
        "from piigex import Scrubber\n\n"
        's = Scrubber(detectors=["us_phone", "us_passport", "intl_phone_e164"])\n'
        "```\n\n"
        "`min_feasibility` and `regions` only narrow the default set; they do not "
        "promote a `default_enabled=False` detector into the active set. Always pass "
        "opt-in detectors by name.\n\n"
        "The `secrets` region covers API keys, access tokens, PEM private keys, passwords "
        "in URLs and command-line arguments, and `KEY=value` lines whose key names a "
        "credential. These detectors are "
        "`high` feasibility but stay off by default, because they target pasted "
        "credentials (chat transcripts, logs, env dumps) rather than personal data. "
        "`piigex.presets.SECRET_DETECTORS` lists them all:\n\n"
        "```python\n"
        "from piigex import Scrubber\n"
        "from piigex.presets import SECRET_DETECTORS\n\n"
        "s = Scrubber(detectors=list(SECRET_DETECTORS))\n"
        "```\n\n"
        "## Regenerating this page\n\n"
        "This file is generated from the live detector registry. After you add or modify "
        "a detector, regenerate it with:\n\n"
        "```sh\n"
        "python scripts/gen_coverage.py > docs/coverage.md\n"
        "```\n"
    )


if __name__ == "__main__":
    main()
