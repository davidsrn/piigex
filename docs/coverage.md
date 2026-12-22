# Coverage

piigex has 129 detectors across 44 regions. 93 of them are on by default. The other 36 are opt-in: phone numbers, shape-only identifiers, bare digit IDs with a weak check digit, two Canadian IDs (`ca_bn`, `ca_bc_phn`) and secrets, kept off because they produce more false positives.

Each detector pairs a pre-compiled regex with a checksum validator. Validators delegate to `python-stdnum` where possible and are hand-rolled otherwise. With `validate=True` (the default), only checksum-valid matches are redacted.

## Feasibility tiers

- high: distinctive shape and a strong checksum. Very low false-positive risk.
- medium: distinctive shape but weak or absent checksum, or a strong checksum with an ambiguous shape. Phone numbers and shape-only IDs fall here and are off by default.
- low: reserved for future detectors with high false-positive risk.

## Summary by region

| Region | Detectors | Default-on | Opt-in |
|---|---|---|---|
| Argentina (`ar`) | 1 | 1 | 0 |
| Austria (`at`) | 1 | 1 | 0 |
| Australia (`au`) | 3 | 1 | 2 |
| Belgium (`be`) | 6 | 4 | 2 |
| Bulgaria (`bg`) | 2 | 2 | 0 |
| Brazil (`br`) | 2 | 2 | 0 |
| Canada (`ca`) | 3 | 1 | 2 |
| Switzerland (`ch`) | 3 | 3 | 0 |
| Chile (`cl`) | 1 | 1 | 0 |
| China (`cn`) | 1 | 1 | 0 |
| Czech Republic (`cz`) | 2 | 2 | 0 |
| Germany (`de`) | 4 | 3 | 1 |
| Denmark (`dk`) | 2 | 2 | 0 |
| Estonia (`ee`) | 1 | 1 | 0 |
| Spain (`es`) | 9 | 6 | 3 |
| Finland (`fi`) | 2 | 2 | 0 |
| France (`fr`) | 7 | 5 | 2 |
| United Kingdom (`gb`) | 4 | 4 | 0 |
| Greece (`gr`) | 1 | 1 | 0 |
| Croatia (`hr`) | 1 | 1 | 0 |
| Hungary (`hu`) | 1 | 1 | 0 |
| Ireland (`ie`) | 1 | 1 | 0 |
| Israel (`il`) | 1 | 0 | 1 |
| India (`in`) | 2 | 2 | 0 |
| International (`intl`) | 9 | 8 | 1 |
| Iceland (`is`) | 1 | 1 | 0 |
| Italy (`it`) | 3 | 2 | 1 |
| South Korea (`kr`) | 1 | 1 | 0 |
| Lithuania (`lt`) | 1 | 1 | 0 |
| Latvia (`lv`) | 1 | 1 | 0 |
| Mexico (`mx`) | 2 | 2 | 0 |
| Netherlands (`nl`) | 4 | 2 | 2 |
| Norway (`no`) | 3 | 2 | 1 |
| New Zealand (`nz`) | 1 | 1 | 0 |
| Poland (`pl`) | 3 | 3 | 0 |
| Portugal (`pt`) | 5 | 3 | 2 |
| Romania (`ro`) | 2 | 2 | 0 |
| Sweden (`se`) | 2 | 2 | 0 |
| Secrets (API keys, tokens) (`secrets`) | 14 | 0 | 14 |
| Slovenia (`si`) | 2 | 2 | 0 |
| Slovakia (`sk`) | 1 | 1 | 0 |
| Turkey (`tr`) | 1 | 1 | 0 |
| United States (`us`) | 11 | 9 | 2 |
| South Africa (`za`) | 1 | 1 | 0 |

## Detectors by region

### International (`intl`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `intl_bic` | `{{BIC}}` | high | on (all-letter form needs a keyword) |
| `intl_credit_card` | `{{CREDIT_CARD}}` | high | on |
| `intl_email` | `{{EMAIL}}` | high | on |
| `intl_eu_vat` | `{{EU_VAT}}` | high | on |
| `intl_iban` | `{{IBAN}}` | high | on |
| `intl_ipv4` | `{{IPV4}}` | high | on |
| `intl_ipv6` | `{{IPV6}}` | high | on |
| `intl_mac` | `{{MAC}}` | high | on |
| `intl_phone_e164` | `{{INTL_PHONE_E164}}` | medium | off |

### Argentina (`ar`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `ar_cuit` | `{{AR_CUIT}}` | high | on |

### Austria (`at`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `at_vnr` | `{{AT_VNR}}` | high | on |

### Australia (`au`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `au_abn` | `{{AU_ABN}}` | high | on |
| `au_acn` | `{{AU_ACN}}` | medium | off |
| `au_tfn` | `{{AU_TFN}}` | medium | off |

### Belgium (`be`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `be_bis` | `{{BE_BIS}}` | high | on |
| `be_eid` | `{{BE_EID}}` | high | on |
| `be_nn` | `{{BE_NN}}` | high | on |
| `be_ogm_vcs_delimited` | `{{BE_OGM_VCS}}` | medium | off |
| `be_phone` | `{{BE_PHONE}}` | medium | off |
| `be_vat` | `{{BE_VAT}}` | high | on |

### Bulgaria (`bg`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `bg_egn` | `{{BG_EGN}}` | high | on |
| `bg_pnf` | `{{BG_PNF}}` | high | on |

### Brazil (`br`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `br_cnpj` | `{{BR_CNPJ}}` | high | on |
| `br_cpf` | `{{BR_CPF}}` | high | on |

### Canada (`ca`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `ca_bc_phn` | `{{CA_BC_PHN}}` | medium | off |
| `ca_bn` | `{{CA_BN}}` | medium | off |
| `ca_sin` | `{{CA_SIN}}` | high | on |

### Switzerland (`ch`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `ch_ahv` | `{{CH_AHV}}` | high | on |
| `ch_uid` | `{{CH_UID}}` | high | on |
| `ch_vat` | `{{CH_VAT}}` | high | on |

### Chile (`cl`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `cl_rut` | `{{CL_RUT}}` | high | on |

### China (`cn`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `cn_ric` | `{{CN_RIC}}` | high | on |

### Czech Republic (`cz`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `cz_dic` | `{{CZ_DIC}}` | high | on |
| `cz_rc` | `{{CZ_RC}}` | high | on |

### Germany (`de`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `de_idnr` | `{{DE_IDNR}}` | high | on |
| `de_phone` | `{{DE_PHONE}}` | medium | off |
| `de_svnr` | `{{DE_SVNR}}` | high | on |
| `de_vat` | `{{DE_VAT}}` | high | on |

### Denmark (`dk`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `dk_cpr` | `{{DK_CPR}}` | high | on |
| `dk_cvr` | `{{DK_CVR}}` | high | on |

### Estonia (`ee`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `ee_ik` | `{{EE_IK}}` | high | on |

### Spain (`es`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `es_ccc` | `{{ES_CCC}}` | high | on |
| `es_cif` | `{{ES_CIF}}` | high | on |
| `es_dni` | `{{ES_DNI}}` | high | on |
| `es_matricula` | `{{ES_MATRICULA}}` | medium | off |
| `es_nie` | `{{ES_NIE}}` | high | on |
| `es_nss` | `{{ES_NSS}}` | high | on |
| `es_passport` | `{{ES_PASSPORT}}` | medium | off |
| `es_phone` | `{{ES_PHONE}}` | medium | off |
| `es_referencia_catastral` | `{{ES_CATASTRO}}` | high | on |

### Finland (`fi`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `fi_hetu` | `{{FI_HETU}}` | high | on |
| `fi_ytunnus` | `{{FI_YTUNNUS}}` | high | on |

### France (`fr`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `fr_cni` | `{{FR_CNI}}` | medium | off |
| `fr_nif` | `{{FR_NIF}}` | high | on |
| `fr_nir` | `{{FR_NIR}}` | high | on |
| `fr_phone` | `{{FR_PHONE}}` | medium | off |
| `fr_siren` | `{{FR_SIREN}}` | high | on |
| `fr_siret` | `{{FR_SIRET}}` | high | on |
| `fr_tva` | `{{FR_TVA}}` | high | on |

### United Kingdom (`gb`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `gb_nhs` | `{{GB_NHS}}` | high | on |
| `gb_nino` | `{{GB_NINO}}` | high | on |
| `gb_utr` | `{{GB_UTR}}` | high | on |
| `gb_vat` | `{{GB_VAT}}` | high | on |

### Greece (`gr`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `gr_amka` | `{{GR_AMKA}}` | high | on |

### Croatia (`hr`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `hr_oib` | `{{HR_OIB}}` | high | on |

### Hungary (`hu`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `hu_anum` | `{{HU_ANUM}}` | high | on |

### Ireland (`ie`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `ie_pps` | `{{IE_PPS}}` | high | on |

### Israel (`il`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `il_idnr` | `{{IL_IDNR}}` | medium | off |

### India (`in`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `in_aadhaar` | `{{IN_AADHAAR}}` | high | on |
| `in_pan` | `{{IN_PAN}}` | high | on |

### Iceland (`is`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `is_kennitala` | `{{IS_KENNITALA}}` | high | on |

### Italy (`it`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `it_codice_fiscale` | `{{IT_CF}}` | high | on |
| `it_partita_iva` | `{{IT_IVA}}` | high | on |
| `it_phone` | `{{IT_PHONE}}` | medium | off |

### South Korea (`kr`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `kr_rrn` | `{{KR_RRN}}` | high | on |

### Lithuania (`lt`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `lt_asmens` | `{{LT_ASMENS}}` | high | on |

### Latvia (`lv`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `lv_pk` | `{{LV_PK}}` | high | on |

### Mexico (`mx`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `mx_curp` | `{{MX_CURP}}` | high | on |
| `mx_rfc` | `{{MX_RFC}}` | high | on |

### Netherlands (`nl`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `nl_bsn` | `{{NL_BSN}}` | high | on |
| `nl_btw` | `{{NL_BTW}}` | high | on |
| `nl_passport` | `{{NL_PASSPORT}}` | medium | off |
| `nl_phone` | `{{NL_PHONE}}` | medium | off |

### Norway (`no`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `no_fodselsnummer` | `{{NO_FODSELSNUMMER}}` | high | on |
| `no_mva` | `{{NO_MVA}}` | high | on |
| `no_orgnr` | `{{NO_ORGNR}}` | medium | off |

### New Zealand (`nz`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `nz_ird` | `{{NZ_IRD}}` | high | on |

### Poland (`pl`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `pl_nip` | `{{PL_NIP}}` | high | on |
| `pl_pesel` | `{{PL_PESEL}}` | high | on |
| `pl_regon` | `{{PL_REGON}}` | high | on |

### Portugal (`pt`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `pt_cc` | `{{PT_CC}}` | high | on |
| `pt_nif` | `{{PT_NIF}}` | high | on |
| `pt_niss` | `{{PT_NISS}}` | high | on |
| `pt_passport` | `{{PT_PASSPORT}}` | medium | off |
| `pt_phone` | `{{PT_PHONE}}` | medium | off |

### Romania (`ro`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `ro_cf` | `{{RO_CF}}` | high | on |
| `ro_cnp` | `{{RO_CNP}}` | high | on |

### Sweden (`se`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `se_orgnr` | `{{SE_ORGNR}}` | high | on |
| `se_personnummer` | `{{SE_PERSONNUMMER}}` | high | on |

### Secrets (API keys, tokens) (`secrets`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `secrets_anthropic_key` | `{{SECRETS_ANTHROPIC_KEY}}` | high | off |
| `secrets_assignment` | `{{SECRETS_ASSIGNMENT}}` | high | off |
| `secrets_aws_access_key` | `{{SECRETS_AWS_ACCESS_KEY}}` | high | off |
| `secrets_cli_password` | `{{SECRETS_CLI_PASSWORD}}` | high | off |
| `secrets_github_token` | `{{SECRETS_GITHUB_TOKEN}}` | high | off |
| `secrets_gitlab_token` | `{{SECRETS_GITLAB_TOKEN}}` | high | off |
| `secrets_google_api_key` | `{{SECRETS_GOOGLE_API_KEY}}` | high | off |
| `secrets_jwt` | `{{SECRETS_JWT}}` | high | off |
| `secrets_openai_key` | `{{SECRETS_OPENAI_KEY}}` | high | off |
| `secrets_private_key` | `{{SECRETS_PRIVATE_KEY}}` | high | off |
| `secrets_slack_token` | `{{SECRETS_SLACK_TOKEN}}` | high | off |
| `secrets_stripe_key` | `{{SECRETS_STRIPE_KEY}}` | high | off |
| `secrets_url_credentials` | `{{SECRETS_URL_CREDENTIALS}}` | high | off |
| `secrets_vendor_token` | `{{SECRETS_VENDOR_TOKEN}}` | high | off |

### Slovenia (`si`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `si_emso` | `{{SI_EMSO}}` | high | on |
| `si_maticna` | `{{SI_MATICNA}}` | high | on |

### Slovakia (`sk`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `sk_rc` | `{{SK_RC}}` | high | on |

### Turkey (`tr`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `tr_tckimlik` | `{{TR_TCKIMLIK}}` | high | on |

### United States (`us`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `us_atin` | `{{US_ATIN}}` | high | on |
| `us_dea` | `{{US_DEA}}` | high | on |
| `us_ein` | `{{US_EIN}}` | high | on |
| `us_itin` | `{{US_ITIN}}` | high | on |
| `us_mbi` | `{{US_MBI}}` | high | on |
| `us_npi` | `{{US_NPI}}` | high | on |
| `us_passport` | `{{US_PASSPORT}}` | medium | off |
| `us_phone` | `{{US_PHONE}}` | medium | off |
| `us_ptin` | `{{US_PTIN}}` | high | on |
| `us_rtn` | `{{US_RTN}}` | high | on |
| `us_ssn` | `{{US_SSN}}` | high | on |

### South Africa (`za`)

| Detector name | Token | Feasibility | Default |
|---|---|---|---|
| `za_idnr` | `{{ZA_IDNR}}` | high | on |

## Detector notes

**`es_nie`**: NIE numbers appear on both the standalone NIE document and the TIE (Tarjeta de Identidad de Extranjero) card. The detector covers both because the number format and checksum are identical.

**`intl_bic`**: A BIC with a digit in the location or branch code (`CITIUS33`) matches anywhere. One made only of letters (`DEUTDEDB`) also spells code words such as `DATABASE` and `USERNAME`, so it counts only after `BIC`, `SWIFT`, `bank` or `IBAN` on the same line, or under a JSON key with one of those words (`bic_code`, not `bicCode`).

**`intl_credit_card`**: Visa (16 or 19 digits), Mastercard, Amex, Discover, JCB, Diners Club (14 digits), UnionPay `62` (16 to 19 digits), Maestro (`5018`, `5020`, `5038`, `5893`, `6304`, `6759` and `6761` to `6763`, 16 to 19 digits), and the RuPay `5085` to `5089`, Elo and Troy ranges. All need a valid Luhn check digit, which one random number in ten has, so the wider Maestro ranges and its 12 to 15 digit numbers are left out. A bare 14-digit number that is also a valid SIRET is labelled `FR_SIRET`.

**`intl_email`**: The pattern covers common real-world addresses (RFC 5321 practical subset). Letters of any common script are read in the local part, the domain and the TLD. `'` and `&` are read only between two letters or digits (`sean.o'brien`, `r&d`), and `&` never in a query string. The other RFC 5322 signs (`/`, `!`, `#`, `$`, `*`, `=`, `?`, `^`, `` ` ``, `{`, `|`, `}`, `~`), quoted local parts and IP literals are not matched: what comes after the sign is redacted. Chinese, Japanese, Korean, Thai, Lao, Burmese and Khmer letters are read in the local part only before a domain that starts in another script than Latin, because prose in them has no space before an `@`.

**`intl_ipv4`**: Addresses that never name a host are left alone: `0.0.0.0`, loopback `127.0.0.0/8`, `255.255.255.255`, netmasks such as `255.255.255.0`, multicast `224.0.0.0/4` and reserved `240.0.0.0/4`. Private, CGNAT, link-local and documentation addresses are still redacted.

**`intl_ipv6`**: An address that ends in dotted IPv4 (`::ffff:203.0.113.77`) is redacted whole, also when an octet is out of range.

**`intl_mac`**: MAC addresses can identify network hardware and, under GDPR Article 4(1), constitute personal data when linkable to an individual (e.g. device logs, network traffic records). The all-zero and all-`f` addresses (`00:00:00:00:00:00`, `ff:ff:ff:ff:ff:ff`) are left alone.

## Region notes

**Austria (`at`)**: Austrian VAT ID (UID) and Firmenbuchnummer are not currently implemented; contributions welcome.

**Australia (`au`)**: `au_tfn` and `au_acn` are opt-in. Both are bare 8- or 9-digit numbers with a weak check digit, and that shape is shared with `us_ssn`, `fr_siren`, `nl_bsn` and others. `au_abn` matches only the spaced `NN NNN NNN NNN` form.

**Israel (`il`)**: `il_idnr` is opt-in. It is a bare 9-digit number with the same Luhn check as `fr_siren`, so every valid compact number is also a valid SIREN.

**India (`in`)**: The detector package lives in `piigex/detectors/in_` because `in` is a Python keyword. `in_aadhaar` matches only the grouped `NNNN NNNN NNNN` and `NNNN-NNNN-NNNN` forms; the bare 12-digit form is shared with `be_eid` and `es_nss`, and its single Verhoeff check digit is too weak on its own.

**Iceland (`is`)**: The detector package lives in `piigex/detectors/is_` because `is` is a Python keyword. Individual kennitalas share the `DDMMYY-NNNN` shape with Danish CPR numbers, and `dk_cpr` wins the alphabetical tie-break. The value is still redacted. Pass `prefer=["is"]`, or write the keyword before the value, to get the `IS_KENNITALA` label.

**Turkey (`tr`)**: About a fifth of valid T.C. Kimlik numbers also pass an older 11-digit detector such as `hr_oib`, `pt_niss` or `pl_pesel`, which wins the alphabetical tie-break. The value is still redacted. Pass `prefer=["tr"]`, or write the keyword before the value, to get the `TR_TCKIMLIK` label.

## Notes on opt-in detectors

Phone numbers and shape-only identifiers (passports, vehicle plates, French CNI, Belgian payment references) are off by default. They either lack a strong checksum or share a shape with plenty of non-PII strings. Bare digit IDs with a weak check digit (`au_tfn`, `au_acn`, `no_orgnr`, `il_idnr`) are off too: a mod-10 or mod-11 check on an 8- or 9-digit number passes by chance too often, and these shapes overlap `us_ssn`, `fr_siren` and `nl_bsn`. Enable them by name:

```python
from piigex import Scrubber

s = Scrubber(detectors=["us_phone", "us_passport", "intl_phone_e164"])
```

`min_feasibility` and `regions` only narrow the default set; they do not promote a `default_enabled=False` detector into the active set. Always pass opt-in detectors by name.

The `secrets` region covers API keys, access tokens, PEM private keys, passwords in URLs and command-line arguments, and `KEY=value` lines whose key names a credential. These detectors are `high` feasibility but stay off by default, because they target pasted credentials (chat transcripts, logs, env dumps) rather than personal data. `piigex.presets.SECRET_DETECTORS` lists them all:

```python
from piigex import Scrubber
from piigex.presets import SECRET_DETECTORS

s = Scrubber(detectors=list(SECRET_DETECTORS))
```

## Regenerating this page

This file is generated from the live detector registry. After you add or modify a detector, regenerate it with:

```sh
python scripts/gen_coverage.py > docs/coverage.md
```
