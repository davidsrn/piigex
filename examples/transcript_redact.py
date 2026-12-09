# transcript_redact.py: redact an AI coding transcript before sharing it, then
# restore an AI reply that quotes the tokens.
#
# Usage:
#   python examples/transcript_redact.py
#
# Everything here is fictional: Marta Núñez, Ana Ruiz, Jo Park, the account
# mnunez and the host workbox do not exist.

import json

from piigex import TranscriptRedactor, restore

session = [
    {
        "type": "user",
        "cwd": "/home/mnunez/projects/payroll",
        "message": {
            "role": "user",
            "content": "Hi, my name is Marta Núñez. Ana Ruiz asked me to fix the export. "
            "Her IBAN GB29NWBK60161331926819 is in the export.",
        },
    },
    {
        "type": "assistant",
        "message": {
            "role": "assistant",
            "content": [
                {"type": "text", "text": "Sure Marta, I will read the export script."},
                {
                    "type": "tool_use",
                    "name": "Bash",
                    "input": {"command": "cat /home/mnunez/projects/payroll/export.py"},
                },
            ],
        },
    },
    {
        "type": "user",
        "message": {
            "role": "user",
            "content": [
                {
                    "type": "tool_result",
                    "content": "mnunez@workbox:~/projects/payroll$ cat export.py\n"
                    "commit 1a2b3c\nAuthor: Jo Park <jo.park@example.com>\n\n"
                    "API_KEY = 'sk-ant-api03-Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8_-Qr9'",
                }
            ],
        },
    },
]

if __name__ == "__main__":
    text = "\n".join(json.dumps(line, ensure_ascii=False) for line in session) + "\n"

    # Marta introduces herself and Jo Park appears in a git Author line, so both
    # are found. Ana Ruiz is only mentioned, so she is named explicitly.
    redactor = TranscriptRedactor(names=["Ana Ruiz"])
    result = redactor.redact_text(text, filename="session.jsonl")

    print("--- redacted transcript (safe to share) ---")
    print(result.text)
    print("--- report (counts only) ---")
    print(json.dumps(result.report["tokens"]))
    print("audit failures:", result.report["audit"]["failures"])

    # The map holds the original values. Keep it on this machine.
    reply = (
        "{{PERSON_3}} wrote it on {{HOST_1}}; "
        "ask {{PERSON_2}} to rotate {{SECRETS_ANTHROPIC_KEY_1}}"
    )
    print("--- AI reply, restored locally ---")
    print(restore(reply, result.token_map))
