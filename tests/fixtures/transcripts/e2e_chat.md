# Team chat export, 2026-11-10

[09:00] Jo Park: Morning! Is the invoice export working again?
[09:01] Marta Núñez: Hi Jo. Almost. The output path still breaks it.
[09:02] Jo Park: Which path?
[09:03] Marta Núñez: The script writes to C:\Users\mnunez\projects\ledger\out, but under WSL the repo lives in /home/mnunez/ledger.
[09:04] Jo Park: Can you paste the error?
[09:05] Marta Núñez: Sure:

```
mnunez@workbox:~/ledger$ python3 export.py
FileNotFoundError: [Errno 2] No such file or directory: 'C:\\Users\\mnunez\\projects\\ledger\\out\\invoices.csv'
```

[09:06] Jo Park: Thanks Marta. Who touched export.py last?
[09:07] Marta Núñez: The rounding fix came from your review, says git:

```
commit 3f1c2a9e8b7d6c5f4e3a2b1c0d9e8f7a6b5c4d3e
Author: Jo Park <jo.park@example.org>
Date:   Mon Nov 2 10:14:00 2026 +0100

    Fix rounding in VAT totals
```

[09:08] Jo Park: Right, that was me. Bob Lane wants to run the export on his Mac as well.
[09:09] Marta Núñez: Fine, the new path works on macOS too.
[09:10] Jo Park: The new customer sent their details, can you add them?
[09:11] Marta Núñez: Paste them here.
[09:12] Jo Park: From the email:
IBAN ES91 2100 0418 4502 0005 1332, DNI 12345678Z, email ana.ruiz@example.net,
post to Calle del Olmo 12, 3B, 28012 Madrid.

Kind regards,
Ana Ruiz

[09:13] Marta Núñez: Added to tests/data/customer.json with IBAN ES9121000418450200051332.
[09:14] Jo Park: Bob also pasted his config in the other channel by mistake:
OPENAI_API_KEY=sk-proj-Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0
[09:15] Marta Núñez: Ouch. Tell Bob to rotate it today.
[09:16] Jo Park: Done, he is on it.
[09:17] Marta Núñez: The tests pass now on workbox and on my Windows laptop.
[09:18] Jo Park: Nice work, Marta.
[09:19] Marta Núñez: Thanks Jo! I will push after lunch.
[09:20] Jo Park: Ping me when it is merged.
[09:21] Marta Núñez: Will do. Núñez out.
[09:22] Jo Park: See you.
