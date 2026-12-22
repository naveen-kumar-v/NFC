# NFC Card Inspector (Android)

A read-only Android application built with **Kotlin + Jetpack Compose (Material 3)** that scans all Android-supported NFC tag technologies and displays their publicly readable contents.

## Supported NFC Technologies
- **IsoDep (ISO 14443-4 / EMV / Smart Cards / RuPay NCMC)**
  - Selects PPSE (`2PAY.SYS.DDF01`), PSE fallback, and common payment/transit AIDs (RuPay/NCMC, Visa, Mastercard, Amex, Discover, JCB, UnionPay).
  - **RuPay PrePaid / NCMC (qSPARC)**: Uses the NCMC PDOL `GET PROCESSING OPTIONS` flow to extract offline wallet balance from tag `DF33` (bytes 23–28 BCD in paise → `₹`), plus PAN/expiry/effective date (with AFL + SFI `1..4` fallback) and 96-byte Common Service Area (CSA) transit history logs (SFI `16` / `9F4D`).
  - Performs scheme-aware read-only `GET DATA` queries for offline balances (UnionPay `9F79`/`9F5D`/`9F77`, Visa `9F5D`, others `9F50`), ATC (`9F36`), PIN Try Counter (`9F17`), and exposed offline transaction logs (`9F4D` / `9F4F`).
  - Records full APDU exchange trace with status word meanings.
  - *NCMC protocol layout adapted from open-source MIT-licensed research: [w0qs1/NCMC_Reader_App](https://github.com/w0qs1/NCMC_Reader_App) / [nkmason.dev](https://nkmason.dev/posts/reversing-ncmc-spec/).*
- **NDEF / NdefFormatable** — Parses Text, URI, Smart Poster, MIME Media, Absolute URI, and External records.
- **MIFARE Classic** — Reads metadata and accessible sectors using only standard documented default keys (`FF FF FF FF FF FF`, `A0 A1 A2 A3 A4 A5`, `D3 F7 D3 F7 D3 F7`); protected sectors are marked as locked.
- **MIFARE Ultralight / Ultralight C** — Reads accessible 4-byte memory pages (hex + ASCII).
- **NfcA (ISO 14443-3A)** — ATQA, SAK, max transceive length.
- **NfcB (ISO 14443-3B)** — Application data, protocol info.
- **NfcF (FeliCa)** — Manufacturer (`PMm`) and system code.
- **NfcV (ISO 15693)** — DSFID, response flags, and readable blocks.

## Important Notes
- All operations are **strictly read-only**.
- Standard credit/debit cards do **not** store bank account balances on the chip. Only cards with an unauthenticated offline wallet balance (such as certain prepaid/transit cards) expose balance values.
- Encrypted or key-protected sectors/cards cannot be read without the issuer's keys.

## Building the APK via GitHub Actions
Push to `main` (or trigger manually from the **Actions** tab). The workflow compiles the project with JDK 21 + Gradle 8.8 and uploads `app-debug.apk` as a downloadable artifact (`nfc-card-inspector-debug-apk`).

## Building Locally
```bash
gradle assembleDebug
```
The output APK will be at `app/build/outputs/apk/debug/app-debug.apk`.
