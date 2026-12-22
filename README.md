# NFC Card Inspector (Android)

A **strictly read-only** Android application built with **Kotlin + Jetpack Compose (Material 3)** that scans every Android-supported NFC card and tag technology—transit cards, debit/credit/food wallet cards, door access badges, water ATM/vending cards, and NDEF stickers—and displays all publicly readable contents.

## Supported NFC Technologies (v1.2.0)
- **IsoDep (ISO 14443-4 / EMV / RuPay NCMC / Food Wallets / DESFire)**
  - Selects PPSE (`2PAY.SYS.DDF01`), PSE fallback, and probes common payment AIDs (RuPay/NCMC, Visa, Electron, Plus, Mastercard, Maestro, Cirrus, Amex, Discover/Diners, JCB, UnionPay, Interac, EFTPOS).
  - **RuPay PrePaid / NCMC (qSPARC)**: Reads offline wallet balance from tag `DF33` (bytes 23–28 BCD in paise → `₹`), PAN/expiry/effective date (AFL + SFI `1..4` fallback), and 96-byte Common Service Area (CSA) transit history logs (SFI `16` / `9F4D`).
  - **Debit / Credit / Food Wallet Cards**: Reads public card details including masked PAN, expiry, cardholder name, issuer country (`5F28`), currency, service code (`5F30`), language preference (`5F2D`), Application Usage Control (`9F07`), ATC (`9F36`), last online ATC (`9F13`), offline limits (`9F14`/`9F23`), PIN Try Counter (`9F17`), and other discovered AIDs on multi-application cards.
  - **Scheme-aware offline balances**: UnionPay (`9F79`/`9F5D`/`9F77`), Visa (`9F5D`), and other EMV (`9F50`) when exposed.
  - **MIFARE DESFire (Door Access / Transit / Campus)**: Read-only `GetVersion` hardware/software/storage detection and unauthenticated `GetApplicationIDs` listing.
  - Full APDU exchange trace with status word meanings.
  - *NCMC protocol layout adapted from open-source MIT-licensed research: [w0qs1/NCMC_Reader_App](https://github.com/w0qs1/NCMC_Reader_App) / [nkmason.dev](https://nkmason.dev/posts/reversing-ncmc-spec/).*
- **MIFARE Classic (Water ATM / Door Access / Legacy Transit)**
  - Reads metadata and accessible sectors using only standard documented factory/forum keys (`FF FF FF FF FF FF`, `A0 A1 A2 A3 A4 A5`, `D3 F7 D3 F7 D3 F7`).
  - Automatically validates and decodes standard NXP **Value Blocks** (raw signed 32-bit units) inside readable sectors.
  - Protected sectors are clearly marked as locked.
- **MIFARE Ultralight / NTAG213 / 215 / 216**
  - Reads up to 64 pages (hex + ASCII) and inspects Capability Container (CC) memory layout.
- **NDEF / NdefFormatable** — Parses Text, URI, Smart Poster, MIME Media, Absolute URI, and External records.
- **NfcA (ISO 14443-3A)** — Chip identification from ATQA/SAK (Classic 1K/4K, Mini, Ultralight/NTAG, Plus, DESFire, SmartMX/JCOP) and **multi-format UID** (Hex, Compact, Reversed, Big-Endian Decimal, Little-Endian Decimal) for door access & reader matching.
- **NfcB (ISO 14443-3B)** — Application data and protocol info.
- **NfcF (FeliCa)** — Manufacturer (`PMm`), system code, and public system lookup (Suica/PASMO, Edy, nanaco/WAON, Octopus, FeliCa Lite-S).
- **NfcV (ISO 15693)** — `GET SYSTEM INFO` (block count, block size, AFI, IC ref) and up to 64 readable blocks.

## Important Limitations
- All operations are **strictly read-only**. This app cannot modify balances, write to tags, or bypass encryption.
- Bank, credit, and server-backed meal/food wallet cards store account balances on the issuer's server.
- Protected MIFARE Classic / DESFire sectors used by water ATM, vending, or office door access systems require issuer keys and cannot be read without them.

## Building the APK via GitHub Actions
Push to `main` (or run manually in the **Actions** tab). The workflow compiles with JDK 21 + Gradle 8.8 and uploads `app-debug.apk` as `nfc-card-inspector-debug-apk`.

> **Tip:** Because each GitHub Actions run uses a temporary debug signing key, uninstall the previous debug build before installing a newer APK.
