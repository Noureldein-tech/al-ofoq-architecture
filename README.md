# Al-Ofoq (الأفق) — Architecture, Security Rules & Rust Vault Showcase

Public architecture and security showcase extracted from **Al-Ofoq**, a production Arabic-RTL operating system for Egyptian accounting and tax offices currently deployed across **2 accounting offices**.

> **Confidentiality Note:** The full commercial application repository remains **private** to protect client office deployments and business logic. This public repo publishes sanitized engineering artifacts only — zero client names, zero credentials, zero production IDs. All screenshots below use **synthetic demo data**.
>
> Live interactive case study (security rules verifier + Offline Rust/Drive demo): **[nourmaher.cv/work/al-ofoq](https://nourmaher.cv/work/al-ofoq)**

## Screenshots (Synthetic Demo Data)

| Offline Desktop (Rust + SQLite WAL) | Cloud Web App |
| :---: | :---: |
| ![Al-Ofoq Desktop SQLite](screens/desktop-sqlite.png) | ![Al-Ofoq Web Home](screens/web-home.png) |

| AI Copilot Studio | Sales Invoices Ledger (ETA) |
| :---: | :---: |
| ![Al-Ofoq AI Copilot](screens/ai-copilot.png) | ![Al-Ofoq Invoices Ledger](screens/invoices-ledger.png) |

## Dual-Edition Architecture

1. **Offline Desktop Edition (`alofoq-local.exe`)**
   - **Backend:** Single native **Rust** binary (`Axum 0.8`, `Tokio`, `rusqlite 0.34`, `rust-embed`) embedding the React 19 / Tailwind v4 UI.
   - **Database:** Local **SQLite (WAL mode)** with foreign keys enabled, `5s` busy timeout, `<1 ms` indexed queries, and consistent hot backups via `VACUUM INTO`.
   - **Attachment Vault (`desktop-rust/vault.rs`):** Content-addressed **SHA-256** storage preventing duplicates, enforcing a `25 MB` file limit, sanitizing extensions, and blocking path traversal (`..`, `/`, `\`).
   - **Zero-Lock-In Data Portability:** Export/restore full archives (`.alofoq.zip` with SHA-256 integrity manifest) to local PC/USB (`Portable Mode` via `portable.flag`), auto-detect local Google Drive / OneDrive folders, or sync directly via **Google Drive API v3 (OAuth 2.0 PKCE)** with no intermediary server.
   - **ETA Chrome Extension Bridge:** Local SHA-256 pairing key — portal passwords are never stored.

2. **Cloud Web App Edition**
   - **Separated Infrastructure:** **Heroku** (Express API/runtime) · **Cloudflare** (encrypted docs/media) · **Firebase/Firestore** (multi-tenant operational data).
   - **Fail-Closed Security (`security/`):**
     - `firestore.rules`: Global default deny (`allow read, write: if false;`), Custom Claims gate (`email_verified == true`, `isActive == true`, server-authoritative `role`), strict schema field allowlists, and **append-only `/activity_logs`** (`allow update, delete: if false;`).
     - `storage.rules`: Denies all direct client reads/writes; file operations are strictly server-mediated.
     - `firestore.rules.test.ts`: Automated adversarial test suite covering **12 core attack vectors across a 26-section, 15-collection × 4-role matrix**, verifying `PERMISSION_DENIED` against privilege escalation, email spoofing, shadow-field injection, cross-tenant snooping, and audit log tampering.

## Included Files

- `security/firestore.rules` — Production fail-closed multi-tenant Firestore rules
- `security/storage.rules` — Direct client Cloud Storage deny policy
- `security/firestore.rules.test.ts` — Automated rules unit test suite (emulator project ID sanitized)
- `desktop-rust/Cargo.toml` — Offline Desktop Rust dependency manifest
- `desktop-rust/vault.rs` — Content-addressed SHA-256 vault with path-traversal protection
- `screens/` — Verified synthetic-data UI captures

## Running the Security Suite

`security/firestore.rules.test.ts` is an extracted test artifact from the private commercial repository and is designed to run against the **Firebase Emulator Suite** with `@firebase/rules-unit-testing`:

- Requires the private project's `firebase-blueprint.json` (collection schema map) and `firebase-applet-config.json` (emulator project configuration) alongside the rules files in `security/` (or at repository root).
- Test assertions resolve `security/firestore.rules` and `security/storage.rules` automatically relative to the test file directory.
