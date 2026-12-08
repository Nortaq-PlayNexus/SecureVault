<p align="center">
  <img src="https://img.shields.io/badge/SECUREVAULT-HARDWARE%20VAULT-3dd5ff?style=flat-square&labelColor=0a0e1a" alt="securevault" />
</p>

# SECUREVAULT :: HARDWARE-BACKED PASSWORD MANAGER

**A local-first password manager for Windows.** Uses AES-256-GCM, Argon2id and optional TPM-backed key wrapping. Optional encrypted sync and backup use user-selected storage; consult the threat model for implementation details and limitations.

<p align="center">
  <img src="https://img.shields.io/badge/STACK-.NET%2010%20WPF-ffc430?style=flat-square&logo=dotnet&logoColor=ffc430&labelColor=0a0e1a" alt="dotnet"/>
  <img src="https://img.shields.io/badge/CRYPTO-AES--256--GCM-B8FF1E?style=flat-square&labelColor=0a0e1a" alt="crypto"/>
  <img src="https://img.shields.io/badge/KDF-ARGON2id-00E5FF?style=flat-square&labelColor=0a0e1a" alt="kdf"/>
  <img src="https://img.shields.io/badge/HARDWARE-TPM%202.0-3dd5ff?style=flat-square&labelColor=0a0e1a" alt="tpm"/>
  <img src="https://img.shields.io/badge/LOCAL-FIRST-100%25-B8FF1E?style=flat-square&labelColor=0a0e1a" alt="local"/>
  <a href="LICENSE"><img src="https://img.shields.io/badge/LICENSE-MIT-ff3b3b?style=flat-square&labelColor=0a0e1a" alt="license"/></a>
</p>

<pre>
IDENT ......... VAULT-01
CLASS ......... HARDWARE-BACKED PASSWORD MANAGER
STATUS ........ ONLINE / ACTIVE
PLATFORM ...... WINDOWS 10/11 · WPF
CRYPTO ........ AES-256-GCM · ARGON2ID · TPM
LINK .......... /SecureVault
</pre>

---

## // 01 :: SIGNAL

SecureVault is an offline-first WPF application that stores your passwords,
secrets, and files in a local encrypted vault. Optional sync and backup use
user-selected storage and transmit encrypted containers. The app also provides
a password generator, breach and phishing checks, and an audit log.

---

## Features

- **Hardware-backed key wrapping** — TPM-backed wrapping is available when supported;
  fallback behavior depends on the configured provider and Windows environment.
- **AES-256-GCM** per-item encryption with random nonces, all stored inside a
  versioned, tamper-evident vault format (`.svault`).
- **Password generator** — cryptographically secure random passwords *and*
  EFF-style diceware passphrases, generated locally with a live entropy
  estimate.
- **Breach & phishing scan** — the documented HIBP integration uses a k-anonymity
  range protocol. Review the implementation and network tests before relying on
  privacy guarantees.
- **Optional sync & backup** — push an encrypted vault to any folder, drive,
  or cloud-synced directory you choose. No SecureVault account required.
- **Tamper-evident audit log** — integrity chaining is intended to detect changes;
  see the threat model and tests for the documented scope.
- **Clipboard hygiene** — copied secrets are auto-cleared (configurable
  timeout, default 30 s).

## Security model

Read [`docs/security.md`](docs/security.md) for the full design and
[`docs/architecture.md`](docs/architecture.md) for how it fits together.

| Threat | Mitigation |
| --- | --- |
| Lost/stolen device | Intended TPM-backed key wrapping and Windows account protections; verify actual provider behavior. |
| Offline brute force | Argon2id is documented; verify parameters and any rate-limiting implementation in code. |
| Sync storage compromise | Sync is designed to transmit encrypted containers; verify all export and temporary-file paths. |
| Clipboard snooping | Auto-clearing clipboard with configurable timeout. |
| Malware reading process memory | Not fully mitigated; unlocked-process memory is within the stated trust boundary. |

See also our vulnerability disclosure policy in [`SECURITY.md`](SECURITY.md).

## Getting started

> Windows 10/11 64-bit with TPM 2.0 recommended (not required for development).

### From source

```powershell
git clone https://github.com/Nortaq-PlayNexus/SecureVault.git
cd SecureVault
dotnet restore SecureVault.sln
dotnet build SecureVault.sln -c Release
dotnet run --project src/SecureVault.App -c Release
```

### From release binaries

1. Download the latest `SecureVault.exe` from the
   [Releases](https://github.com/Nortaq-PlayNexus/SecureVault/releases) page.
2. Verify the SHA-256 checksum against the published `.sha256` file.
3. Run `SecureVault.exe` — on first launch you'll be asked to create a vault.

> The first time you run a downloaded executable, Windows SmartScreen may
> prompt. If you have not verified the checksum, do not continue.

## Screenshots

The app ships with a minimalist dark theme (see `Theme.xaml`); the previews
below are rendered from that exact palette.

| Unlock | Items |
| --- | --- |
| ![Unlock screen](assets/screenshots/unlock.svg) | ![Items view](assets/screenshots/dashboard.svg) |

| Password generator | Security & health |
| --- | --- |
| ![Password generator](assets/screenshots/generator.svg) | ![Security & health](assets/screenshots/security.svg) |

## Development

- **Prerequisites**:  .NET 10 SDK (LTS), Windows 10/11.
- **Formatting & style**: [`.editorconfig`](.editorconfig) + `dotnet format`.
  Run `dotnet format SecureVault.sln --verify-no-changes` before pushing.
- **Tests**: `dotnet test tests/SecureVault.Tests/SecureVault.Tests.csproj`.
- **CI**: build + format + test on every push (see
  [`.github/workflows/ci.yml`](.github/workflows/ci.yml)). CodeQL runs a
  security scan weekly and on PRs.
- **Docker**: `docker build -t securevault:ci .` verifies build + tests in a
  Windows container (the WPF UI itself cannot run in a container).

### Project layout

```
src/
  SecureVault.Core/        # Pure logic: crypto, storage, vault format, sync, backup
  SecureVault.App/         # WPF application (UI, view models, services)
tests/
  SecureVault.Tests/       # xUnit test suite (unit + integration)
docs/
  security.md              # Threat model, KDF & AEAD choices, format spec
  database.md              # .svault file format specification
  api.md                   # SecureVault.Core API reference
  usage.md                 # End-user guide
assets/
  screenshots/             # UI mockups
  icons/                   # Icons
```

## Documentation

- [Security model & threat model](docs/security.md)
- [Architecture](docs/architecture.md)
- [Database schema & vault format](docs/database.md)
- [Backup & sync](docs/backup-sync.md)
- [API reference](docs/api.md)
- [Usage guide](docs/usage.md)
- [Development guide](docs/development.md)
- [Deployment](docs/deployment.md)

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md). All contributions are welcome.

## License

[MIT](LICENSE). This project is free software.
