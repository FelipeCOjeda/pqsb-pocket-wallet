# PQSB Pocket Wallet

> ⚠️ **AVISO IMPORTANTE — ISENÇÃO DE RESPONSABILIDADE**
>
> Este projeto é **experimental, não auditado e fornecido sem garantias**.
> Não use para guardar valores significativos. A perda de chaves, passphrase ou
> backups pode tornar os fundos **permanentemente inacessíveis**.
>
> Leia o termo completo em [DISCLAIMER.md](DISCLAIMER.md).

Experimental Android Bitcoin wallet focused on PQSB lockers, self-custody,
deterministic recovery, and offline signing.

This repository is the PQSB-focused fork of the Confidential Wallet codebase.
It keeps only the Bitcoin/PQSB core and removes Lightning, DePix, Silent
Payments, Signy and other unrelated features.

## Status

Experimental. Do not store meaningful funds in a PQSB locker yet.

## Current scope

- BIP39 seed and optional passphrase.
- Encrypted seed storage in Android Keystore.
- PQSB-segwit P2WSH vault generation (80-bit prototype).
- Address, QR code, balance and UTXO lookup via Esplora.
- Offline transaction request export as QR, JSON or AI package.
- Self-hosted PQSB Signer integration.
- App lock with password and optional biometrics.

## Build

```bash
./gradlew --no-daemon testDebugUnitTest
./gradlew --no-daemon assembleDebug
```

The debug APK is generated at:

```text
build/outputs/apk/debug/Carteira-debug.apk
```

## Security warnings

- The PQSB locker is one-time and experimental.
- The locker does not derive from the BIP39 seed. Keep an explicit encrypted
  backup of `lock.json`.
- `lock.json` contains spending secrets.
- Always use HTTPS when connecting to a PQSB Signer you control.
- This repository is not an audit or proof of quantum resistance.

## Related projects

- [pqsb-offline-signer](https://github.com/FelipeCOjeda/pqsb-offline-signer)
- [pqsb-signer](https://github.com/FelipeCOjeda/pqsb-signer)
- [pqsb-signer-page](https://github.com/FelipeCOjeda/pqsb-signer-page)
