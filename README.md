# gnosis-safe

Gnosis Safe Private Key Extractor is an open-source toolkit for gnosis safe private key. It supports
offline recovery, BIP39 format validation and batch scanning of wallet backups and keys. The tool
works from local wallet backups and keys, validates BIP39 wordlists and checksums, and reports
matches without sending data off the machine.

## Download

[Latest release](../../releases/latest)

Compatibility: Windows, macOS and Linux.

Download the archive for your platform from the latest release, extract it, and run `gnosis-safe --help` to confirm
the executable starts on your system.

| Windows | Linux | macOS |
| --- | --- | --- |
| <img src="assets/gnosis-safe-windows-bd2b6b.webp" width="230" alt="gnosis-safe Windows"> | <img src="assets/gnosis-safe-linux-13dfe4.png" width="220" alt="gnosis-safe Linux"> | <img src="assets/gnosis-safe-macos-e1b765.jpg" width="260" alt="gnosis-safe macOS"> |

## Result

![gnosis-safe verification output](assets/gnosis-safe-view1-e6b430.jpg)

Run `gnosis-safe run --config config.yaml` to produce the status summary shown above. Results are written locally and can be reviewed
before any follow-up work.

This release is provided as-is for local evaluation. Review inputs and outputs before using the tool
in production workflows.
