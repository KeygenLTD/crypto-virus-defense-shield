# Crypto Virus Defense Shield (CVDS)

![Build](https://github.com/KeygenLTD/crypto-virus-defense-shield/actions/workflows/build.yml/badge.svg)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)
![Python](https://img.shields.io/badge/Python-3.11+-blue.svg)
![Platform](https://img.shields.io/badge/Platform-Windows-lightgrey.svg)
![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)

**A Windows research project for detecting ransomware-like file activity.** CVDS uses decoy files to flag suspicious changes. Evaluate it in a disposable virtual machine with synthetic data.

[Detection limits](#detection-limits) · [Contribute](#contributing) · [Share on X](https://twitter.com/intent/tweet?text=CVDS&url=https%3A%2F%2Fgithub.com%2FKeygenLTD%2Fcrypto-virus-defense-shield) · [LinkedIn](https://www.linkedin.com/sharing/share-offsite/?url=https%3A%2F%2Fgithub.com%2FKeygenLTD%2Fcrypto-virus-defense-shield)

### Detection limits

Legitimate software can modify decoys, and malicious software can miss them. An alert warrants investigation. Detection, containment and file recovery are never guaranteed. Keep antivirus protection enabled and maintain independent backups.

### Windows builds

Check [GitHub Releases](https://github.com/KeygenLTD/crypto-virus-defense-shield/releases) for available builds and version-specific notes.

### For developers

> Use an isolated VM without shared folders or personal files.

```bash
git clone https://github.com/KeygenLTD/crypto-virus-defense-shield.git
cd crypto-virus-defense-shield
pip install -r requirements.txt

# Terminal 1 — Start shield
python src/interceptor/detector.py

# Terminal 2 — Run safe simulator (encrypts only dummy test files)
python src/simulator/fake_ransomware.py
# -> Terminal 1: [SHIELD] Ransomware behavior detected!

# Restore dummy files
python src/simulator/restore.py
```

### Project Structure

```
crypto-virus-defense-shield/
├── src/interceptor/detector.py  # Honeypot + behavioral monitor
├── src/simulator/               # Safe ransomware simulator + restore
├── rules/yara/                  # Community YARA signatures (PRs welcome)
├── .github/workflows/build.yml  # Auto-builds Windows EXE
└── requirements.txt
```

### Contributing

New ransomware family? Add `rules/yara/<family>.yar` and open a PR. See `rules/yara/README.md` for rule format. All defensive contributions welcome — no live malware samples in repo.

### Disclaimer

For **defensive & educational** use only. Run only on isolated test folders or VMs. Does not guarantee decryption of AES-256/RSA-2048 — it attempts to *intercept* keys while in memory. Never disable your AV. Authors are not responsible for misuse.

### License

MIT © 2026 CVDS Contributors

---

Use **Star** to save this repository on GitHub. Explore [Linux Kernel Security Updater](https://github.com/KeygenLTD/linux-kernel-security-updater) or browse [Keygen LTD projects](https://github.com/KeygenLTD).
