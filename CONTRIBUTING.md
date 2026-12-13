# Building RedLoop Browser from Source (Developers Only)

> End users should **not** run these commands — download the ready-to-run `.dmg` or `.exe` installer from [GitHub Releases](https://github.com/DHANANJAY-2006/RedLoop/releases).

## Prerequisites
- **Node.js 20+**
- **Python 3.12+**

## macOS / Linux Setup
```bash
python3.12 -m venv .venv
.venv/bin/pip install -r backend/requirements.txt

cd frontend && npm install && npm run build && cd ..
cd electron && npm install && npm start
```

## Windows Setup (PowerShell)
```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt

cd frontend
npm install
npm run build
cd ..\electron
npm install
npm start
```

## Automated Release Packaging
Standalone installers (`RedLoop-*-mac-arm64.dmg` and `RedLoop-Setup-*-win-x64.exe` with PyInstaller-bundled engine) are built via [`.github/workflows/release.yml`](.github/workflows/release.yml).
