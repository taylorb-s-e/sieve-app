# PyInstaller spec for Sieve. Build from the repo root:
#   pyinstaller build/sieve.spec --noconfirm
# macOS -> dist/Sieve.app    Windows -> dist/Sieve.exe (single file)
import sys
from pathlib import Path

ROOT = Path(SPECPATH).parent
HERE = Path(SPECPATH)
MAC = sys.platform == "darwin"

a = Analysis(
    [str(HERE / "launch.py")],
    pathex=[str(ROOT)],
    datas=[(str(ROOT / "app" / "ui"), "app/ui")],
    hiddenimports=["backend", "backend.apache_parser"],
    excludes=["tkinter"],
    noarchive=False,
)
pyz = PYZ(a.pure)

if MAC:
    exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="Sieve",
              console=False, icon=str(HERE / "icon.icns"))
    coll = COLLECT(exe, a.binaries, a.datas, name="Sieve")
    app = BUNDLE(
        coll, name="Sieve.app", icon=str(HERE / "icon.icns"),
        bundle_identifier="edu.uah.sieve",
        info_plist={
            "NSHighResolutionCapable": True,
            "CFBundleShortVersionString": "1.0.0",
            "CFBundleVersion": "1.0.0",
            "NSRequiresAquaSystemAppearance": False,
        },
    )
else:
    exe = EXE(pyz, a.scripts, a.binaries, a.datas, [], name="Sieve",
              console=False, icon=str(HERE / "icon.ico"), upx=False)
