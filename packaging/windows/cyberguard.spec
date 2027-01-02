# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec file for CyberGuard Multi-Agent AI (Windows one-dir build)."""

from pathlib import Path

from PyInstaller.utils.hooks import collect_submodules

REPO_ROOT = Path(SPECPATH).resolve().parent.parent

datas = [
    (str(REPO_ROOT / "app" / "static"), "app/static"),
    (str(REPO_ROOT / "app" / "data"), "app/data"),
    (str(REPO_ROOT / "prompts"), "prompts"),
]

hiddenimports = sorted(
    set(
        [
            "fastapi",
            "pydantic",
            "starlette",
            "anyio",
            "h11",
            "multipart",
        ]
        + collect_submodules("app")
        + collect_submodules("uvicorn")
        + collect_submodules("dns")
        + collect_submodules("cryptography")
    )
)

a = Analysis(
    [str(REPO_ROOT / "packaging" / "windows" / "launcher.py")],
    pathex=[str(REPO_ROOT)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="CyberGuard",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="CyberGuard",
)
