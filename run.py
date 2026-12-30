#!/usr/bin/env python3
"""Single-command launcher for CyberGuard Multi-Agent AI."""

from __future__ import annotations

import uvicorn

from app.config import get_settings


def main() -> None:
    settings = get_settings()
    settings.ensure_data_dirs()
    banner = (
        "\n"
        "==========================================================\n"
        f"  {settings.APP_NAME} v{settings.VERSION}\n"
        "  Mode:     Strictly Defensive | Local-First (TIER_0_OFFLINE)\n"
        f"  Provider: {settings.LLM_PROVIDER}\n"
        f"  Web UI:   http://{settings.HOST}:{settings.PORT}\n"
        f"  API Docs: http://{settings.HOST}:{settings.PORT}/docs\n"
        f"  Data Dir: {settings.DATA_DIR}\n"
        "==========================================================\n"
    )
    print(banner, flush=True)
    uvicorn.run(
        "app.main:app",
        host=settings.HOST,
        port=settings.PORT,
        log_level="info",
    )


if __name__ == "__main__":
    main()
