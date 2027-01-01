"""Application entry point for running the Smart Inventory & Sales Dashboard."""

from __future__ import annotations

from app import create_app

app = create_app()

if __name__ == "__main__":
    app.run(
        host=str(app.config.get("HOST", "127.0.0.1")),
        port=int(app.config.get("PORT", 5000)),
        debug=bool(app.config.get("DEBUG", False)),
    )
