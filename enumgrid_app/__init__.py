"""enumgrid_app: packaged runtime assets for the EnumGrid web cockpit.

At build time (see ``setup.py``) the FastAPI backend modules are copied into
``enumgrid_app/server/`` and the production SPA build (``frontend/dist``) into
``enumgrid_app/web/``. This lets a pip / pipx install ship the complete web
cockpit with no Node.js and no source checkout required at runtime.

In a plain source checkout (an editable install, or running straight from the
repo) those bundled directories are absent, so the locators below fall back to
the repo layout (``backend/`` and ``frontend/dist/``). Either way the launcher
gets a working server directory and SPA directory, or ``None`` so it can report
a clear error.
"""

from __future__ import annotations

import os

__all__ = ["server_dir", "web_dir"]

_HERE = os.path.dirname(os.path.abspath(__file__))


def _first_existing(*candidates: str | None) -> str | None:
    for candidate in candidates:
        if candidate and os.path.isdir(candidate):
            return candidate
    return None


def _repo_root() -> str:
    # In a source checkout this package sits at the repository root, so its
    # parent is the repo. In a wheel install the parent is site-packages and the
    # fallback candidates below simply will not exist, which is correct.
    return os.path.dirname(_HERE)


def server_dir() -> str | None:
    """Return the directory holding the backend modules (``app.py`` etc.)."""
    return _first_existing(
        os.path.join(_HERE, "server"),           # bundled into the wheel
        os.path.join(_repo_root(), "backend"),   # source checkout / editable
    )


def web_dir() -> str | None:
    """Return the directory holding the built SPA (``index.html`` + assets)."""
    return _first_existing(
        os.path.join(_HERE, "web"),                      # bundled into the wheel
        os.path.join(_repo_root(), "frontend", "dist"),  # source checkout
    )
