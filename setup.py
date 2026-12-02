"""Build hook: bundle the backend and the prebuilt SPA into the wheel.

All project metadata lives in ``pyproject.toml``. This file exists only to add a
build step so the installed ``enumgrid`` wheel is a self-contained web cockpit
that needs neither Node.js nor a source checkout at runtime.

The single source of truth stays the repo layout. At build time the backend
modules and the production UI build are copied into the ``enumgrid_app``
package:

    backend/*.py        ->  enumgrid_app/server/
    frontend/dist/**    ->  enumgrid_app/web/

Nothing in ``backend/`` or ``frontend/`` is modified; the copies live only in
the build output, so the test suite and the repo keep their existing layout.
"""

from __future__ import annotations

import os
import shutil

from setuptools import setup
from setuptools.command.build_py import build_py as _build_py

HERE = os.path.dirname(os.path.abspath(__file__))


def _copy_backend(dst: str) -> int:
    """Copy the top-level backend modules (not tests, not operator data)."""
    src = os.path.join(HERE, "backend")
    os.makedirs(dst, exist_ok=True)
    count = 0
    for name in sorted(os.listdir(src)):
        if name.endswith(".py") and name != "__init__.py":
            shutil.copy2(os.path.join(src, name), os.path.join(dst, name))
            count += 1
    return count


def _copy_web(dst: str) -> bool:
    """Copy the built SPA (index.html + hashed assets) if it has been built."""
    src = os.path.join(HERE, "frontend", "dist")
    if not os.path.isdir(src) or not os.path.isfile(os.path.join(src, "index.html")):
        return False
    if os.path.isdir(dst):
        shutil.rmtree(dst)
    shutil.copytree(src, dst)
    return True


class build_py(_build_py):
    """Run the normal build, then inject the bundled server and UI assets."""

    def run(self) -> None:
        super().run()
        pkg_root = os.path.join(self.build_lib, "enumgrid_app")
        os.makedirs(pkg_root, exist_ok=True)
        modules = _copy_backend(os.path.join(pkg_root, "server"))
        has_ui = _copy_web(os.path.join(pkg_root, "web"))
        self.announce(
            f"enumgrid: bundled {modules} backend modules; "
            f"UI bundle {'included' if has_ui else 'MISSING (run: npm --prefix frontend run build)'}",
            level=2,
        )


setup(cmdclass={"build_py": build_py})
