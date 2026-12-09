"""Backend bridge for external TUI clients."""

from stryx.interface.tui.backend.controller import TuiController
from stryx.interface.tui.backend.server import TuiBackendServer


__all__ = ["TuiBackendServer", "TuiController"]
