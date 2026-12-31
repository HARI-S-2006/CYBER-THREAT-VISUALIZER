"""API module (lazy exports to avoid eager import warnings)."""

__all__ = [
    "app",
    "ws_manager",
]


def __getattr__(name: str):
    if name == "app":
        from backend.api.main import app
        return app
    if name == "ws_manager":
        from backend.api.websocket import ws_manager
        return ws_manager
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")