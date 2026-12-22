from app.storage.sqlite_store import LocalStoreError, SQLiteStore

LocalStore = SQLiteStore

__all__ = ["LocalStore", "LocalStoreError", "SQLiteStore"]
