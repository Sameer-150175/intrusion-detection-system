import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DATABASE_PATH = Path(os.environ.get("IDS_DATABASE_PATH", DATA_DIR / "ids.sqlite"))
SECRET_KEY = os.environ.get("IDS_SECRET_KEY", "replace-this-secret")
ADMIN_EMAIL = os.environ.get("IDS_ADMIN_EMAIL", "admin@example.com")
ADMIN_PASSWORD = os.environ.get("IDS_ADMIN_PASSWORD", "ChangeMe123!")
