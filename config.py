import os
from dotenv import load_dotenv

load_dotenv()

DB_URL      = os.getenv("DB_URL", "sqlite:///spendly.db")
DB_USERNAME = os.getenv("DB_USERNAME", "")
DB_PASSWORD = os.getenv("DB_PASSWORD", "")
SECRET_KEY  = os.getenv("SECRET_KEY", "dev-only-change-in-prod")
