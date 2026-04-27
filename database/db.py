import pymysql
import pymysql.cursors
from urllib.parse import urlparse
from config import DB_URL, DB_USERNAME, DB_PASSWORD


def _conn_args(with_db=True):
    parsed = urlparse(DB_URL)
    args = {
        "host":        parsed.hostname or "localhost",
        "port":        parsed.port or 3306,
        "user":        DB_USERNAME,
        "password":    DB_PASSWORD,
        "cursorclass": pymysql.cursors.DictCursor,
        "autocommit":  False,
    }
    if with_db:
        args["database"] = parsed.path.lstrip("/")
    return args


def get_db():
    return pymysql.connect(**_conn_args(with_db=True))


def init_db():
    parsed  = urlparse(DB_URL)
    db_name = parsed.path.lstrip("/")

    conn = pymysql.connect(**_conn_args(with_db=False))
    try:
        with conn.cursor() as cur:
            cur.execute(f"CREATE DATABASE IF NOT EXISTS `{db_name}`")
            cur.execute(f"USE `{db_name}`")

            cur.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id              INT AUTO_INCREMENT PRIMARY KEY,
                    name            VARCHAR(255) NOT NULL,
                    email           VARCHAR(255) UNIQUE NOT NULL,
                    password_hash   VARCHAR(255) NOT NULL,
                    blocked         INT NOT NULL DEFAULT 0,
                    signed_in       INT NOT NULL DEFAULT 0,
                    failed_attempts INT NOT NULL DEFAULT 0,
                    created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
            """)

            # Add new columns to tables created before this migration
            new_columns = [
                ("blocked",          "INT NOT NULL DEFAULT 0"),
                ("signed_in",        "INT NOT NULL DEFAULT 0"),
                ("failed_attempts",  "INT NOT NULL DEFAULT 0"),
            ]
            for col, definition in new_columns:
                try:
                    cur.execute(f"ALTER TABLE users ADD COLUMN {col} {definition}")
                except pymysql.err.OperationalError:
                    pass  # column already exists

        conn.commit()
    finally:
        conn.close()


def seed_db():
    pass
