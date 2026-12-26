import sys
import sqlite3
from contextlib import closing

DB_NAME = "db.sqlite"
def _connect ():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row # Dictionary behaviour
    return conn

def init_db (console):
    try:
        with closing(_connect()) as conn:
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS passwords
                (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source TEXT NOT NULL,
                    username TEXT NOT NULL,
                    password TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS master_config (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    salt BLOB NOT NULL,
                    password_hash BLOB NOT NULL
                )
            """)

            conn.commit()
    except sqlite3.Error as ex:
        console.print(f"[bold red]Error initializing database: {ex}[/bold red]")
        sys.exit(1)

def master_has_row (console):
    try:
        with closing(_connect()) as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT * FROM master_config
            """)
            return cursor.fetchone() is not None
    except sqlite3.Error as ex:
        console.print(f"[bold red]{ex}[/bold red]")
        sys.exit(1)

def save_master (console, salt, pwd_hash):
    try:
        with closing(_connect()) as conn:
            cursor = conn.cursor()
            cursor.execute("INSERT INTO master_config (id, salt, password_hash) VALUES (1, ?, ?)", (salt, pwd_hash))
            conn.commit()
    except sqlite3.Error as ex:
        console.print(f"[bold red]Error initializing vault: {ex}[/bold red]")
        sys.exit(1)