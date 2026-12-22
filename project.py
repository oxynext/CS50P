from rich.console import Console,Group
from rich.panel import Panel
from rich.text import Text
from rich.align import Align
import sqlite3

# Database
class DB:
    def __init__(self, name="db.sqlite"):
        self.db_name = name
        self._init_db()

    def _connect (self):
        conn = sqlite3.connect(self.db_name)
        conn.row_factory = sqlite3.Row # Dictionary behaviour
        return conn

    def _init_db (self):
        try:
            with self._connect() as conn:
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
            Console.print(f"[bold red]Error initializing database: {ex}[/bold red]")


# Menu
def main_menu (console):
    console.print(
        Panel.fit(
            Group(
                "[bold blue]Encrypted Password Vault & Security Auditor[/bold blue]\n",
                Align.center(Text.from_markup("[bold yellow]Amir & Mmd[/bold yellow]\n")),
                Align.center(Text.from_markup("[dim]CS50P Final Project[/dim]"))
            ),
            border_style="blue"
        )
    )

def main():
    db = DB()
    console = Console()
    main_menu(console)

if __name__ == "__main__":
    main()
