import sys
import hmac
import msvcrt
from rich.console import Console,Group
from rich.panel import Panel
from rich.text import Text
from rich.align import Align
from rich.prompt import Confirm
from DB import (
    init_db,
    master_has_row,
    save_master,
    get_master
)

from functions import (
    password_strength,
    generate_salt,
    hash_master_password,
    derive_key
)

console = Console()

def shared_header ():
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

def prompt_password(prompt_text):
    prompt = f"[Tab=show/hide] {prompt_text}"
    chars: list[str] = []
    show = False

    sys.stdout.write(prompt) # print() but in the current line
    sys.stdout.flush()

    while True:
        ch = msvcrt.getwch()

        if ch in ("\x00", "\xe0"):  # Ignore arrow and function keys
            msvcrt.getwch()
            continue

        if ch == "\r":  # Enter
            print()
            return "".join(chars)

        if ch == "\x03":  # Ctrl+C
            print()
            raise KeyboardInterrupt

        if ch == "\t":  # Tab toggles show/hide
            show = not show
            text = "".join(chars) if show else "*" * len(chars)
            sys.stdout.write(f"\r{prompt}{text}")
        elif ch == "\x08":  # Backspace
            if chars:
                chars.pop()
                sys.stdout.write("\b \b") # replaces popped char with space and then removes it
        else:
            chars.append(ch)
            sys.stdout.write(ch if show else "*")

        sys.stdout.flush() # prevent buffer delay

def login ():
    try:
        if not master_has_row(console):
            console.print(
                Panel.fit(
                    "[bold cyan]Welcome! Let's set up your Encrypted Password Vault.[/bold cyan]\n"
                    "Choose a strong Master Password. You will need it every time you unlock the vault.",
                    title="First-Time Setup",
                )
            )

            while True:
                master = prompt_password("Create Master Password: ")
                confirm = prompt_password("Confirm Master Password: ")
                if not master:
                    console.print("[bold red]Master password cannot be empty.[/bold red]")
                    continue
                elif master != confirm:
                    console.print("[bold red]Passwords dont match.Try again.[/bold red]")
                    continue

                strength = password_strength(master)
                color = "bold " + "green" if strength["score"] >= 65 else "orange" if strength["score"] >= 40 else "red"

                console.print(f"[{color}]Your Password Is {strength["label"]} (Score: {strength["score"]}/100)[/{color}]")

                for msg in strength["feedback"]:
                    console.print(f"[blue]- {msg}[/blue]")

                if strength["score"] < 40 and not Confirm.ask(
                    "Use it anyway?", default=False
                ):
                    continue

                salt = generate_salt()
                master_hash = hash_master_password(master, salt)
                save_master(console,salt, master_hash)
                console.print("[green]Vault created successfully![/green]\n")
                return derive_key(master, salt)
        else:
            master_config = get_master(console)
            if master_config is None:
                console.print("[bold red]Master configuration not found.[/bold red]")
                sys.exit(1)

            max_attempts = 3
            for attempt in range(1, max_attempts + 1):
                master = prompt_password("Enter Master Password: ")
                if not master:
                    console.print("[bold red]Master password cannot be empty.[/bold red]")
                else:
                    candidate_hash = hash_master_password(master, master_config.salt)
                    if hmac.compare_digest(candidate_hash, master_config.password_hash):
                        console.print("[green]Vault unlocked successfully![/green]\n")
                        return derive_key(master, master_config.salt)

                remaining = max_attempts - attempt
                if remaining > 0:
                    console.print(f"[bold red]Incorrect password. {remaining} attempt(s) remaining.[/bold red]")

            console.print("[bold red]Too many failed attempts. Access denied.[/bold red]")
            sys.exit(1)

    except KeyboardInterrupt:
        console.print("[yellow]Exited.[/yellow]")
        sys.exit(1)

def main():
    try:
        init_db(console)
        shared_header()
        key = login()
        # main_menu()
    except KeyboardInterrupt:
        console.print("[yellow]Exited.[/yellow]")
        sys.exit(1)

if __name__ == "__main__":
    main()
