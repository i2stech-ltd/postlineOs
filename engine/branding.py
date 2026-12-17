# engine/branding.py

ASCII_ART = r"""
 ____  _____ _   _ ____  ____   _____        _______ ____  
/ ___|| ____| \ | |  _ \|  _ \ / _ \ \      / / ____|  _ \ 
\___ \|  _| |  \| | | | | |_) | | | \ \ /\ / /|  _| | |_) |
 ___) | |___| |\  | |_| |  __/| |_| |\ V  V / | |___|  _ < 
|____/|_____|_| \_|____/|_|    \___/  \_/\_/  |_____|_| \_\
"""

TAGLINE = "The Adaptive Deliverability Engine: The Unfair Advantage for Your Inbox"
CREDITS = "A project by @i2stech-ltd & @C0sm0s"


def _safe_print(text: str = "") -> None:
    try:
        print(text)
    except UnicodeEncodeError:
        encoding = getattr(getattr(__import__("sys"), "stdout", None), "encoding", None) or "utf-8"
        data = (text + "\n").encode(encoding, errors="replace")
        try:
            __import__("sys").stdout.buffer.write(data)
        except Exception:
            print(text.encode("ascii", errors="replace").decode("ascii"))


def display_brand():
    """Prints the full brand block to the console."""
    _safe_print(ASCII_ART)
    _safe_print(f"\n{TAGLINE}")
    _safe_print(f"{CREDITS}\n")


if __name__ == "__main__":
    display_brand()
