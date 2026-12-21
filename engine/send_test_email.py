#!/usr/bin/env python3
"""Sends a single test email to confirm the system is working."""

import argparse
import sys
from pathlib import Path

# Add project root to the Python path to allow sibling imports
if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from engine import smtp_submission
from engine.branding import display_brand
from engine.common import ROOT, build_message, db_connect, load_env


def send_test_email(recipient_email: str):
    """Constructs and sends a single test email using the centralized build_message."""
    display_brand()
    print(f"\n[TEST] Attempting to send a test email to {recipient_email}...")
    conn = None
    try:
        env = load_env(ROOT / "config.env")
        conn = db_connect(env)  # Needed for token generation in build_message

        # The test email content.
        # We'll create a simple HTML body and the text body will be derived from it.
        subject = env.get("TEST_SUBJECT_LINE", "PostLine OS Test: Your System is Live!")
        html_body = (
            "<h1>Congratulations!</h1>"
            '<p>This email was sent by your newly configured <b>PostLine OS</b> instance. '
            "The entire stack, from DKIM key generation to DNS provisioning and sending, has been successfully automated.</p>"
            "<p>You can now start your campaigns by running: <code>bash run.sh</code></p>"
            "<p><i>(This is a test message.)</i></p>"
        )

        # build_message expects a dictionary similar to a CSV row
        recipient_data = {
            "email": recipient_email,
            "first_name": "Valued User",  # Generic fallback
        }

        # Use the centralized function to construct the email
        msg, return_path, message_id = build_message(env, recipient_data, html_body, conn)

        print(f"[INFO] Sending message {message_id} via localhost...")

        smtp_submission.submit_local(
            msg,
            host=env.get("SMTP_HOST", "127.0.0.1"),
            port=int(env.get("SMTP_PORT", 25)),
            sender=return_path,
            recipient=recipient_email,
        )

        print(f"[SUCCESS] Test email successfully sent to {recipient_email}.")
        print(
            "          Please check your inbox (and spam folder, just in case). "
            "GMail may take a few minutes to deliver."
        )

    except FileNotFoundError:
        print(
            "[ERROR] config.env not found. Please copy config.example.env to config.env and fill it out.",
            file=sys.stderr,
        )
        sys.exit(1)
    except Exception as e:
        print(
            f"[ERROR] An unexpected error occurred during the test send: {e}",
            file=sys.stderr,
        )
        sys.exit(1)
    finally:
        if conn:
            conn.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Send a test email.")
    parser.add_argument(
        "-r",
        "--recipient",
        required=True,
        help="The email address to send the test message to.",
    )
    args = parser.parse_args()
    send_test_email(args.recipient)