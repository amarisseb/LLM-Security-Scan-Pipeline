"""Outgoing email: sign-up confirmation links.

Two ways to send, chosen at start-up:

- `SmtpMailer`: any email service that offers SMTP (most do). The connection is always
  encrypted with certificate and hostname checks: implicit TLS on port 465, STARTTLS
  otherwise, and a server that cannot do STARTTLS is refused rather than used in clear.
- `OutboxMailer`: writes each message to a folder instead of sending it. Only for a server
  on this computer, so you can test sign-up without an email service.

The SMTP password is passed in once and never logged or echoed in an error.
"""
from __future__ import annotations

import logging
import secrets
import smtplib
import ssl
import time
from email.message import EmailMessage
from email.utils import formataddr, make_msgid
from pathlib import Path

TIMEOUT_SECONDS = 10.0
MAX_OUTBOX_FILES = 500
log = logging.getLogger("arisec.mail")


class MailError(RuntimeError):
    """Sending failed. The message is safe to show: it never includes the password or server reply."""


def _message(sender: str, sender_name: str, to: str, subject: str, text: str) -> EmailMessage:
    message = EmailMessage()
    message["From"] = formataddr((sender_name, sender))
    message["To"] = to
    message["Subject"] = subject
    message["Message-ID"] = make_msgid(domain=sender.rpartition("@")[2] or None)
    message.set_content(text)
    return message


class SmtpMailer:
    kind = "smtp"

    def __init__(self, *, host: str, port: int, username: str | None, password: str | None, sender: str,
                 sender_name: str = "Arisec"):
        if not host or "@" not in sender or not 1 <= port <= 65535:
            raise ValueError("SMTP needs a host, a port and a sender address.")
        self.host, self.port, self.sender, self.sender_name = host, port, sender, sender_name
        self._username, self._password = username, password

    def __repr__(self):  # never show the password, even in a traceback
        return f"SmtpMailer(host={self.host!r}, port={self.port}, sender={self.sender!r})"

    def send(self, to: str, subject: str, text: str) -> None:
        message = _message(self.sender, self.sender_name, to, subject, text)
        context = ssl.create_default_context()
        stage = "connect"
        try:
            if self.port == 465:
                server = smtplib.SMTP_SSL(self.host, self.port, timeout=TIMEOUT_SECONDS, context=context)
            else:
                server = smtplib.SMTP(self.host, self.port, timeout=TIMEOUT_SECONDS)
            with server:
                if self.port != 465:
                    server.ehlo()
                    if not server.has_extn("starttls"):
                        raise MailError("The email server does not offer an encrypted connection.")
                    stage = "encrypt"
                    server.starttls(context=context)
                    server.ehlo()
                if self._username:
                    stage = "login"
                    server.login(self._username, self._password or "")
                stage = "send"
                server.send_message(message)
        except MailError:
            raise
        except (OSError, smtplib.SMTPException) as exc:
            # For the operator: the error type, the stage and the server's numeric code only. Never the
            # password, the recipient or the server's reply text, which can echo what was sent.
            log.warning("Email could not be sent: %s at %s (SMTP code %s)", type(exc).__name__, stage,
                        getattr(exc, "smtp_code", "none"))
            raise MailError("The confirmation email could not be sent.") from None


class OutboxMailer:
    """Saves messages as .eml files. For a server on this computer only."""
    kind = "outbox"

    def __init__(self, folder: Path, sender: str = "arisec@localhost", sender_name: str = "Arisec"):
        self.folder, self.sender, self.sender_name = Path(folder), sender, sender_name

    def send(self, to: str, subject: str, text: str) -> None:
        self.folder.mkdir(parents=True, exist_ok=True)
        if sum(1 for _ in self.folder.glob("*.eml")) >= MAX_OUTBOX_FILES:
            raise MailError("The local outbox is full. Empty it and try again.")
        name = time.strftime("%Y%m%d-%H%M%S") + f"-{time.time_ns() % 10**9:09d}-" + secrets.token_hex(4) + ".eml"
        (self.folder / name).write_bytes(bytes(_message(self.sender, self.sender_name, to, subject, text)))


def _signature(link: str) -> str:
    """Sign as Arisec. Who runs it (the operator's legal identity) is in the privacy notice, linked here."""
    base = link.split("/signin", 1)[0]
    return f"Arisec\nWho runs Arisec and how your data is handled: {base}/privacy"


def confirmation_email(link: str, operator: str | None, contact: str | None) -> tuple[str, str]:
    signature = _signature(link)
    text = (
        "Hello,\n\n"
        "An Arisec account was just created with this email address. To confirm it is yours and\n"
        "unlock scanning your own AI, open this link within 24 hours:\n\n"
        f"{link}\n\n"
        "If you did not create this account, you can ignore this email. Without confirmation the\n"
        "account can only try the demo."
        + (f" To have it deleted, email {contact}." if contact else "") + "\n\n"
        f"{signature}\n"
    )
    return "Confirm your email for Arisec", text


def code_email(code: str, base: str, contact: str | None) -> tuple[str, str]:
    text = (
        "Hello,\n\n"
        "Someone is signing in to your Arisec account from a new browser with the right password.\n"
        "If it's you, enter this code. It works for 10 minutes:\n\n"
        f"    {code}\n\n"
        "Never share this code. Arisec will never ask you for it by phone, chat or email.\n\n"
        "If it isn't you, someone knows your password. Choose a new one now with \"Forgot your\n"
        f"password?\" at {base}/signin, and change it anywhere else you use it."
        + (f" Need help? Email {contact}." if contact else "") + "\n\n"
        f"{_signature(base)}\n"
    )
    return "Your Arisec sign-in code", text


def password_changed_email(base: str, contact: str | None) -> tuple[str, str]:
    text = (
        "Hello,\n\n"
        "The password for your Arisec account was just changed, and every other browser was signed out.\n\n"
        "If this was you, there's nothing to do. If it wasn't, someone may be able to read your email:\n"
        f"secure your email account first, then reset your Arisec password at {base}/signin."
        + (f" Need help? Email {contact}." if contact else "") + "\n\n"
        f"{_signature(base)}\n"
    )
    return "Your Arisec password was changed", text


def reset_email(link: str, operator: str | None, contact: str | None) -> tuple[str, str]:
    signature = _signature(link)
    text = (
        "Hello,\n\n"
        "Someone asked to reset the password for the Arisec account that uses this email address.\n"
        "To choose a new password, open this link within 1 hour:\n\n"
        f"{link}\n\n"
        "Setting a new password signs you out everywhere else. If you did not ask for this, ignore\n"
        "this email: your password has not changed."
        + (f" If it keeps happening, tell us at {contact}." if contact else "") + "\n\n"
        f"{signature}\n"
    )
    return "Reset your Arisec password", text
