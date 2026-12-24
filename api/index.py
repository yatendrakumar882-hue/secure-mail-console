import html
import hmac
import os
import re
import secrets
import smtplib
import ssl
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid
from functools import wraps
from urllib.parse import urlparse

from dotenv import load_dotenv
from flask import (
    Flask,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

load_dotenv()

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "templates"),
    static_folder=os.path.join(BASE_DIR, "static"),
)

_configured_secret = (
    os.environ.get("SESSION_SECRET", "").strip()
    or os.environ.get("SECRET_KEY", "").strip()
)
app.config["SECRET_KEY"] = _configured_secret or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = bool(
    os.environ.get("VERCEL") or os.environ.get("HTTPS", "").lower() == "true"
)
app.config["MAX_CONTENT_LENGTH"] = 512 * 1024

EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
SPLIT_REGEX = re.compile(r"[\s,;]+")
TAG_STRIP_REGEX = re.compile(r"<[^>]+>")
APP_TITLE = os.environ.get("APP_TITLE", "Secure Mail Console").strip() or "Secure Mail Console"

DAILY_LIMIT = 25
_daily_state = {"day": "", "count": 0}


def _today_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def get_remaining_quota() -> int:
    today = _today_utc()
    if _daily_state["day"] != today:
        _daily_state["day"] = today
        _daily_state["count"] = 0
    return max(0, DAILY_LIMIT - _daily_state["count"])


def record_sent(count: int) -> None:
    today = _today_utc()
    if _daily_state["day"] != today:
        _daily_state["day"] = today
        _daily_state["count"] = 0
    _daily_state["count"] += count


def clean_header(value: str) -> str:
    return (value or "").replace("\r", "").replace("\n", "").strip()


def is_valid_email(address: str) -> bool:
    return bool(address and len(address) <= 254 and EMAIL_REGEX.match(address))


def parse_recipients(raw: str) -> tuple[list[str], list[str]]:
    seen: set[str] = set()
    valid: list[str] = []
    invalid: list[str] = []
    for token in SPLIT_REGEX.split((raw or "").strip()):
        addr = clean_header(token)
        if not addr:
            continue
        key = addr.lower()
        if key in seen:
            continue
        seen.add(key)
        if is_valid_email(addr):
            valid.append(addr)
        else:
            invalid.append(addr)
    return valid, invalid


def get_gmail_config() -> tuple[str, int, str, str]:
    host = os.environ.get("SMTP_HOST", "smtp.gmail.com").strip() or "smtp.gmail.com"
    try:
        port = int(os.environ.get("SMTP_PORT", "465").strip() or "465")
    except ValueError:
        port = 465
    user = clean_header(
        os.environ.get("GMAIL_USER", "")
        or os.environ.get("SMTP_USER", "")
        or os.environ.get("SENDER_EMAIL", "")
    )
    raw_password = (
        os.environ.get("GMAIL_APP_PASSWORD", "")
        or os.environ.get("SMTP_PASSWORD", "")
    )
    password = raw_password.replace(" ", "").strip()
    return host, port, user, password


def get_missing_env_vars() -> list[str]:
    missing: list[str] = []
    if not _configured_secret:
        missing.append("SESSION_SECRET")
    if not os.environ.get("LOGIN_PASSWORD", "").strip():
        missing.append("LOGIN_PASSWORD")
    _, _, user, password = get_gmail_config()
    if not is_valid_email(user):
        missing.append("GMAIL_USER")
    if not password:
        missing.append("GMAIL_APP_PASSWORD")
    return missing


def get_csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def verify_csrf() -> bool:
    expected = session.get("csrf_token", "")
    submitted = request.form.get("csrf_token", "")
    return bool(expected and submitted and hmac.compare_digest(expected, submitted))


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("authenticated"):
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def plain_to_clean_html(text: str, subject: str, sender_name: str) -> str:
    safe_subject = html.escape(subject)
    safe_sender = html.escape(sender_name)
    paragraphs = [p.strip() for p in text.replace("\r\n", "\n").split("\n\n") if p.strip()]
    body_html = "".join(
        f'<p style="margin:0 0 14px 0;line-height:1.6;color:#1f2937;">'
        f'{html.escape(p).replace(chr(10), "<br>")}</p>'
        for p in paragraphs
    ) or f'<p style="margin:0;line-height:1.6;color:#1f2937;">{html.escape(text)}</p>'

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>{safe_subject}</title>
</head>
<body style="margin:0;padding:24px 16px;background-color:#f8fafc;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="max-width:600px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:8px;">
    <tr>
      <td style="padding:28px 28px 20px 28px;font-size:15px;">{body_html}</td>
    </tr>
    <tr>
      <td style="padding:14px 28px 22px 28px;border-top:1px solid #f1f5f9;font-size:12px;color:#64748b;">Sent by {safe_sender}</td>
    </tr>
  </table>
</body>
</html>"""


def html_to_plain_fallback(raw_html: str) -> str:
    with_breaks = re.sub(r"(?i)<br\s*/?>|</p>|</div>|</li>|</h[1-6]>", "\n", raw_html)
    stripped = TAG_STRIP_REGEX.sub("", with_breaks)
    lines = [line.strip() for line in html.unescape(stripped).splitlines()]
    return "\n".join(line for line in lines if line).strip()


def normalize_unsubscribe_header(value: str) -> str:
    val = clean_header(value)
    if not val:
        return ""
    if val.startswith("<") and val.endswith(">"):
        return val
    if val.startswith("mailto:") or urlparse(val).scheme in {"http", "https"}:
        return f"<{val}>"
    if is_valid_email(val):
        return f"<mailto:{val}?subject=Unsubscribe>"
    return ""


def build_message(
    to_email: str,
    subject: str,
    text_body: str,
    html_body: str,
    sender_name: str,
    sender_email: str,
    reply_to: str,
    unsubscribe: str,
) -> EmailMessage:
    sender_domain = sender_email.split("@")[-1] if "@" in sender_email else "gmail.com"
    msg = EmailMessage()
    msg["From"] = formataddr((sender_name, sender_email))
    msg["To"] = to_email
    msg["Subject"] = subject
    msg["Date"] = formatdate(localtime=False)
    msg["Message-ID"] = make_msgid(domain=sender_domain)
    msg["MIME-Version"] = "1.0"
    msg["Auto-Submitted"] = "no"
    if reply_to:
        msg["Reply-To"] = reply_to
    unsub_header = normalize_unsubscribe_header(unsubscribe)
    if unsub_header:
        msg["List-Unsubscribe"] = unsub_header
    msg.set_content(text_body, subtype="plain", charset="utf-8")
    msg.add_alternative(html_body, subtype="html", charset="utf-8")
    return msg


def send_batch_gmail(
    recipients: list[str],
    subject: str,
    text_body: str,
    html_body: str,
    reply_to: str,
    unsubscribe: str,
) -> tuple[int, list[str], str]:
    host, port, user, password = get_gmail_config()
    sender_name = clean_header(os.environ.get("SENDER_NAME", APP_TITLE)) or APP_TITLE

    if not is_valid_email(user) or not password:
        return 0, recipients, "Set GMAIL_USER and GMAIL_APP_PASSWORD in Vercel Environment Variables."

    use_ssl = port == 465 or os.environ.get("SMTP_USE_SSL", "").strip().lower() == "true"
    context = ssl.create_default_context()
    sent_count = 0
    failed: list[str] = []
    last_error = ""

    try:
        smtp_cls = smtplib.SMTP_SSL if use_ssl else smtplib.SMTP
        kwargs = {"timeout": 15, "context": context} if use_ssl else {"timeout": 15}
        with smtp_cls(host, port, **kwargs) as server:
            if not use_ssl:
                server.ehlo()
                server.starttls(context=context)
                server.ehlo()
            server.login(user, password)

            for recipient in recipients:
                msg = build_message(
                    to_email=recipient,
                    subject=subject,
                    text_body=text_body,
                    html_body=html_body,
                    sender_name=sender_name,
                    sender_email=user,
                    reply_to=reply_to,
                    unsubscribe=unsubscribe,
                )
                try:
                    server.send_message(msg)
                    sent_count += 1
                except smtplib.SMTPException as exc:
                    failed.append(recipient)
                    last_error = str(exc)
    except smtplib.SMTPAuthenticationError:
        return 0, recipients, (
            "Gmail login failed. Turn on 2-Step Verification and use a 16-character "
            "Google App Password in GMAIL_APP_PASSWORD (not your normal Gmail password)."
        )
    except (smtplib.SMTPException, OSError) as exc:
        return sent_count, recipients[sent_count:], f"SMTP connection error: {exc}"

    if sent_count:
        record_sent(sent_count)
    return sent_count, failed, last_error


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


@app.route("/api/health", methods=["GET"])
def health():
    missing = get_missing_env_vars()
    return jsonify({
        "status": "ok",
        "provider": "gmail-smtp",
        "configured": not missing,
        "missing": missing,
        "daily_limit": DAILY_LIMIT,
        "remaining_today": get_remaining_quota(),
    })


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("authenticated"):
        return redirect(url_for("index"))

    login_pass = os.environ.get("LOGIN_PASSWORD", "").strip()
    auth_configured = bool(login_pass)

    if request.method == "POST":
        if not verify_csrf():
            flash("Session check failed. Please refresh and try again.", "error")
            return redirect(url_for("login"))
        if not auth_configured:
            flash("Set LOGIN_PASSWORD in Vercel Environment Variables first.", "error")
            return redirect(url_for("login"))

        password = request.form.get("password", "")
        if hmac.compare_digest(password, login_pass):
            session.clear()
            session["authenticated"] = True
            session["username"] = "admin"
            session["csrf_token"] = secrets.token_urlsafe(32)
            return redirect(url_for("index"))

        flash("Invalid password.", "error")
        return redirect(url_for("login"))

    return render_template("login.html", app_title=APP_TITLE, csrf_token=get_csrf_token(), auth_configured=auth_configured)


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    if verify_csrf():
        session.clear()
    return redirect(url_for("login"))


@app.route("/", methods=["GET", "POST"])
@login_required
def index():
    missing = get_missing_env_vars()
    _, port, sender_email, _ = get_gmail_config()
    sender_name = clean_header(os.environ.get("SENDER_NAME", APP_TITLE)) or APP_TITLE
    remaining = get_remaining_quota()

    form_data = {
        "to_emails": "",
        "reply_to": clean_header(os.environ.get("REPLY_TO_EMAIL", "")),
        "subject": "",
        "mode": "plain",
        "message_text": "",
        "message_html": "",
        "unsubscribe": clean_header(os.environ.get("LIST_UNSUBSCRIBE_URL", "")),
    }

    if request.method == "POST":
        if not verify_csrf():
            flash("Invalid form token. Please refresh.", "error")
            return redirect(url_for("index"))

        to_emails_raw = request.form.get("to_emails", "").strip()
        reply_to = clean_header(request.form.get("reply_to", ""))
        subject = clean_header(request.form.get("subject", ""))
        mode = request.form.get("mode", "plain").strip()
        message_text = request.form.get("message_text", "").strip()
        message_html = request.form.get("message_html", "").strip()
        unsubscribe = clean_header(request.form.get("unsubscribe", ""))

        form_data.update({
            "to_emails": to_emails_raw,
            "reply_to": reply_to,
            "subject": subject,
            "mode": mode if mode in {"plain", "html"} else "plain",
            "message_text": message_text,
            "message_html": message_html,
            "unsubscribe": unsubscribe,
        })

        recipients, invalid_emails = parse_recipients(to_emails_raw)

        if invalid_emails:
            flash(f"Invalid email address(es): {', '.join(invalid_emails[:5])}", "error")
        elif not recipients:
            flash("Enter at least one valid recipient email address.", "error")
        elif len(recipients) > DAILY_LIMIT:
            flash(f"Maximum {DAILY_LIMIT} recipients allowed per account per day.", "error")
        elif len(recipients) > remaining:
            flash(f"Daily cap reached. Only {remaining} email(s) remaining today (limit: {DAILY_LIMIT}/day).", "error")
        elif reply_to and not is_valid_email(reply_to):
            flash("Reply-To email is invalid.", "error")
        elif not subject or len(subject) > 160:
            flash("Subject is required (max 160 characters).", "error")
        elif mode == "html" and not message_html:
            flash("Enter HTML content or switch to Plain text mode.", "error")
        elif mode != "html" and not message_text:
            flash("Message body cannot be empty.", "error")
        else:
            if mode == "html":
                final_html = message_html
                final_text = message_text or html_to_plain_fallback(message_html)
            else:
                final_text = message_text
                final_html = plain_to_clean_html(message_text, subject, sender_name)

            sent_count, failed, err = send_batch_gmail(
                recipients=recipients,
                subject=subject,
                text_body=final_text,
                html_body=final_html,
                reply_to=reply_to,
                unsubscribe=unsubscribe,
            )
            remaining = get_remaining_quota()

            if sent_count and not failed:
                flash(f"Sent {sent_count} email(s) via Gmail SSL (port {port}). Remaining today: {remaining}/{DAILY_LIMIT}.", "success")
                form_data["to_emails"] = ""
                form_data["subject"] = ""
                form_data["message_text"] = ""
                form_data["message_html"] = ""
            elif sent_count and failed:
                flash(f"Sent {sent_count}, failed {len(failed)} ({', '.join(failed[:5])}). Error: {err}", "warning")
                form_data["to_emails"] = "\n".join(failed)
            else:
                flash(err or "Could not send emails. Check Gmail App Password and settings.", "error")

    return render_template(
        "index.html",
        app_title=APP_TITLE,
        provider=f"GMAIL SSL:{port}" if port == 465 else f"GMAIL TLS:{port}",
        sender_name=sender_name,
        sender_email=sender_email or "Not configured",
        missing_vars=missing,
        daily_limit=DAILY_LIMIT,
        remaining_today=remaining,
        csrf_token=get_csrf_token(),
        form_data=form_data,
    )


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
