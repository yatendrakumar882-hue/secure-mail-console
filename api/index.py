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
TAG_STRIP_REGEX = re.compile(r"<[^>]+>")
APP_TITLE = os.environ.get("APP_TITLE", "Secure Mail Console").strip() or "Secure Mail Console"

DAILY_LIMIT = 25
MAX_CHUNK_SIZE = 5
_daily_usage: dict[str, dict[str, object]] = {}


def _today_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _account_bucket(account_email: str) -> dict[str, object]:
    key = account_email.lower().strip() or "_default"
    today = _today_utc()
    bucket = _daily_usage.get(key)
    if not bucket or bucket.get("day") != today:
        bucket = {"day": today, "count": 0}
        _daily_usage[key] = bucket
    return bucket


def get_remaining_quota(account_email: str) -> int:
    bucket = _account_bucket(account_email)
    return max(0, DAILY_LIMIT - int(bucket.get("count", 0)))


def record_sent(account_email: str, count: int) -> None:
    bucket = _account_bucket(account_email)
    bucket["count"] = int(bucket.get("count", 0)) + count


def clean_header(value: str) -> str:
    return (value or "").replace("\r", "").replace("\n", "").strip()


def is_valid_email(address: str) -> bool:
    return bool(address and len(address) <= 254 and EMAIL_REGEX.match(address))


def get_csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def verify_csrf(submitted: str) -> bool:
    expected = session.get("csrf_token", "")
    return bool(expected and submitted and hmac.compare_digest(expected, submitted))


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("authenticated"):
            if request.path.startswith("/api/"):
                return jsonify({"ok": False, "error": "Unauthorized. Please log in again."}), 401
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
      <td style="padding:26px 26px 18px 26px;font-size:15px;">{body_html}</td>
    </tr>
    <tr>
      <td style="padding:12px 26px 20px 26px;border-top:1px solid #f1f5f9;font-size:12px;color:#64748b;">Sent by {safe_sender}</td>
    </tr>
  </table>
</body>
</html>"""


def html_to_plain_fallback(raw_html: str) -> str:
    with_breaks = re.sub(r"(?i)<br\s*/?>|</p>|</div>|</li>|</h[1-6]>", "\n", raw_html)
    stripped = TAG_STRIP_REGEX.sub("", with_breaks)
    lines = [line.strip() for line in html.unescape(stripped).splitlines()]
    return "\n".join(line for line in lines if line).strip()


def build_message(
    to_email: str,
    subject: str,
    text_body: str,
    html_body: str,
    sender_name: str,
    sender_email: str,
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
    msg["Reply-To"] = sender_email
    msg.set_content(text_body, subtype="plain", charset="utf-8")
    msg.add_alternative(html_body, subtype="html", charset="utf-8")
    return msg


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({
        "status": "ok",
        "login_configured": bool(os.environ.get("LOGIN_PASSWORD", "").strip()),
        "session_secret_configured": bool(_configured_secret),
        "daily_limit": DAILY_LIMIT,
    })


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("authenticated"):
        return redirect(url_for("index"))

    login_pass = os.environ.get("LOGIN_PASSWORD", "").strip()
    auth_configured = bool(login_pass)

    if request.method == "POST":
        if not verify_csrf(request.form.get("csrf_token", "")):
            flash("Session check failed. Please refresh and try again.", "error")
            return redirect(url_for("login"))

        if not auth_configured:
            flash("Set LOGIN_PASSWORD in Vercel Environment Variables first.", "error")
            return redirect(url_for("login"))

        password = request.form.get("password", "")
        if hmac.compare_digest(password, login_pass):
            session.clear()
            session["authenticated"] = True
            session["csrf_token"] = secrets.token_urlsafe(32)
            return redirect(url_for("index"))

        flash("Invalid password.", "error")
        return redirect(url_for("login"))

    return render_template(
        "login.html",
        app_title=APP_TITLE,
        csrf_token=get_csrf_token(),
        auth_configured=auth_configured,
    )


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    if verify_csrf(request.form.get("csrf_token", "")):
        session.clear()
    return redirect(url_for("login"))


@app.route("/", methods=["GET"])
@login_required
def index():
    default_gmail = clean_header(os.environ.get("GMAIL_USER", ""))
    default_sender = clean_header(os.environ.get("SENDER_NAME", ""))
    has_env_app_pw = bool(os.environ.get("GMAIL_APP_PASSWORD", "").strip())

    return render_template(
        "index.html",
        app_title=APP_TITLE,
        csrf_token=get_csrf_token(),
        daily_limit=DAILY_LIMIT,
        chunk_size=MAX_CHUNK_SIZE,
        default_gmail=default_gmail,
        default_sender=default_sender,
        has_env_app_pw=has_env_app_pw,
    )


@app.route("/api/send", methods=["POST"])
@login_required
def api_send():
    csrf_header = request.headers.get("X-CSRF-Token", "")
    if not verify_csrf(csrf_header):
        return jsonify({"ok": False, "error": "Invalid CSRF token. Refresh the page."}), 403

    data = request.get_json(silent=True) or {}

    if not data.get("consent_confirmed"):
        return jsonify({"ok": False, "error": "Please confirm recipients agreed to receive this email."}), 400

    gmail_user = clean_header(str(data.get("gmail_user", ""))) or clean_header(os.environ.get("GMAIL_USER", ""))
    raw_password = str(data.get("app_password", "")) or os.environ.get("GMAIL_APP_PASSWORD", "")
    app_password = raw_password.replace(" ", "").strip()

    sender_name = clean_header(str(data.get("sender_name", ""))) or gmail_user
    subject = clean_header(str(data.get("subject", "")))
    body = str(data.get("body", "")).strip()
    is_html = bool(data.get("is_html", False))
    raw_recipients = data.get("recipients", [])

    if not is_valid_email(gmail_user):
        return jsonify({"ok": False, "error": "Enter a valid Gmail address."}), 400
    if not app_password:
        return jsonify({"ok": False, "error": "Enter your 16-character Google App Password."}), 400
    if not subject or len(subject) > 160:
        return jsonify({"ok": False, "error": "Email subject is required (max 160 characters)."}), 400
    if not body:
        return jsonify({"ok": False, "error": "Message body cannot be empty."}), 400
    if not isinstance(raw_recipients, list) or not raw_recipients:
        return jsonify({"ok": False, "error": "No recipients provided."}), 400

    recipients = [clean_header(str(r)) for r in raw_recipients[:MAX_CHUNK_SIZE] if clean_header(str(r))]
    remaining = get_remaining_quota(gmail_user)
    if remaining <= 0:
        return jsonify({
            "ok": False,
            "fatal": True,
            "error": f"Daily cap reached ({DAILY_LIMIT}/{DAILY_LIMIT} emails used today for {gmail_user}).",
            "remaining_today": 0,
            "results": [],
        }), 429

    allowed_recipients = recipients[:remaining]
    skipped_recipients = recipients[remaining:]

    if is_html:
        final_html = body
        final_text = html_to_plain_fallback(body) or body
    else:
        final_text = body
        final_html = plain_to_clean_html(body, subject, sender_name)

    host = os.environ.get("SMTP_HOST", "smtp.gmail.com").strip() or "smtp.gmail.com"
    try:
        port = int(os.environ.get("SMTP_PORT", "465").strip() or "465")
    except ValueError:
        port = 465
    use_ssl = port == 465

    context = ssl.create_default_context()
    results: list[dict[str, object]] = []
    sent_count = 0
    fatal_error = ""

    try:
        smtp_cls = smtplib.SMTP_SSL if use_ssl else smtplib.SMTP
        kwargs = {"timeout": 12, "context": context} if use_ssl else {"timeout": 12}
        with smtp_cls(host, port, **kwargs) as server:
            if not use_ssl:
                server.ehlo()
                server.starttls(context=context)
                server.ehlo()
            server.login(gmail_user, app_password)

            for recipient in allowed_recipients:
                if not is_valid_email(recipient):
                    results.append({"email": recipient, "ok": False, "detail": "Invalid email format"})
                    continue
                msg = build_message(
                    to_email=recipient,
                    subject=subject,
                    text_body=final_text,
                    html_body=final_html,
                    sender_name=sender_name,
                    sender_email=gmail_user,
                )
                try:
                    server.send_message(msg)
                    sent_count += 1
                    results.append({"email": recipient, "ok": True, "detail": "Sent"})
                except smtplib.SMTPException as exc:
                    results.append({"email": recipient, "ok": False, "detail": str(exc)[:140]})
    except smtplib.SMTPAuthenticationError:
        fatal_error = (
            "Gmail authentication failed. Enable 2-Step Verification and use your "
            "16-character Google App Password (not your regular Gmail password)."
        )
        return jsonify({
            "ok": False,
            "fatal": True,
            "error": fatal_error,
            "remaining_today": remaining,
            "results": [],
        }), 401
    except (smtplib.SMTPException, OSError) as exc:
        fatal_error = f"SMTP error: {exc}"
        for recipient in allowed_recipients[len(results):]:
            results.append({"email": recipient, "ok": False, "detail": fatal_error[:140]})

    for recipient in skipped_recipients:
        results.append({"email": recipient, "ok": False, "detail": f"Daily limit reached ({DAILY_LIMIT}/day)"})

    if sent_count:
        record_sent(gmail_user, sent_count)

    return jsonify({
        "ok": True,
        "fatal": bool(fatal_error),
        "error": fatal_error,
        "sent": sent_count,
        "remaining_today": get_remaining_quota(gmail_user),
        "results": results,
    })


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
