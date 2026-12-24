import html
import hmac
import os
import re
import secrets
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid
from functools import wraps
from urllib.parse import urlparse

import requests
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

# Uses SESSION_SECRET (or SECRET_KEY fallback) from Vercel Environment Variables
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

# Keep-alive HTTP session for faster sends on warm Vercel instances
HTTP_SESSION = requests.Session()
API_TIMEOUT = (4, 10)  # (connect_timeout, read_timeout) seconds


def clean_header(value: str) -> str:
    return (value or "").replace("\r", "").replace("\n", "").strip()


def is_valid_email(address: str) -> bool:
    return bool(address and len(address) <= 254 and EMAIL_REGEX.match(address))


def get_provider() -> str:
    provider = os.environ.get("EMAIL_PROVIDER", "resend").strip().lower()
    return provider if provider in {"resend", "brevo", "smtp"} else "resend"


def get_missing_env_vars() -> list[str]:
    missing: list[str] = []
    if not _configured_secret:
        missing.append("SESSION_SECRET")
    if not os.environ.get("LOGIN_PASSWORD", "").strip():
        missing.append("LOGIN_PASSWORD")
    if not is_valid_email(os.environ.get("SENDER_EMAIL", "").strip()):
        missing.append("SENDER_EMAIL")

    provider = get_provider()
    if provider == "resend" and not os.environ.get("RESEND_API_KEY", "").strip():
        missing.append("RESEND_API_KEY")
    elif provider == "brevo" and not os.environ.get("BREVO_API_KEY", "").strip():
        missing.append("BREVO_API_KEY")
    elif provider == "smtp":
        for key in ("SMTP_HOST", "SMTP_USER", "SMTP_PASSWORD"):
            if not os.environ.get(key, "").strip():
                missing.append(key)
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


def send_via_resend(to_email, subject, text_body, html_body, sender_name, sender_email, reply_to, unsubscribe):
    api_key = os.environ.get("RESEND_API_KEY", "").strip()
    if not api_key:
        return False, "RESEND_API_KEY is not configured."
    payload = {
        "from": formataddr((sender_name, sender_email)),
        "to": [to_email],
        "subject": subject,
        "text": text_body,
        "html": html_body,
    }
    if reply_to:
        payload["reply_to"] = reply_to
    unsub_header = normalize_unsubscribe_header(unsubscribe)
    if unsub_header:
        payload["headers"] = {"List-Unsubscribe": unsub_header}
    try:
        resp = HTTP_SESSION.post(
            "https://api.resend.com/emails",
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            json=payload,
            timeout=API_TIMEOUT,
        )
        if 200 <= resp.status_code < 300:
            msg_id = (resp.json() if resp.content else {}).get("id", "accepted")
            return True, f"Accepted by Resend (ID: {msg_id})."
        return False, f"Resend error ({resp.status_code}): {resp.text[:300]}"
    except requests.RequestException as exc:
        return False, f"Network error: {exc}"


def send_via_brevo(to_email, subject, text_body, html_body, sender_name, sender_email, reply_to, unsubscribe):
    api_key = os.environ.get("BREVO_API_KEY", "").strip()
    if not api_key:
        return False, "BREVO_API_KEY is not configured."
    payload = {
        "sender": {"name": sender_name, "email": sender_email},
        "to": [{"email": to_email}],
        "subject": subject,
        "textContent": text_body,
        "htmlContent": html_body,
    }
    if reply_to:
        payload["replyTo"] = {"email": reply_to}
    unsub_header = normalize_unsubscribe_header(unsubscribe)
    if unsub_header:
        payload["headers"] = {"List-Unsubscribe": unsub_header}
    try:
        resp = HTTP_SESSION.post(
            "https://api.brevo.com/v3/smtp/email",
            headers={"api-key": api_key, "accept": "application/json", "content-type": "application/json"},
            json=payload,
            timeout=API_TIMEOUT,
        )
        if 200 <= resp.status_code < 300:
            msg_id = (resp.json() if resp.content else {}).get("messageId", "accepted")
            return True, f"Accepted by Brevo (ID: {msg_id})."
        return False, f"Brevo error ({resp.status_code}): {resp.text[:300]}"
    except requests.RequestException as exc:
        return False, f"Network error: {exc}"


def send_via_smtp(to_email, subject, text_body, html_body, sender_name, sender_email, reply_to, unsubscribe):
    host = os.environ.get("SMTP_HOST", "").strip()
    port_raw = os.environ.get("SMTP_PORT", "587").strip()
    user = os.environ.get("SMTP_USER", "").strip()
    password = os.environ.get("SMTP_PASSWORD", "").strip()
    use_ssl_env = os.environ.get("SMTP_USE_SSL", "").strip().lower()
    if not all([host, user, password]):
        return False, "SMTP_HOST, SMTP_USER, and SMTP_PASSWORD must be configured."
    try:
        port = int(port_raw)
    except ValueError:
        return False, "SMTP_PORT must be a valid number."
    use_ssl = use_ssl_env == "true" or port == 465
    sender_domain = sender_email.split("@")[-1] if "@" in sender_email else "localhost"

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

    context = ssl.create_default_context()
    try:
        if use_ssl:
            with smtplib.SMTP_SSL(host, port, timeout=12, context=context) as server:
                server.login(user, password)
                server.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=12) as server:
                server.ehlo()
                server.starttls(context=context)
                server.ehlo()
                server.login(user, password)
                server.send_message(msg)
        return True, f"Sent via SMTP ({host}:{port}) · ID: {msg['Message-ID']}"
    except smtplib.SMTPAuthenticationError:
        return False, "SMTP authentication failed. Use an App Password if using Gmail."
    except (smtplib.SMTPException, OSError) as exc:
        return False, f"SMTP error: {exc}"


def dispatch_email(to_email, subject, text_body, html_body, reply_to, unsubscribe):
    sender_name = clean_header(os.environ.get("SENDER_NAME", APP_TITLE)) or APP_TITLE
    sender_email = clean_header(os.environ.get("SENDER_EMAIL", ""))
    if not is_valid_email(sender_email):
        return False, "SENDER_EMAIL is missing or invalid."
    provider = get_provider()
    if provider == "resend":
        return send_via_resend(to_email, subject, text_body, html_body, sender_name, sender_email, reply_to, unsubscribe)
    if provider == "brevo":
        return send_via_brevo(to_email, subject, text_body, html_body, sender_name, sender_email, reply_to, unsubscribe)
    return send_via_smtp(to_email, subject, text_body, html_body, sender_name, sender_email, reply_to, unsubscribe)


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


@app.route("/api/health", methods=["GET"])
def health():
    missing = get_missing_env_vars()
    return jsonify({"status": "ok", "provider": get_provider(), "configured": not missing, "missing": missing})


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
    provider = get_provider()
    sender_name = clean_header(os.environ.get("SENDER_NAME", APP_TITLE))
    sender_email = clean_header(os.environ.get("SENDER_EMAIL", "Not configured"))
    form_data = {
        "to_email": "",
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
        to_email = clean_header(request.form.get("to_email", ""))
        reply_to = clean_header(request.form.get("reply_to", ""))
        subject = clean_header(request.form.get("subject", ""))
        mode = request.form.get("mode", "plain").strip()
        message_text = request.form.get("message_text", "").strip()
        message_html = request.form.get("message_html", "").strip()
        unsubscribe = clean_header(request.form.get("unsubscribe", ""))
        form_data.update({
            "to_email": to_email,
            "reply_to": reply_to,
            "subject": subject,
            "mode": mode if mode in {"plain", "html"} else "plain",
            "message_text": message_text,
            "message_html": message_html,
            "unsubscribe": unsubscribe,
        })

        if not is_valid_email(to_email):
            flash("Please enter a valid recipient email address.", "error")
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
                final_html = plain_to_clean_html(message_text, subject, sender_name or APP_TITLE)
            ok, detail = dispatch_email(to_email, subject, final_text, final_html, reply_to, unsubscribe)
            flash(detail, "success" if ok else "error")
            if ok:
                form_data["to_email"] = ""
                form_data["subject"] = ""
                form_data["message_text"] = ""
                form_data["message_html"] = ""

    return render_template(
        "index.html",
        app_title=APP_TITLE,
        username=session.get("username", "admin"),
        provider=provider,
        sender_name=sender_name,
        sender_email=sender_email,
        missing_vars=missing,
        csrf_token=get_csrf_token(),
        form_data=form_data,
    )


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
