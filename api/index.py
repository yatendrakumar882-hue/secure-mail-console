import hashlib
import html
import hmac
import os
import re
import secrets
import smtplib
import ssl
import threading
import time
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid
from functools import wraps
from urllib.parse import urlencode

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

# Per-account daily sending cap (max 25 emails per account per day)
# Sends strictly 1 email per request while reusing the active SMTP SSL socket for fast speed.
DAILY_LIMIT = 25
MAX_CHUNK_SIZE = 1
_daily_usage: dict[str, dict[str, object]] = {}

_SSL_CONTEXT = ssl.create_default_context()
_smtp_lock = threading.Lock()
_smtp_pool: dict[tuple[str, int, str, str], tuple[smtplib.SMTP, float]] = {}
_SMTP_POOL_MAX = 6
_SMTP_IDLE_NOOP_SECS = 25.0


def _make_smtp_key(
    host: str, port: int, gmail_user: str, app_password: str
) -> tuple[str, int, str, str]:
    # Hash password in memory key so plaintext credentials are never cached alongside socket state
    pw_digest = hashlib.sha256(app_password.encode("utf-8")).hexdigest()
    return (host, port, gmail_user.lower(), pw_digest)


def _close_smtp_conn(conn: smtplib.SMTP) -> None:
    try:
        conn.quit()
    except Exception:
        try:
            conn.close()
        except Exception:
            pass


def _close_smtp_key_locked(key: tuple[str, int, str, str]) -> None:
    entry = _smtp_pool.pop(key, None)
    if entry is not None:
        _close_smtp_conn(entry[0])


def _get_smtp_locked(
    key: tuple[str, int, str, str],
    host: str,
    port: int,
    gmail_user: str,
    app_password: str,
    use_ssl: bool,
) -> smtplib.SMTP:
    entry = _smtp_pool.get(key)
    if entry is not None:
        conn, last_used = entry
        if (time.monotonic() - last_used) < _SMTP_IDLE_NOOP_SECS:
            return conn
        try:
            status, _ = conn.noop()
            if status == 250:
                _smtp_pool[key] = (conn, time.monotonic())
                return conn
        except Exception:
            pass
        _close_smtp_key_locked(key)

    if len(_smtp_pool) >= _SMTP_POOL_MAX:
        oldest_key = min(_smtp_pool, key=lambda k: _smtp_pool[k][1])
        _close_smtp_key_locked(oldest_key)

    smtp_cls = smtplib.SMTP_SSL if use_ssl else smtplib.SMTP
    kwargs = {"timeout": 5, "context": _SSL_CONTEXT} if use_ssl else {"timeout": 5}
    server = smtp_cls(host, port, **kwargs)
    try:
        if not use_ssl:
            server.ehlo()
            server.starttls(context=_SSL_CONTEXT)
            server.ehlo()
        server.login(gmail_user, app_password)
    except Exception:
        try:
            server.close()
        except Exception:
            pass
        raise

    _smtp_pool[key] = (server, time.monotonic())
    return server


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
    used = int(bucket.get("count", 0))
    return max(0, DAILY_LIMIT - used)


def record_sent(account_email: str, count: int) -> None:
    bucket = _account_bucket(account_email)
    bucket["count"] = int(bucket.get("count", 0)) + count


_unsub_lock = threading.Lock()
_unsubscribed: set[tuple[str, str]] = set()


def _make_unsub_token(recipient_email: str, sender_email: str) -> str:
    payload = f"{recipient_email.lower().strip()}|{sender_email.lower().strip()}"
    return hmac.new(
        app.config["SECRET_KEY"].encode("utf-8"),
        payload.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:32]


def _verify_unsub_token(recipient_email: str, sender_email: str, token: str) -> bool:
    if not (recipient_email and sender_email and token):
        return False
    expected = _make_unsub_token(recipient_email, sender_email)
    return hmac.compare_digest(expected, token)


def _mark_unsubscribed(recipient_email: str, sender_email: str) -> None:
    with _unsub_lock:
        _unsubscribed.add((recipient_email.lower().strip(), sender_email.lower().strip()))


def _is_unsubscribed(recipient_email: str, sender_email: str) -> bool:
    with _unsub_lock:
        return (recipient_email.lower().strip(), sender_email.lower().strip()) in _unsubscribed


def _get_public_base_url() -> str:
    configured = os.environ.get("PUBLIC_BASE_URL", "").strip().rstrip("/")
    if configured.startswith("https://"):
        return configured
    proto = request.headers.get("X-Forwarded-Proto", "").split(",")[0].strip().lower()
    host = request.headers.get("X-Forwarded-Host", "").split(",")[0].strip() or request.host
    if proto == "https" or os.environ.get("VERCEL"):
        return f"https://{host}".rstrip("/")
    return request.url_root.rstrip("/")


def _build_unsub_url(recipient_email: str, sender_email: str) -> str:
    base = _get_public_base_url()
    if not base.startswith("https://"):
        return ""
    rec_clean = recipient_email.lower().strip()
    snd_clean = sender_email.lower().strip()
    token = _make_unsub_token(rec_clean, snd_clean)
    query = urlencode({"e": rec_clean, "s": snd_clean, "t": token})
    return f"{base}/unsubscribe?{query}"


def clean_header(value: str) -> str:
    return re.sub(r"[ \t]+", " ", (value or "").replace("\r", " ").replace("\n", " ")).strip()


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


def ensure_html_document(raw_html: str, subject: str) -> str:
    if "<html" in raw_html.lower():
        return raw_html
    safe_subject = html.escape(subject)
    return (
        f"<!doctype html>\n"
        f'<html lang="en">\n'
        f'<head><meta charset="utf-8"><title>{safe_subject}</title></head>\n'
        f"<body>\n{raw_html}\n</body>\n"
        f"</html>"
    )


def html_to_plain_fallback(raw_html: str) -> str:
    with_breaks = re.sub(r"(?i)<br\s*/?>|</p>|</div>|</li>|</h[1-6]>", "\n", raw_html)
    stripped = TAG_STRIP_REGEX.sub("", with_breaks)
    lines = [line.strip() for line in html.unescape(stripped).splitlines()]
    return "\n".join(line for line in lines if line).strip()


def normalize_plain_text(text: str) -> str:
    cleaned = (text or "").replace("\u00a0", " ").replace("\ufeff", "").replace("\u200b", "")
    cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = re.sub(r"[ \t]+\n", "\n", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned.strip()


def apply_personalization(template_text: str, recipient_name: str) -> str:
    """Replace optional {{name}} token cleanly when sending individual client emails."""
    safe_name = recipient_name.strip() or "there"
    return template_text.replace("{{name}}", safe_name)


def parse_recipient_entry(entry: object) -> tuple[str, str]:
    """Accept either dict {email, name}, 'email', or 'Name <email>'."""
    if isinstance(entry, dict):
        return clean_header(str(entry.get("email", ""))), clean_header(str(entry.get("name", "")))
    raw = clean_header(str(entry))
    match = re.match(r"^([^<>]+)<([^<>]+)>$", raw)
    if match:
        return clean_header(match.group(2)), clean_header(match.group(1)).strip('"')
    return raw, ""


def _append_html_footer(html_doc: str, footer_html: str) -> str:
    if re.search(r"(?i)</body>", html_doc):
        return re.sub(
            r"(?i)</body>",
            lambda match: f"{footer_html}\n{match.group(0)}",
            html_doc,
            count=1,
        )
    return f"{html_doc}\n{footer_html}"


def plain_text_to_minimal_html(text: str) -> str:
    """Convert plain text to minimal Gmail-style HTML with safe escaping."""
    escaped = html.escape(text).replace("\n", "<br>\n")
    return (
        '<div dir="ltr" style="font-family:Arial,Helvetica,sans-serif;'
        f'font-size:14px;line-height:1.5;color:#222222">{escaped}</div>'
    )


def build_message(
    to_email: str,
    subject: str,
    body_text: str,
    sender_name: str,
    sender_email: str,
    is_html: bool,
    to_name: str = "",
    unsubscribe_url: str = "",
) -> EmailMessage:
    """Build a natural, genuine email matching standard Gmail webmail structure."""
    sender_clean = sender_email.lower().strip()
    recipient_clean = to_email.lower().strip()
    sender_domain = sender_clean.split("@")[-1] if "@" in sender_clean else ""
    msg = EmailMessage()
    msg["From"] = formataddr((sender_name, sender_clean)) if sender_name and sender_name != sender_email else sender_clean
    msg["To"] = formataddr((to_name, recipient_clean)) if to_name else recipient_clean
    msg["Subject"] = subject
    msg["Date"] = formatdate(localtime=False)
    # For @gmail.com / @googlemail.com, let Gmail's SMTP server generate the authentic
    # Message-ID and DKIM signature. Only add Message-ID manually for custom domains.
    if sender_domain and sender_domain not in {"gmail.com", "googlemail.com"}:
        msg["Message-ID"] = make_msgid(domain=sender_domain)
    # RFC 2369 + RFC 8058 One-Click Unsubscribe (powers Gmail's top blue Unsubscribe button)
    unsub_token = ""
    if unsubscribe_url.startswith("https://"):
        unsub_token = _make_unsub_token(recipient_clean, sender_clean)
        msg["List-Unsubscribe"] = f"<{unsubscribe_url}>, <mailto:{sender_clean}?subject=Unsubscribe>"
        msg["List-Unsubscribe-Post"] = "List-Unsubscribe=One-Click"
        plain_unsub_footer = f"\n\nRef: {unsub_token}\nUnsubscribe: {unsubscribe_url}"
        html_unsub_footer = (
            f'<p style="margin:18px 0 0;font-size:11px;color:#94a3b8">'
            f'Ref: {html.escape(unsub_token)}</p>'
        )
    else:
        msg["List-Unsubscribe"] = f"<mailto:{sender_clean}?subject=Unsubscribe>"
        plain_unsub_footer = '\n\nTo unsubscribe, reply with "Unsubscribe".'
        html_unsub_footer = (
            '<p style="margin:18px 0 0;font-size:11px;color:#94a3b8">'
            'To unsubscribe, reply with &ldquo;Unsubscribe&rdquo;.</p>'
        )

    if is_html:
        plain_fallback = normalize_plain_text(html_to_plain_fallback(body_text) or body_text)
        html_doc = ensure_html_document(body_text, subject)
        if unsub_token:
            if unsub_token not in plain_fallback:
                plain_fallback = f"{plain_fallback}{plain_unsub_footer}"
            if unsub_token not in html_doc:
                html_doc = _append_html_footer(html_doc, html_unsub_footer)
        elif "unsubscribe" not in plain_fallback.lower():
            plain_fallback = f"{plain_fallback}{plain_unsub_footer}"
            html_doc = _append_html_footer(html_doc, html_unsub_footer)
        msg.set_content(plain_fallback, subtype="plain", charset="utf-8")
        msg.add_alternative(html_doc, subtype="html", charset="utf-8")
    else:
        normalized_text = normalize_plain_text(body_text)
        html_body = plain_text_to_minimal_html(normalized_text)
        plain_out = normalized_text
        if unsub_token:
            if unsub_token not in normalized_text:
                plain_out = f"{normalized_text}{plain_unsub_footer}"
                html_body = f"{html_body}\n{html_unsub_footer}"
        elif "unsubscribe" not in normalized_text.lower():
            plain_out = f"{normalized_text}{plain_unsub_footer}"
            html_body = f"{html_body}\n{html_unsub_footer}"
        msg.set_content(plain_out, subtype="plain", charset="utf-8")
        msg.add_alternative(ensure_html_document(html_body, subject), subtype="html", charset="utf-8")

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


@app.route("/unsubscribe", methods=["GET", "POST"])
def unsubscribe():
    recipient_email = clean_header(request.values.get("e", ""))
    sender_email = clean_header(request.values.get("s", ""))
    token = clean_header(request.values.get("t", ""))

    if not (is_valid_email(recipient_email) and is_valid_email(sender_email)):
        return "Invalid unsubscribe link.", 400
    if not _verify_unsub_token(recipient_email, sender_email, token):
        return "Invalid or expired unsubscribe token.", 403

    _mark_unsubscribed(recipient_email, sender_email)

    # RFC 8058 One-Click POST request sent automatically by Gmail / Yahoo
    if request.method == "POST":
        return "", 200

    safe_recipient = html.escape(recipient_email)
    safe_sender = html.escape(sender_email)
    return (
        "<!doctype html>"
        '<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        "<title>Unsubscribed</title>"
        '<style>body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;'
        "background:#eef2f6;color:#0f172a;display:flex;align-items:center;justify-content:center;"
        "min-height:100vh;margin:0;padding:20px}.card{background:#fff;border:1px solid #dfe5ee;"
        "border-radius:16px;padding:32px;max-width:440px;width:100%;text-align:center}"
        "h1{margin:0 0 10px;font-size:20px}p{margin:0;color:#475569;font-size:14px;line-height:1.5}</style>"
        "</head><body><div class='card'>"
        "<h1>You are unsubscribed</h1>"
        f"<p><strong>{safe_recipient}</strong> has been removed from future emails sent by <strong>{safe_sender}</strong>.</p>"
        "</div></body></html>",
        200,
    )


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
    # Google shows App Passwords in 4 groups separated by spaces; strip them automatically.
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

    # Keep chunks small and deduplicated for fast Vercel responses
    parsed_recipients = []
    seen_in_chunk: set[str] = set()
    for raw_item in raw_recipients[:MAX_CHUNK_SIZE]:
        addr, rec_name = parse_recipient_entry(raw_item)
        key = addr.lower()
        if addr and key not in seen_in_chunk:
            seen_in_chunk.add(key)
            parsed_recipients.append((addr, rec_name))

    if not parsed_recipients:
        return jsonify({"ok": False, "error": "No valid recipients provided."}), 400

    remaining = get_remaining_quota(gmail_user)
    if remaining <= 0:
        return jsonify({
            "ok": False,
            "fatal": True,
            "error": f"Daily cap reached ({DAILY_LIMIT}/{DAILY_LIMIT} emails used today for {gmail_user}).",
            "remaining_today": 0,
            "results": [],
        }), 429

    allowed_recipients = parsed_recipients[:remaining]
    skipped_recipients = parsed_recipients[remaining:]

    host = os.environ.get("SMTP_HOST", "smtp.gmail.com").strip() or "smtp.gmail.com"
    try:
        port = int(os.environ.get("SMTP_PORT", "465").strip() or "465")
    except ValueError:
        port = 465
    use_ssl = port == 465

    is_last = bool(data.get("is_last", False))
    results: list[dict[str, object]] = []
    sent_count = 0
    fatal_error = ""

    recipient, rec_name = allowed_recipients[0] if allowed_recipients else ("", "")

    if allowed_recipients and not is_valid_email(recipient):
        results.append({"email": recipient, "ok": False, "detail": "Invalid email format"})
    elif allowed_recipients and _is_unsubscribed(recipient, gmail_user):
        results.append({"email": recipient, "ok": False, "detail": "Unsubscribed (skipped)"})
    elif allowed_recipients:
        personal_subject = clean_header(apply_personalization(subject, rec_name))
        personal_body = apply_personalization(body, rec_name)
        unsub_url = _build_unsub_url(recipient, gmail_user)
        msg = build_message(
            to_email=recipient,
            subject=personal_subject,
            body_text=personal_body,
            sender_name=sender_name,
            sender_email=gmail_user,
            is_html=is_html,
            to_name=rec_name,
            unsubscribe_url=unsub_url,
        )

        smtp_key = _make_smtp_key(host, port, gmail_user, app_password)
        with _smtp_lock:
            try:
                server = _get_smtp_locked(smtp_key, host, port, gmail_user, app_password, use_ssl)
                try:
                    server.send_message(msg)
                except (smtplib.SMTPServerDisconnected, BrokenPipeError, ConnectionResetError, TimeoutError):
                    _close_smtp_key_locked(smtp_key)
                    server = _get_smtp_locked(smtp_key, host, port, gmail_user, app_password, use_ssl)
                    server.send_message(msg)

                _smtp_pool[smtp_key] = (server, time.monotonic())
                sent_count = 1
                results.append({"email": recipient, "ok": True, "detail": "Sent"})
            except smtplib.SMTPAuthenticationError:
                _close_smtp_key_locked(smtp_key)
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
            except smtplib.SMTPResponseException as exc:
                if exc.smtp_code in (421, 450, 451, 452, 454, 530, 535):
                    _close_smtp_key_locked(smtp_key)
                    fatal_error = f"SMTP error: {exc.smtp_code} {exc.smtp_error.decode(errors='ignore') if isinstance(exc.smtp_error, bytes) else exc.smtp_error}"[:140]
                else:
                    fatal_error = ""
                results.append({"email": recipient, "ok": False, "detail": str(exc)[:140]})
            except (smtplib.SMTPException, OSError) as exc:
                _close_smtp_key_locked(smtp_key)
                fatal_error = f"SMTP error: {exc}"
                results.append({"email": recipient, "ok": False, "detail": fatal_error[:140]})
            finally:
                if is_last:
                    _close_smtp_key_locked(smtp_key)

    for recipient, _ in skipped_recipients:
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
