import smtplib
import socket
from django.conf import settings
from django.core.mail import BadHeaderError, EmailMessage, get_connection
from django.db import OperationalError, ProgrammingError
from django.utils import timezone

from .models import EmailConfiguration


def get_active_email_config():
    """Return active SMTP configuration from DB, falling back to Django settings."""
    config_obj = None
    try:
        config_obj = (
            EmailConfiguration.objects.filter(is_active=True)
            .order_by('-updated_at', '-id')
            .first()
        )
    except (OperationalError, ProgrammingError):
        config_obj = None

    if config_obj:
        email = (config_obj.email or '').strip()
        return {
            'config_obj': config_obj,
            'host': (config_obj.smtp_host or 'smtp.gmail.com').strip(),
            'port': int(config_obj.smtp_port or 587),
            'use_tls': bool(config_obj.use_tls),
            'username': email,
            'password': (config_obj.app_password or '').strip(),
            'from_email': email,
            'source': 'database',
        }

    default_email = getattr(settings, 'EMAIL_HOST_USER', '') or getattr(
        settings, 'DEFAULT_FROM_EMAIL', ''
    )
    return {
        'config_obj': None,
        'host': getattr(settings, 'EMAIL_HOST', 'smtp.gmail.com'),
        'port': int(getattr(settings, 'EMAIL_PORT', 587)),
        'use_tls': bool(getattr(settings, 'EMAIL_USE_TLS', True)),
        'username': default_email.strip(),
        'password': (getattr(settings, 'EMAIL_HOST_PASSWORD', '') or '').strip(),
        'from_email': (
            getattr(settings, 'DEFAULT_FROM_EMAIL', '') or default_email
        ).strip(),
        'source': 'settings',
    }


def _format_smtp_error(exc):
    """Map SMTP/network exceptions into clear diagnostic messages."""
    if isinstance(exc, BadHeaderError):
        return 'Invalid email header detected.'
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return (
            f'SMTP authentication failed ({exc.smtp_code}). '
            'Verify the sender email and 16-character App Password.'
        )
    if isinstance(exc, smtplib.SMTPResponseException):
        raw = (
            exc.smtp_error.decode('utf-8', errors='replace')
            if isinstance(exc.smtp_error, bytes)
            else str(exc.smtp_error)
        )
        lowered = raw.lower()
        if '5.4.5' in lowered or 'daily' in lowered or 'quota' in lowered:
            return f'Daily Gmail sending limit exceeded ({exc.smtp_code}): {raw}'
        if exc.smtp_code == 421 or '4.7.0' in lowered or 'rate' in lowered:
            return f'SMTP temporarily rate-limited or blocked ({exc.smtp_code}): {raw}'
        return f'SMTP error ({exc.smtp_code}): {raw}'
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return 'SMTP server connection timed out.'
    if isinstance(exc, OSError):
        return f'Network error connecting to SMTP server: {exc}'
    return str(exc)


def _record_status(config_obj, error_message=None):
    """Persist latest send status on the active EmailConfiguration if present."""
    if not config_obj:
        return
    try:
        EmailConfiguration.objects.filter(pk=config_obj.pk).update(
            last_error=error_message,
            last_checked_at=timezone.now(),
        )
    except (OperationalError, ProgrammingError):
        pass


def send_configured_email(
    subject,
    message,
    recipient_list,
    from_email=None,
    timeout=15,
):
    """
    Send an email using the active DB SMTP config (or settings fallback).
    Returns (success: bool, error_message: str | None).
    """
    cfg = get_active_email_config()
    if not cfg['username'] or not cfg['password']:
        err = 'Sender email or App Password is not configured.'
        _record_status(cfg['config_obj'], err)
        return False, err

    try:
        connection = get_connection(
            backend='django.core.mail.backends.smtp.EmailBackend',
            host=cfg['host'],
            port=cfg['port'],
            username=cfg['username'],
            password=cfg['password'],
            use_tls=cfg['use_tls'],
            timeout=timeout,
        )
        sender = from_email or cfg['from_email']
        email_msg = EmailMessage(
            subject=subject,
            body=message,
            from_email=sender,
            to=list(recipient_list),
            connection=connection,
        )
        email_msg.send(fail_silently=False)
        _record_status(cfg['config_obj'], None)
        return True, None
    except Exception as exc:
        err = _format_smtp_error(exc)
        print(f"[EMAIL LOG] Send failed ({cfg['username']} -> {recipient_list}): {err}")
        _record_status(cfg['config_obj'], err)
        return False, err
