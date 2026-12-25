"""Errors whose messages are safe to show to the end user.

Nothing in here may contain tokens, headers, stack traces or raw Graph payloads.
Each class carries an ``audit_status`` used by the audit log and metrics.
"""

from __future__ import annotations


class UserFacingError(Exception):
    audit_status = "error"
    default_message = "Die Anfrage konnte nicht verarbeitet werden."

    def __init__(self, message: str | None = None):
        super().__init__(message or self.default_message)

    @property
    def message(self) -> str:
        return str(self.args[0])


class InvalidInput(UserFacingError):
    audit_status = "invalid_input"
    default_message = "Ungültige Eingabe."


class AuthenticationRequired(UserFacingError):
    audit_status = "unauthenticated"
    default_message = "Nicht angemeldet. Bitte neu anmelden."


class ReauthenticationRequired(UserFacingError):
    """interaction_required, invalid_grant, MFA or Conditional Access challenge."""

    audit_status = "reauth_required"
    default_message = (
        "Bitte neu anmelden: Microsoft verlangt eine erneute Anmeldung oder eine "
        "zusätzliche Bestätigung (z. B. MFA). Danach die Anfrage wiederholen."
    )


class AccessDenied(UserFacingError):
    audit_status = "denied"
    default_message = "Keine Berechtigung für dieses Element."


class NotFound(UserFacingError):
    audit_status = "not_found"
    default_message = "Element nicht gefunden oder keine Berechtigung."


class Throttled(UserFacingError):
    audit_status = "throttled"
    default_message = (
        "SharePoint ist gerade ausgelastet. Bitte in einer Minute erneut versuchen."
    )


class RateLimited(UserFacingError):
    audit_status = "rate_limited"
    default_message = (
        "Zu viele Anfragen in kurzer Zeit. Bitte einen Moment warten und erneut versuchen."
    )


class Busy(UserFacingError):
    audit_status = "busy"
    default_message = "Der SharePoint-Dienst ist ausgelastet. Bitte erneut versuchen."


class UpstreamError(UserFacingError):
    audit_status = "upstream_error"
    default_message = "SharePoint/Microsoft Graph hat einen Fehler gemeldet."


class ContentBlocked(UserFacingError):
    audit_status = "blocked"
    default_message = "Der Inhalt darf über diesen Dienst nicht ausgeliefert werden."


class OutboundHostBlocked(Exception):
    """Raised when a request would leave the outbound allowlist (SSRF guard)."""
