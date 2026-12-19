"""Must give no findings: words that look like crypto but are not, and HMAC signing."""
import jwt

DESIGN_NOTES = "design review for the desktop client"
rsa_config = {"enabled": False}


def describe():
    return "tokens are signed with RS256 in production"


def hmac_token(payload, secret):
    return jwt.encode(payload, secret, algorithm="HS256")


def double(des_value):
    return des_value * 2


def rc4_notes():
    return {"arc4_docs": "notes"}
