"""OpenTOTP - autenticador TOTP de linha de comando."""

from .totp import Account, from_secret, parse_uri
from .totp import totp as generate_totp

__all__ = ["Account", "parse_uri", "from_secret", "generate_totp"]
__version__ = "0.1.0"
