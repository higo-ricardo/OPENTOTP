"""Nucleo TOTP/HOTP. Somente biblioteca padrao do Python."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
import struct
import time
from dataclasses import dataclass
from urllib.parse import parse_qs, unquote, urlparse

ALGORITHMS = {
    "SHA1": hashlib.sha1,
    "SHA256": hashlib.sha256,
    "SHA512": hashlib.sha512,
}


MAX_SECRET_CHARS = 512
MAX_URI_CHARS = 8192
MAX_LABEL_CHARS = 256
MAX_PERIOD = 86400


def _normalizar_segredo(secret: str) -> str:
    """Remove todo whitespace (espaco, tab, newline), tracos e padding."""
    # \s cobre espaco, \t, \n, \r, \f, \v e unicode spaces.
    sem_espaco = re.sub(r"\s+", "", secret)
    return sem_espaco.replace("-", "").upper().rstrip("=")


def decode_secret(secret: str) -> bytes:
    """Converte um segredo Base32 (o campo `secret=` do QR) em bytes.

    Alem de decodificar, rejeita entrada que nao sea um Base32 de verdade:
    sem isso, palavras como "Add account" viram uma conta valida com bytes de
    lixo. O round-trip (decodificar e re-encodificar) e o que garante isso.
    """
    if not isinstance(secret, str):
        raise ValueError(f"Segredo Base32 invalido: esperado texto, recebido {type(secret).__name__}.")
    cleaned = _normalizar_segredo(secret)
    if not cleaned:
        raise ValueError("Segredo vazio.")
    if len(cleaned) > MAX_SECRET_CHARS:
        raise ValueError(
            f"Segredo Base32 invalido: longo demais ({len(cleaned)} caracteres, maximo {MAX_SECRET_CHARS})."
        )

    if not re.fullmatch(r"[A-Z2-7]+", cleaned):
        raise ValueError(
            "Segredo Base32 invalido: use apenas letras A-Z e numeros 2-7."
        )

    # Comprimentos validos de Base32 sem padding deixam resto 0, 2, 4, 5 ou 7 na divisao por 8.
    if len(cleaned) % 8 not in (0, 2, 4, 5, 7):
        raise ValueError(
            f"Segredo Base32 invalido: {len(cleaned)} caracteres nao formam um Base32 valido."
        )

    try:
        chave = base64.b32decode(cleaned + "=" * (-len(cleaned) % 8), casefold=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError(f"Segredo Base32 invalido: {exc}") from exc

    # Round-trip: os ultimos bits do bloco podem ser "lixo" que o Base32 aceita.
    # Re-encodificando, a forma canonica tem de ser identica a entrada.
    if base64.b32encode(chave).decode().rstrip("=") != cleaned:
        raise ValueError("Segredo Base32 invalido: a sequencia nao representa um segredo real.")
    return chave


def validate(digits: int, period: int, algorithm: str) -> None:
    """Valida os parametros do TOTP, levantando ValueError com mensagem clara."""
    if isinstance(digits, bool) or not isinstance(digits, int) or not 1 <= digits <= 10:
        raise ValueError(f"`digits` deve ser um inteiro entre 1 e 10 (recebido {digits!r}).")
    if isinstance(period, bool) or not isinstance(period, int) or not 1 <= period <= MAX_PERIOD:
        raise ValueError(
            f"`period` deve ser um inteiro entre 1 e {MAX_PERIOD} (recebido {period!r})."
        )
    if not isinstance(algorithm, str) or algorithm.upper().replace("-", "") not in ALGORITHMS:
        raise ValueError(
            f"Algoritmo nao suportado: {algorithm!r}. Use {', '.join(sorted(ALGORITHMS))}."
        )


def hotp(key: bytes, counter: int, digits: int = 6, algorithm: str = "SHA1") -> str:
    """RFC 4226: HMAC truncado e reduzido modulo 10**digits.

    O algoritmo e normalizado aqui tambem: `Account` pode vir de um arquivo
    gravado com "sha1" minusculo, e um KeyError derrubaria a interface.
    """
    if not isinstance(key, (bytes, bytearray)) or not key:
        raise ValueError("Chave TOTP vazia ou invalida.")
    if isinstance(counter, bool) or not isinstance(counter, int) or counter < 0:
        raise ValueError(f"Contador HOTP deve ser inteiro >= 0 (recebido {counter!r}).")
    if not isinstance(algorithm, str):
        raise ValueError(f"Algoritmo nao suportado: {algorithm!r}.")
    try:
        construtor = ALGORITHMS[algorithm.upper().replace("-", "")]
    except KeyError:
        raise ValueError(
            f"Algoritmo nao suportado: {algorithm!r}. Use {', '.join(sorted(ALGORITHMS))}."
        ) from None
    validate(digits, 30, algorithm)
    digest = hmac.new(
        bytes(key), struct.pack(">Q", counter), construtor
    ).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(binary % (10**digits)).zfill(digits)


def totp(
    key: bytes,
    timestamp: float | None = None,
    digits: int = 6,
    period: int = 30,
    algorithm: str = "SHA1",
) -> str:
    """RFC 6238: HOTP do contador derivado do tempo."""
    validate(digits, period, algorithm)
    now = time.time() if timestamp is None else timestamp
    if isinstance(now, bool) or not isinstance(now, (int, float)):
        raise ValueError(f"Timestamp invalido: {timestamp!r}.")
    return hotp(key, int(now) // period, digits, algorithm)


def seconds_remaining(period: int = 30, timestamp: float | None = None) -> int:
    if isinstance(period, bool) or not isinstance(period, int) or not 1 <= period <= MAX_PERIOD:
        raise ValueError(
            f"`period` deve ser um inteiro entre 1 e {MAX_PERIOD} (recebido {period!r})."
        )
    now = time.time() if timestamp is None else timestamp
    if isinstance(now, bool) or not isinstance(now, (int, float)):
        raise ValueError(f"Timestamp invalido: {timestamp!r}.")
    return period - (int(now) % period)


@dataclass(frozen=True)
class Account:
    """Uma conta autenticadora extraida de uma URI otpauth://."""

    issuer: str
    name: str
    key: bytes
    digits: int = 6
    period: int = 30
    algorithm: str = "SHA1"

    @property
    def label(self) -> str:
        return f"{self.issuer}:{self.name}" if self.issuer else self.name

    def code(self, timestamp: float | None = None) -> str:
        return totp(self.key, timestamp, self.digits, self.period, self.algorithm)


def _inteiro_da_query(query: dict, campo: str, padrao: int) -> int:
    """Le um campo inteiro da query, com erro em portugues em vez de ValueError cru."""
    valores = query.get(campo, [""])
    bruto = (valores[0] if valores else "") or ""
    if not isinstance(bruto, str):
        raise ValueError(f"O campo `{campo}` deve ser um numero inteiro (recebido {bruto!r}).")
    bruto = bruto.strip()
    if not bruto:
        return padrao
    if not re.fullmatch(r"[+-]?\d+", bruto):
        raise ValueError(
            f"O campo `{campo}` deve ser um numero inteiro (recebido {bruto!r})."
        )
    try:
        return int(bruto)
    except ValueError:
        raise ValueError(
            f"O campo `{campo}` deve ser um numero inteiro (recebido {bruto!r})."
        ) from None


def parse_uri(uri: str) -> Account:
    """Le a URI otpauth://totp/... no formato usado por Google/Authy/1Password."""
    if not isinstance(uri, str):
        raise ValueError(f"URI invalida: esperado texto, recebido {type(uri).__name__}.")
    if len(uri) > MAX_URI_CHARS:
        raise ValueError(f"URI longa demais ({len(uri)} caracteres, maximo {MAX_URI_CHARS}).")
    parsed = urlparse(uri.strip())
    if parsed.scheme.lower() != "otpauth":
        raise ValueError(f"URI invalida (esperado otpauth://, recebido {parsed.scheme or 'vazio'}://)")

    kind = parsed.netloc.lower()
    if kind != "totp":
        raise ValueError(f"Tipo {kind or 'desconhecido'} nao suportado. Use totp.")

    query = parse_qs(parsed.query)
    if "secret" not in query or not query["secret"] or not query["secret"][0]:
        raise ValueError("A URI nao contem o parametro `secret`.")

    algoritmo_bruto = (query.get("algorithm", ["SHA1"])[0] or "SHA1")
    if not isinstance(algoritmo_bruto, str):
        raise ValueError(f"Algoritmo nao suportado: {algoritmo_bruto!r}.")
    algorithm = algoritmo_bruto.upper().replace("-", "")
    digits = _inteiro_da_query(query, "digits", 6)
    period = _inteiro_da_query(query, "period", 30)
    validate(digits, period, algorithm)

    # O rotulo segue "Issuer:NomeDaConta" (RFC 4226 / Google Authenticator).
    # Sem ":", o rotulo e apenas o nome da conta e o issuer vem so do parametro.
    # Limite de tamanho evita label gigante (ex.: QR malicioso de KBs) travar a UI.
    label = unquote(parsed.path).lstrip("/")[:MAX_LABEL_CHARS]
    label_issuer, sep, name = label.partition(":")
    emissor_bruto = (query.get("issuer", [""])[0] if query.get("issuer") else "") or ""
    if not isinstance(emissor_bruto, str):
        raise ValueError(f"Issuer invalido: {emissor_bruto!r}.")
    issuer = (emissor_bruto or (label_issuer if sep else "")).strip()[:MAX_LABEL_CHARS]
    nome = (name if sep else label).strip()[:MAX_LABEL_CHARS]
    if not nome:
        raise ValueError("A URI nao contem um nome de conta.")

    return Account(
        issuer=issuer,
        name=nome,
        key=decode_secret(query["secret"][0]),
        digits=digits,
        period=period,
        algorithm=algorithm,
    )


def from_secret(secret: str, digits: int = 6, period: int = 30, algorithm: str = "SHA1") -> Account:
    """Monta uma conta a partir do segredo Base32, sem os demais parametros."""
    if not isinstance(algorithm, str):
        raise ValueError(f"Algoritmo nao suportado: {algorithm!r}.")
    algorithm = algorithm.upper().replace("-", "")
    validate(digits, period, algorithm)
    return Account(
        issuer="",
        name="conta",
        key=decode_secret(secret),
        digits=digits,
        period=period,
        algorithm=algorithm,
    )
