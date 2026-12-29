"""CLI do OpenTOTP: gera codigos TOTP a partir de QR Code, URL ou segredo."""

from __future__ import annotations

import argparse
import dataclasses
import sys
import time

from . import totp as totp_mod
from . import qr as qr_mod


def _build_account(args: argparse.Namespace) -> totp_mod.Account:
    """Resolve a conta a partir de imagem, URL ou segredo, conforme os argumentos.

    Os valores da URI tem prioridade; as flags --digits/--period/--algorithm
    so sobrescrevem quando informadas explicitamente.
    """
    if args.url:
        account = totp_mod.parse_uri(args.url)
    elif args.image:
        account = totp_mod.parse_uri(qr_mod.read_otpauth_text(args.image))
    elif args.secret:
        account = totp_mod.from_secret(
            args.secret,
            digits=args.digits if args.digits is not None else 6,
            period=args.period if args.period is not None else 30,
            algorithm=args.algorithm or "SHA1",
        )
        return account
    else:
        raise ValueError("Informe uma imagem de QR Code, --url ou --secret.")

    sobrescritas = {}
    if args.digits is not None:
        sobrescritas["digits"] = args.digits
    if args.period is not None:
        sobrescritas["period"] = args.period
    if args.algorithm is not None:
        sobrescritas["algorithm"] = args.algorithm.upper()

    if sobrescritas:
        totp_mod.validate(
            sobrescritas.get("digits", account.digits),
            sobrescritas.get("period", account.period),
            sobrescritas.get("algorithm", account.algorithm),
        )
        account = dataclasses.replace(account, **sobrescritas)
    return account


def _split(code: str) -> str:
    """Espaca o codigo no meio. Mesma formatacao usada pela interface grafica."""
    if len(code) <= 1:
        return code
    half = len(code) // 2
    return f"{code[:half]}  {code[half:]}"


def _bar(filled: int, total: int) -> str:
    """Barra de progresso, com fallback ASCII quando o console nao suporta Unicode."""
    encoding = getattr(sys.stdout, "encoding", None) or "ascii"
    try:
        "\u2588\u2591".encode(encoding)
        full, empty = "\u2588", "\u2591"
    except (UnicodeEncodeError, LookupError):
        full, empty = "#", "."
    return full * filled + empty * max(0, total - filled)


def _print_once(account: totp_mod.Account) -> None:
    code = account.code()
    remaining = totp_mod.seconds_remaining(account.period)
    print(f"\n  {account.label}")
    print(
        f"  {account.algorithm} | {account.digits} digitos | {account.period}s | "
        f"renova em {remaining:>2}s"
    )
    print(f"\n      {_split(code)}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="opentopt",
        description="Gerador de codigos TOTP (autenticador 2FA) via linha de comando.",
    )
    source = parser.add_argument_group("origem do segredo")
    source.add_argument("image", nargs="?", help="arquivo PNG/JPG com o QR Code")
    source.add_argument("--url", help='URI no formato "otpauth://totp/..."')
    source.add_argument("--secret", help="segredo Base32 direto (ex.: JBSWY3DPEHPK3PXP)")

    options = parser.add_argument_group("opcoes")
    options.add_argument("--digits", type=int, help="numero de digitos (padrao do QR: 6)")
    options.add_argument("--period", type=int, help="periodo em segundos (padrao do QR: 30)")
    options.add_argument(
        "--algorithm",
        choices=sorted(totp_mod.ALGORITHMS),
        help="algoritmo HMAC (padrao do QR: SHA1)",
    )
    options.add_argument(
        "--watch", action="store_true", help="atualiza a tela continuamente com a contagem"
    )

    args = parser.parse_args(argv)

    try:
        account = _build_account(args)
    except (ValueError, FileNotFoundError, OSError, RuntimeError) as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        return 1

    if not args.watch:
        _print_once(account)
        return 0

    # BUG: period=1 com barra de tamanho `period` imprimia "\r ... \n" 4x/s
    # para sempre; limita a barra e valida o periodo antes do laco.
    if account.period > 86400:
        print(f"Erro: periodo invalido ({account.period}s).", file=sys.stderr)
        return 1
    largura_barra = min(account.period, 60)
    try:
        while True:
            code = account.code()
            remaining = totp_mod.seconds_remaining(account.period)
            cheios = min(remaining, largura_barra)
            try:
                bar = _bar(cheios, largura_barra)
            except Exception:
                bar = ""
            sys.stdout.write(
                f"\r  {account.label[:80]}  {_split(code)}  [{bar}] {remaining:>2}s   "
            )
            sys.stdout.flush()
            time.sleep(0.25)
    except KeyboardInterrupt:
        print("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
