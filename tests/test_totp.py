"""Testes do nucleo TOTP. Execute com: python test_totp.py"""

from opentopt.totp import ALGORITHMS, decode_secret, from_secret, hotp, parse_uri, totp, validate

# Vetores de teste oficiais da RFC 6238 (Anexo B).
# Seeds: 20 bytes (SHA1), 32 bytes (SHA256), 64 bytes (SHA512).
SEED_SHA1 = "12345678901234567890"
SEED_SHA256 = "12345678901234567890123456789012"
SEED_SHA64 = "1234567890123456789012345678901234567890123456789012345678901234"

VETORES = {
    "SHA1": [
        (59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
        (1234567890, "89005924"), (2000000000, "69279037"), (20000000000, "65353130"),
    ],
    "SHA256": [
        (59, "46119246"), (1111111109, "68084774"), (1111111111, "67062674"),
        (1234567890, "91819424"), (2000000000, "90698825"), (20000000000, "77737706"),
    ],
    "SHA512": [
        (59, "90693936"), (1111111109, "25091201"), (1111111111, "99943326"),
        (1234567890, "93441116"), (2000000000, "38618901"), (20000000000, "47863826"),
    ],
}

TIMESTAMPS = [59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000]


def test_rfc6238() -> None:
    """O codigo bate com a RFC 6238 para os tres algoritmos."""
    import base64

    for algoritmo, seed in (
        ("SHA1", SEED_SHA1), ("SHA256", SEED_SHA256), ("SHA512", SEED_SHA64),
    ):
        key = decode_secret(base64.b32encode(seed.encode()).decode())
        for (t, esperado) in VETORES[algoritmo]:
            obtido = totp(key, timestamp=t, digits=8, algorithm=algoritmo)
            assert obtido == esperado, f"{algoritmo} t={t}: {obtido} != {esperado}"
    print("ok  vetores RFC 6238 (SHA1, SHA256, SHA512)")


def test_secrets_com_padding_e_espacos() -> None:
    """Segredos vem Base32 com ou sem '=' e podem ter espacos."""
    esperado = decode_secret("JBSWY3DPEHPK3PXP")
    for variante in (
        "JBSWY3DPEHPK3PXP",
        "jbsw y3dp ehpk 3pxp",
        "JBSWY3DPEHPK3PXP========",
    ):
        assert decode_secret(variante) == esperado
    print("ok  normalizacao do segredo Base32")


def test_rfc4226_hotp() -> None:
    """Os 6 primeiros HOTP da RFC 4226 (seed de 20 bytes)."""
    import base64

    key = decode_secret(base64.b32encode(SEED_SHA1.encode()).decode())
    esperado = ["755224", "287082", "359152", "969429", "338314", "254676"]
    obtido = [hotp(key, c) for c in range(6)]
    assert obtido == esperado, f"{obtido} != {esperado}"
    print("ok  vetores RFC 4226 (HOTP)")


def test_periodo_alterado() -> None:
    """Contadores mudam conforme o periodo."""
    key = decode_secret("JBSWY3DPEHPK3PXP")
    # t=59 cai no contador 1 para period=30 e no contador 0 para period=60.
    assert totp(key, timestamp=59, period=30) == hotp(key, 1)
    assert totp(key, timestamp=59, period=60) == hotp(key, 0)
    print("ok  divisao por periodo")


def test_parse_uri_completa() -> None:
    """Extrai issuer, conta, algoritmo, digitos e periodo."""
    conta = parse_uri(
        "otpauth://totp/ACME%20Co:joao@acme.com"
        "?secret=JBSWY3DPEHPK3PXP&issuer=ACME%20Co&algorithm=SHA256&digits=8&period=60"
    )
    assert conta.issuer == "ACME Co"
    assert conta.name == "joao@acme.com"
    assert conta.label == "ACME Co:joao@acme.com"
    assert (conta.algorithm, conta.digits, conta.period) == ("SHA256", 8, 60)
    print("ok  parse de URI completa")


def test_parse_uri_variacoes() -> None:
    """Rotulos com e sem issuer; issuer so no parametro."""
    so_param = parse_uri("otpauth://totp/joao@acme.com?secret=JBSWY3DPEHPK3PXP&issuer=ACME")
    assert (so_param.issuer, so_param.name) == ("ACME", "joao@acme.com")

    so_prefixo = parse_uri("otpauth://totp/GitHub:user?secret=JBSWY3DPEHPK3PXP")
    assert (so_prefixo.issuer, so_prefixo.name) == ("GitHub", "user")

    sem_issuer = parse_uri("otpauth://totp/so-conta?secret=JBSWY3DPEHPK3PXP")
    assert sem_issuer.issuer == "" and sem_issuer.name == "so-conta"
    assert sem_issuer.label == "so-conta"
    print("ok  variacoes de rotulo e issuer")


def test_parametros_padrao() -> None:
    """Ausencia de parametros assume 6 digitos, 30s e SHA1."""
    conta = parse_uri("otpauth://totp/App?secret=JBSWY3DPEHPK3PXP")
    assert (conta.digits, conta.period, conta.algorithm) == (6, 30, "SHA1")
    assert len(conta.code()) == 6
    print("ok  parametros padrao")


def test_algoritmo_com_hifen() -> None:
    """O Google emite `algorithm=SHA1`;SHA-256 tambem deve funcionar."""
    conta = parse_uri("otpauth://totp/App?secret=JBSWY3DPEHPK3PXP&algorithm=SHA-256")
    assert conta.algorithm == "SHA256"
    print("ok  normalizacao do algoritmo")


def test_uri_invalidas() -> None:
    """Entradas invalidas levantam ValueError com mensagem util."""
    casos = [
        ("https://exemplo.com", "otpauth"),
        ("otpauth://hotp/App?secret=JBSWY3DPEHPK3PXP", "hotp"),
        ("otpauth://totp/App", "secret"),
        ("otpauth://totp/App?secret=@@@", "Base32"),
        ("otpauth://totp/App?secret=JBSWY3DPEHPK3PXP&digits=99", "digits"),
        ("otpauth://totp/App?secret=JBSWY3DPEHPK3PXP&algorithm=MD5", "Algoritmo"),
    ]
    for uri, esperado in casos:
        try:
            parse_uri(uri)
        except ValueError as exc:
            assert esperado.lower() in str(exc).lower(), f"{uri} -> {exc}"
        else:
            raise AssertionError(f"deveria ter falhado: {uri}")
    print("ok  rejeicao de URIs invalidas")


def test_from_secret() -> None:
    """Monta conta a partir do segredo Base32 puro."""
    conta = from_secret("jbswy3dpehpk3pxp")
    assert len(conta.code()) == 6
    assert conta.key == decode_secret("JBSWY3DPEHPK3PXP")
    print("ok  construcao a partir do segredo")


def test_codigo_muda_ao_virar_o_periodo() -> None:
    """Dentro do mesmo periodo o codigo e estavel; ao virar, muda."""
    conta = from_secret("JBSWY3DPEHPK3PXP")
    inicio = conta.period * 1000  # multiplo exato do periodo
    assert conta.code(inicio) == conta.code(inicio + conta.period - 1)
    assert conta.code(inicio) != conta.code(inicio + conta.period)


def test_validacao_de_parametros() -> None:
    """Parametros fora da faixa sao rejeitados com ValueError."""
    casos = [
        (0, 30, "SHA1", "digits"),
        (11, 30, "SHA1", "digits"),
        (6.5, 30, "SHA1", "digits"),
        (6, 0, "SHA1", "period"),
        (6, -30, "SHA1", "period"),
        (6, 30, "MD5", "Algoritmo"),
    ]
    for digits, period, algoritmo, esperado in casos:
        try:
            validate(digits, period, algoritmo)
        except ValueError as exc:
            assert esperado.lower() in str(exc).lower(), f"{esperado} ausente em: {exc}"
        else:
            raise AssertionError(f"deveria ter falhado: {digits}/{period}/{algoritmo}")

    validate(10, 60, "sha512")  # limites validos, algoritmo case-insensitive
    print("ok  validacao de parametros")


def test_validacao_no_from_secret() -> None:
    """from_secret tambem valida antes de montar a conta."""
    for kwargs in ({"digits": 99}, {"period": 0}, {"algorithm": "MD5"}):
        try:
            from_secret("JBSWY3DPEHPK3PXP", **kwargs)
        except ValueError:
            pass
        else:
            raise AssertionError(f"deveria ter falhado: {kwargs}")
    print("ok  validacao em from_secret")


def test_algoritmos_expostos() -> None:
    """Os tres algoritmos da RFC sao suportados."""
    assert set(ALGORITHMS) == {"SHA1", "SHA256", "SHA512"}
    print("ok  algoritmos suportados")


def test_algoritmo_minusculo_nao_quebra() -> None:
    """Um arquivo gravado com "sha1" minusculo nao pode dar KeyError no hotp."""
    from opentopt.totp import Account, ALGORITHMS, hotp, parse_uri, totp

    chave = decode_secret("JBSWY3DPEHPK3PXP")
    for minusculo in ("sha1", "sha256", "sha512"):
        if minusculo not in {a.lower() for a in ALGORITHMS}:
            continue
        assert hotp(chave, 1, algorithm=minusculo) == hotp(chave, 1, algorithm=minusculo.upper())
        assert totp(chave, timestamp=59, algorithm=minusculo) == totp(
            chave, timestamp=59, algorithm=minusculo.upper()
        )

    # Uma conta montada direto, sem passar pelo normalizador do parse_uri.
    conta = Account("Banco", "c", chave, 6, 30, "sha1")
    assert len(conta.code()) == 6

    assert parse_uri("otpauth://totp/A?secret=JBSWY3DPEHPK3PXP&algorithm=sha-256").algorithm == "SHA256"
    print("ok  algoritmo minusculo e normalizado")


def _rejeitado(funcao, valor: str) -> bool:
    """True se `funcao(valor)` levantou ValueError, como esperado."""
    try:
        funcao(valor)
    except ValueError:
        return True
    return False


def test_base32_rejeita_texto_que_nao_e_base32() -> None:
    """Texto que nao e Base32 nao pode virar conta.

    Limite honesto: so da para rejeitar o que nao e Base32. Uma palavra que
    por acaso forma Base32 canonico ("OLAMUNDO", "AAAAAAAA") continua
    aceita, porque um segredo legitimo pode ser qualquer sequencia de bytes.
    """
    # "Add account" -> "ADDACCOUNT": tamanho valido, mas bits finais nao
    # canonicos. O round-trip e o que pega esse caso.
    for nao_base32 in ("Add account", "ADDACCOUNT", "user@exemplo.com", "conta 123"):
        if not _rejeitado(decode_secret, nao_base32):
            raise AssertionError(f"deveria ter rejeitado: {nao_base32!r}")

    # Caracteres fora do alfabeto Base32: 0, 1, 8 e 9 nao existem.
    for invalido in ("JBSWY3DPEHPK3PX0", "JBSWY3DPEHPK3PX1", "JBSWY3DPEHPK3PX8",
                     "JBSWY3DPEHPK3PX9", "abc!def"):
        if not _rejeitado(decode_secret, invalido):
            raise AssertionError(f"deveria ter rejeitado: {invalido!r}")

    # Comprimento que nao forma Base32 valido.
    for curto in ("JBSW", "JBSWY3DPEHPK3PXPA"):
        if not _rejeitado(decode_secret, curto):
            raise AssertionError(f"deveria ter rejeitado: {curto!r}")

    print("ok  Base32 rejeita texto que nao e Base32")


def test_segredos_validos_continuam_funcionando() -> None:
    """A validação nova não pode quebrar os segredos de verdade."""
    validos = [
        "JBSWY3DPEHPK3PXP",        # 10 bytes, o exemplo classico
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        "MFRGGZDFMZTWQ2LK",
        "JBSWY3DPEHPK3PXP========",  # com padding
        "jbsw y3dp ehpk 3pxp",       # minusculo e espacado
        "aaaaa",                     # Base32 legitimo de 3 bytes
        "OLAMUNDO",                  # palavra que por acaso e Base32 canonico
    ]
    for segredo in validos:
        chave = decode_secret(segredo)
        assert chave, segredo
        # E o round-trip precisa devolver a forma canonica.
        import base64 as _b64
        canonico = _b64.b32encode(chave).decode().rstrip("=")
        assert decode_secret(canonico) == chave
    print(f"ok  {len(validos)} segredos validos aceitos")


def test_uri_com_campos_nao_numericos() -> None:
    """digits=abc e period=xyz dão erro em português, não em inglês."""
    for uri, campo in (
        ("otpauth://totp/A?secret=JBSWY3DPEHPK3PXP&digits=abc", "digits"),
        ("otpauth://totp/A?secret=JBSWY3DPEHPK3PXP&period=xyz", "period"),
        ("otpauth://totp/A?secret=JBSWY3DPEHPK3PXP&digits=6.5", "digits"),
    ):
        try:
            parse_uri(uri)
        except ValueError as exc:
            mensagem = str(exc)
            assert campo in mensagem, mensagem
            assert "must be" not in mensagem and "invalid literal" not in mensagem, mensagem
        else:
            raise AssertionError(f"deveria ter falhado: {uri}")

    # Campo vazio continua caindo no padrao.
    assert parse_uri("otpauth://totp/A?secret=JBSWY3DPEHPK3PXP&digits=").digits == 6
    print("ok  campos nao numericos com erro em portugues")


def main() -> int:
    testes = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    falhas = 0
    for teste in testes:
        try:
            teste()
        except AssertionError as exc:
            falhas += 1
            print(f"FALHOU  {teste.__name__}: {exc}")
    print(f"\n{len(testes) - falhas}/{len(testes)} testes passaram.")
    return 1 if falhas else 0


if __name__ == "__main__":
    raise SystemExit(main())
