"""Testes do cofre com DPAPI. Execute com: python test_cofre.py

Cada teste usa um diretorio temporario proprio, entao nada toca no cofre real
de quem roda. Em sistema sem DPAPI os testes sao ignorados.
"""

from __future__ import annotations

import base64
import json
import os
import tempfile
import unittest.mock
from contextlib import contextmanager
from pathlib import Path

from opentopt.cofre import (
    CABECALHO,
    Cofre,
    CofreAlterado,
    CofreInacessivel,
    ErroDoCofre,
    MAGIC,
    MAGIC_LEGADO,
    MARCADOR,
    MARCADOR_LEGADO,
    RESERVADO,
    VERSAO,
    VERSAO_LEGADO,
    caminho_antigo,
    caminho_padrao,
    caminho_respaldo,
    conta_de_dict,
    conta_para_dict,
    decifrar,
    disponivel,
    indice_de,
    proteger,
)
from opentopt.totp import parse_uri

SE_DISPONIVEL = disponivel()

CONTA_URI = "otpauth://totp/ACME%20Co:joao@acme.com?secret=JBSWY3DPEHPK3PXP&issuer=ACME%20Co"


@contextmanager
def cofre_de_teste():
    """Diretorio temporario isolado, com um Cofre pronto dentro dele."""
    with tempfile.TemporaryDirectory() as pasta:
        yield Cofre(Path(pasta) / "cofre.dat")


def conta_de_teste(uri: str = CONTA_URI):
    return parse_uri(uri)


def _pular():
    if not SE_DISPONIVEL:
        print("AVISO: DPAPI indisponivel, pulando os testes de cofre.")
        return True
    return False


def test_disponivel() -> None:
    """O DPAPI responde nesta maquina (ou o teste e pulado)."""
    assert isinstance(disponivel(), bool)
    if not disponivel():
        print("AVISO: DPAPI indisponivel, testes de cifra pulados.")
        return
    assert disponivel() is True
    print("ok  DPAPI disponivel")


def test_cifrar_e_decifrar() -> None:
    """Proteger/decifrar faz round-trip e nao deixa o texto vazar."""
    if _pular():
        return
    segredo = b"JBSWY3DPEHPK3PXP conta de teste com acento"
    protegido = proteger(segredo)

    assert protegido != segredo
    assert segredo not in protegido
    assert decifrar(protegido) == segredo
    print("ok  cifrar e decifrar fazem round-trip")


def test_cipher_determinismo_e_nao() -> None:
    """Cada cifragem usa um IV novo, entao proteger duas vezes difere."""
    if _pular():
        return
    assert proteger(b"mesma coisa") != proteger(b"mesma coisa")
    assert decifrar(proteger(b"mesma coisa")) == b"mesma coisa"
    print("ok  cifrar nao e deterministico (IV novo a cada vez)")


def test_decifrar_lixo_falha() -> None:
    """Bytes que nao vieram do DPAPI sao recusados, nao interpretados."""
    if _pular():
        return
    try:
        decifrar(b"isto nao e um blob do DPAPI, sao bytes soltos")
    except CofreInacessivel:
        pass
    else:
        raise AssertionError("deveria ter recusado lixo")

    # Um blob adulterado tambem tem de falhar.
    adulterado = bytearray(proteger(b"conteudo"))
    adulterado[-1] ^= 0xFF
    try:
        decifrar(bytes(adulterado))
    except CofreInacessivel:
        pass
    else:
        raise AssertionError("deveria ter recusado blob adulterado")
    print("ok  decifrar recusa lixo e adulteracao")


def test_serializacao_da_conta() -> None:
    """Conta vira dict e volta identica, com o segredo em Base32."""
    conta = conta_de_teste()
    dados = conta_para_dict(conta)

    assert dados["secret"] == "JBSWY3DPEHPK3PXP"
    assert "=" not in dados["secret"]
    assert not isinstance(dados["secret"], bytes)
    assert conta_de_dict(dados) == conta
    print("ok  serializacao da conta faz round-trip")


def test_serializacao_preserva_parametros() -> None:
    """digits, period e algorithm sobrevivem a ida e volta."""
    conta = parse_uri("otpauth://totp/Banco:x?secret=MFRGGZDFMZTWQ2LK"
                      "&digits=8&period=60&algorithm=SHA512")
    volta = conta_de_dict(conta_para_dict(conta))
    assert volta == conta
    assert (volta.digits, volta.period, volta.algorithm) == (8, 60, "SHA512")
    print("ok  parametros sobrevivem a serializacao")


def test_conta_de_dict_rejeita_arquivo_adulterado() -> None:
    """Campos invalidos no arquivo viram CofreAlterado, nao estourao depois."""
    casos = [
        ({"issuer": "A"}, "sem secret"),
        ({"secret": ""}, "secret vazio"),
        ({"secret": "JBSWY3DPEHPK3PXP", "period": 0}, "period zero"),
        ({"secret": "JBSWY3DPEHPK3PXP", "digits": 99}, "digits fora da faixa"),
        ({"secret": "JBSWY3DPEHPK3PXP", "algorithm": "MD5"}, "algoritmo inexistente"),
        ({"secret": "Add account"}, "segredo que nao e Base32"),
        ("apenas uma string", "tipo errado"),
    ]
    for dados, descricao in casos:
        try:
            conta_de_dict(dados)
        except CofreAlterado:
            continue
        raise AssertionError(f"deveria ter rejeitado ({descricao}): {dados!r}")
    print("ok  conta_de_dict rejeita arquivo adulterado")


def test_indice_de() -> None:
    """Busca por rotulo acha conta existente e ignora as outras."""
    a = parse_uri("otpauth://totp/A:um?secret=JBSWY3DPEHPK3PXP")
    b = parse_uri("otpauth://totp/B:dois?secret=KRSXG5CTMVRXEZLU")
    c = parse_uri("otpauth://totp/C:tres?secret=MFRGGZDFMZTWQ2LK")

    assert indice_de([a, b, c], b) == 1
    assert indice_de([a, b, c], c) == 2
    assert indice_de([a, b], c) == -1
    assert indice_de([], a) == -1
    print("ok  indice_de acha pelo rotulo")


def test_cofre_inexistente_devolve_vazio() -> None:
    """Antes da primeira gravacao, carregar devolve lista vazia."""
    with cofre_de_teste() as cofre:
        assert cofre.existe is False
        assert cofre.carregar() == []
    print("ok  cofre inexistente devolve lista vazia")


def test_salvar_e_carregar_round_trip() -> None:
    """Contas voltam identicas e os códigos continuam iguais."""
    if _pular():
        return
    contas = [
        parse_uri(CONTA_URI),
        parse_uri("otpauth://totp/GitHub:u@github.com?secret=GEZDGNBVGY3TQOJQ"
                  "&issuer=GitHub&digits=8"),
        parse_uri("otpauth://totp/Ação:símbolo?secret=MFRGGZDFMZTWQ2LK&period=60"),
    ]
    with cofre_de_teste() as cofre:
        cofre.salvar(contas)
        assert cofre.existe is True

        voltadas = cofre.carregar()
        assert voltadas == contas, "as contas voltaram diferentes"
        assert [c.label for c in voltadas] == [c.label for c in contas], "a ordem mudou"
        for original, voltou in zip(contas, voltadas):
            assert voltou.code() == original.code()
    print("ok  salvar e carregar fazem round-trip")


def test_segredo_nao_aparece_no_arquivo() -> None:
    """Nem o segredo nem o emissor ficam legiveis no cofre."""
    if _pular():
        return
    conta = parse_uri("otpauth://totp/ACME%20Co:joao@acme.com?secret=JBSWY3DPEHPK3PXP&issuer=ACME%20Co")
    with cofre_de_teste() as cofre:
        cofre.salvar([conta])
        bruto = cofre.caminho.read_bytes()

        assert b"JBSWY3DPEHPK3PXP" not in bruto
        assert b"ACME" not in bruto
        assert b"joao@acme.com" not in bruto
        assert MARCADOR.encode() not in bruto, "o marcador deveria estar cifrado"
        # O cabecalho e o unico trecho legivel, e nao diz o que e.
        assert bruto[: len(MAGIC)] == MAGIC
        assert len(bruto) > CABECALHO
    print("ok  segredo, emissor, conta e marcador nao vazam no arquivo")


def test_arquivo_nao_e_texto() -> None:
    """O cofre nao pode ser aberto por um editor de texto."""
    if _pular():
        return
    with cofre_de_teste() as cofre:
        cofre.salvar([conta_de_teste()])
        bruto = cofre.caminho.read_bytes()
        try:
            bruto.decode("utf-8")
        except UnicodeDecodeError:
            pass
        else:
            raise AssertionError("o cofre nao deveria ser texto valido em utf-8")
    print("ok  arquivo binario, nao legivel como texto")


def test_cabecalho_tem_o_tamanho_certo() -> None:
    """O cabecalho fixo deixa o payload no resto do arquivo."""
    if _pular():
        return
    assert len(MAGIC) + 1 + 1 + 2 == CABECALHO == 8
    with cofre_de_teste() as cofre:
        cofre.salvar([conta_de_teste()])
        bruto = cofre.caminho.read_bytes()
        assert bruto[4] == VERSAO
        # O que sobra depois do cabecalho e exatamente um blob do DPAPI.
        assert decifrar(bruto[CABECALHO:])
    print("ok  cabecalho de 8 bytes, resto e o blob cifrado")


def test_assinatura_errada_e_recusada() -> None:
    """Um arquivo que nao comeca com OTTP (nem KEEZ legado) nao e cofre."""
    if _pular():
        return
    with cofre_de_teste() as cofre:
        cofre.salvar([conta_de_teste()])
        bruto = bytearray(cofre.caminho.read_bytes())
        bruto[0:4] = b"XXXX"
        cofre.caminho.write_bytes(bytes(bruto))

        try:
            cofre.carregar()
        except CofreAlterado as exc:
            assert "OpenTOTP" in str(exc), exc
        else:
            raise AssertionError("deveria ter recusado assinatura errada")
    print("ok  assinatura errada e recusada")


def test_marcador_interno_ausente_e_recusado() -> None:
    """Cifrado pelo DPAPI, mas sem o marcador do OpenTOTP, e recusado.

    E o caso do arquivo de outro programa que usa o mesmo cofre: decifra, mas
    o app nao deve aceitar como se fosse um cofre dele.
    """
    if _pular():
        return
    with cofre_de_teste() as cofre:
        falso = json.dumps({"app": "outro-app", "contas": []}).encode("utf-8")
        cofre.caminho.parent.mkdir(parents=True, exist_ok=True)
        cofre.caminho.write_bytes(MAGIC + bytes([VERSAO, 0]) + b"\x00\x00" + proteger(falso))

        try:
            cofre.carregar()
        except CofreAlterado as exc:
            assert "assinatura interna" in str(exc), exc
        else:
            raise AssertionError("deveria ter recusado o marcador errado")
    print("ok  marcador interno ausente e recusado")


def test_arquivo_truncado() -> None:
    """Cabeçalho sem payload é arquivo corrompido, nao cofre vazio."""
    if _pular():
        return
    with cofre_de_teste() as cofre:
        cofre.salvar([conta_de_teste()])
        cofre.caminho.write_bytes(cofre.caminho.read_bytes()[:CABECALHO])
        try:
            cofre.carregar()
        except CofreAlterado as exc:
            assert "truncado" in str(exc), exc
        else:
            raise AssertionError("deveria ter detectado arquivo truncado")
    print("ok  arquivo truncado e detectado")


def test_formato_antigo_e_migrado() -> None:
    """Um cofre.json das versoes anteriores continua legivel."""
    if _pular():
        return
    conta = conta_de_teste()
    with cofre_de_teste() as cofre:
        antigo = caminho_antigo(cofre.caminho)
        conteudo = json.dumps({"contas": [conta_para_dict(conta)]}).encode("utf-8")
        antigo.write_text(json.dumps({
            "versao": VERSAO_LEGADO,
            "protecao": "dpapi",
            "contas": base64.b64encode(proteger(conteudo)).decode("ascii"),
        }), encoding="utf-8")

        assert cofre.existe is False
        assert cofre.carregar() == [conta], "o cofre antigo deveria ser lido"

        # E a proxima gravacao ja sai no formato novo.
        cofre.salvar(cofre.carregar())
        assert cofre.existe is True
        assert cofre.caminho.read_bytes()[: len(MAGIC)] == MAGIC
        assert cofre.carregar() == [conta]
    print("ok  cofre do formato antigo e lido e migrado")


def test_respaldo_e_versao_anterior() -> None:
    """A segunda gravacao guarda a anterior em .bak, antes de sobrescrever."""
    if _pular():
        return
    primeira = parse_uri("otpauth://totp/Primeira:a?secret=JBSWY3DPEHPK3PXP")
    segunda = parse_uri("otpauth://totp/Segunda:b?secret=MFRGGZDFMZTWQ2LK")

    with cofre_de_teste() as cofre:
        cofre.salvar([primeira])
        assert not caminho_respaldo(cofre.caminho).exists(), "nao devia haver backup antes"

        cofre.salvar([segunda])
        assert caminho_respaldo(cofre.caminho).exists(), "faltou o .bak"

        # O .bak guarda a versao anterior, ainda cifrada.
        assert cofre.carregar() == [segunda]
        com_respaldo = Cofre(caminho_respaldo(cofre.caminho))
        assert com_respaldo.carregar() == [primeira]
    print("ok  segunda gravacao guarda a versao anterior em .bak")


def test_gravacao_e_atomica() -> None:
    """Nao sobra arquivo temporario e o destino e substituido de uma vez."""
    if _pular():
        return
    with cofre_de_teste() as cofre:
        cofre.salvar([conta_de_teste()])
        temporario = cofre.caminho.with_name(cofre.caminho.name + ".tmp")
        assert not temporario.exists(), "sobrou um .tmp"
        assert cofre.caminho.exists()
    print("ok  gravacao e atomica, sem arquivo temporario")


def test_json_corrompido() -> None:
    """JSON invalido vira CofreAlterado com mensagem util."""
    if _pular():
        return
    with cofre_de_teste() as cofre:
        cofre.caminho.parent.mkdir(parents=True, exist_ok=True)
        cofre.caminho.write_text("{isto nao e json", encoding="utf-8")
        try:
            cofre.carregar()
        except CofreAlterado as exc:
            assert cofre.caminho.name in str(exc)
        else:
            raise AssertionError("deveria ter detectado JSON corrompido")
    print("ok  JSON corrompido vira CofreAlterado")


def test_versao_desconhecida() -> None:
    """Cofre de outra versao do app e recusado em vez de ser lido errado."""
    if _pular():
        return
    with cofre_de_teste() as cofre:
        cofre.salvar([conta_de_teste()])
        bruto = bytearray(cofre.caminho.read_bytes())
        bruto[len(MAGIC)] = 99
        cofre.caminho.write_bytes(bytes(bruto))

        try:
            cofre.carregar()
        except CofreAlterado as exc:
            assert "99" in str(exc), exc
        else:
            raise AssertionError("deveria ter recusado a versao 99")
    print("ok  versao desconhecida e recusada")


def test_legado_com_versao_desconhecida() -> None:
    """O formato antigo tambem confere a versao antes de tentar decifrar."""
    if _pular():
        return
    with cofre_de_teste() as cofre:
        antigo = caminho_antigo(cofre.caminho)
        antigo.write_text(json.dumps({"versao": 42, "protecao": "dpapi",
                                      "contas": "aGk="}), encoding="utf-8")
        try:
            cofre.carregar()
        except CofreAlterado as exc:
            assert "42" in str(exc), exc
        else:
            raise AssertionError("deveria ter recusado a versao 42")
    print("ok  versao desconhecida no formato antigo e recusada")


def test_legado_incompleto() -> None:
    """JSON antigo sem `contas` vira CofreAlterado."""
    if _pular():
        return
    with cofre_de_teste() as cofre:
        caminho_antigo(cofre.caminho).write_text(json.dumps({"versao": VERSAO}),
                                                encoding="utf-8")
        try:
            cofre.carregar()
        except CofreAlterado:
            pass
        else:
            raise AssertionError("deveria ter recusado JSON sem `contas`")
    print("ok  formato antigo incompleto e recusado")


def test_json_no_arquivo_novo_e_recusado() -> None:
    """Um JSON no lugar do .dat aponta o caminho, em vez de falhar seco."""
    if _pular():
        return
    with cofre_de_teste() as cofre:
        cofre.caminho.parent.mkdir(parents=True, exist_ok=True)
        cofre.caminho.write_text(json.dumps({"protecao": "dpapi"}), encoding="utf-8")
        try:
            cofre.carregar()
        except CofreAlterado as exc:
            assert "formato antigo" in str(exc), exc
        else:
            raise AssertionError("deveria ter avisado do formato antigo")
    print("ok  JSON no .dat aponta o formato antigo")


def test_json_corrompido() -> None:
    """JSON invalido no formato antigo vira CofreAlterado com mensagem util."""
    if _pular():
        return
    with cofre_de_teste() as cofre:
        caminho_antigo(cofre.caminho).write_text("{isto nao e json", encoding="utf-8")
        try:
            cofre.carregar()
        except CofreAlterado as exc:
            assert "cofre.json" in str(exc), exc
        else:
            raise AssertionError("deveria ter detectado JSON corrompido")
    print("ok  JSON corrompido vira CofreAlterado")


def test_caminho_padrao_usa_variavel_de_ambiente() -> None:
    """OPENTOPT_DIR redireciona o cofre, para os testes nao tocarem no real."""
    with unittest.mock.patch.dict(os.environ, {"OPENTOPT_DIR": r"C:\tmp\opentopt"}):
        caminho = caminho_padrao()
        # Com OPENTOPT_DIR o arquivo vai direto na pasta, sem a subpasta OpenTOTP.
        assert caminho.name == "cofre.dat"
        assert caminho.parent.name == "opentopt"

    # Variavel legada continua redirecionando instalacoes antigas.
    with unittest.mock.patch.dict(os.environ, {"OPENTOPT_DIR": "", "KEEZ_DIR": r"C:\tmp\keez"}):
        assert caminho_padrao().parent.name == "keez"

    with unittest.mock.patch.dict(os.environ, {}, clear=True):
        assert caminho_padrao().name == "cofre.dat"
        assert caminho_padrao().parent.name == "OpenTOTP"
    print("ok  caminho_padrao respeita OPENTOPT_DIR")


def test_caminho_padrao_aponta_para_area_do_usuario() -> None:
    """Sem OPENTOPT_DIR, o cofre fica em LOCALAPPDATA, nao na pasta do projeto."""
    with unittest.mock.patch.dict(os.environ, {}, clear=True):
        with unittest.mock.patch.dict(os.environ, {"LOCALAPPDATA": r"C:\Users\teste\AppData\Local"}):
            caminho = caminho_padrao()
    assert caminho.parent.name == "OpenTOTP"
    assert caminho.name.endswith(".dat")
    assert "AppData" in str(caminho)
    print("ok  caminho_padrao fica em LOCALAPPDATA")


def test_nome_do_arquivo_nao_parece_configuracao() -> None:
    """O arquivo nao se chama .json nem .ini: nao convida being aberto."""
    with unittest.mock.patch.dict(os.environ, {}, clear=True):
        nome = caminho_padrao().name
    assert nome == "cofre.dat"
    assert not nome.endswith((".json", ".txt", ".ini", ".cfg", ".xml"))
    print("ok  extensao .dat nao convida editor de texto")


def test_erros_herdam_de_erro_do_cofre() -> None:
    """Todas as falhas sao ErroDoCofre, para o chamador tratar em um so lugar."""
    for classe in (CofreAlterado, CofreInacessivel):
        assert issubclass(classe, ErroDoCofre)
    print("ok  erros herdam de ErroDoCofre")


def test_cofre_vazio_apos_salvar_lista_vazia() -> None:
    """Salvar lista vazia apaga as contas, sem deixar o cofre invalido."""
    if _pular():
        return
    with cofre_de_teste() as cofre:
        cofre.salvar([conta_de_teste()])
        assert len(cofre.carregar()) == 1
        cofre.salvar([])
        assert cofre.carregar() == []
        assert cofre.existe is True
    print("ok  salvar lista vazia limpa o cofre")


def test_cofre_legado_keez_v1_e_lido_e_migrado() -> None:
    """Cofre gravado com o nome e versao anteriores e lido e regravado em v2."""
    if _pular():
        return
    conta = conta_de_teste()
    payload = json.dumps(
        {"app": MARCADOR_LEGADO, "contas": [conta_para_dict(conta)]}
    ).encode("utf-8")
    with cofre_de_teste() as cofre:
        cofre.caminho.parent.mkdir(parents=True, exist_ok=True)
        cofre.caminho.write_bytes(
            MAGIC_LEGADO + bytes([VERSAO_LEGADO, 0]) + RESERVADO + proteger(payload)
        )
        assert cofre.carregar() == [conta]

        cofre.salvar([conta])
        bruto = cofre.caminho.read_bytes()
        assert bruto[:4] == MAGIC and bruto[4] == VERSAO
        assert cofre.carregar() == [conta]
    print("ok  cofre KEEZ v1 e lido e migrado para OpenTOTP v2")


def test_cofre_legado_no_diretorio_antigo_e_migrado() -> None:
    """Instalacao anterior e encontrada em LOCALAPPDATA/KEEZ e migrada."""
    if _pular():
        return
    conta = conta_de_teste()
    with tempfile.TemporaryDirectory() as raiz:
        antiga = Path(raiz) / "KEEZ" / "cofre.dat"
        antiga.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(
            {"app": MARCADOR_LEGADO, "contas": [conta_para_dict(conta)]}
        ).encode("utf-8")
        antiga.write_bytes(
            MAGIC_LEGADO + bytes([VERSAO_LEGADO, 0]) + RESERVADO + proteger(payload)
        )
        com_env = {"LOCALAPPDATA": raiz, "OPENTOPT_DIR": "", "KEEZ_DIR": ""}
        with unittest.mock.patch.dict(os.environ, com_env):
            novo = caminho_padrao()
            assert novo.parent.name == "OpenTOTP"
            cofre = Cofre(novo)
            assert cofre.carregar() == [conta]
            cofre.salvar([conta])
            assert cofre.carregar() == [conta]
            assert novo.read_bytes()[:4] == MAGIC
    print("ok  cofre no diretorio KEEZ e migrado para OpenTOTP")


def main() -> int:
    testes = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    falhas = 0
    for teste in testes:
        try:
            teste()
        except AssertionError as exc:
            falhas += 1
            print(f"FALHOU  {teste.__name__}: {exc}")
    total = len(testes)
    if _pular():
        total -= 1
    print(f"\n{total - falhas}/{total} testes passaram.")
    return 1 if falhas else 0


if __name__ == "__main__":
    raise SystemExit(main())
