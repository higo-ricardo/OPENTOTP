"""Cofre de contas: um arquivo so, protegido pelo DPAPI do Windows.

O DPAPI (`CryptProtectData`) amarra o segredo a conta do Windows e a maquina.
E o mesmo modelo do Google Authenticator, que tambem amarra a chave ao
Android Keystore e ao iOS Keychain em vez de usar senha mestra.

O arquivo e um contêiner binário proprio, e nao um JSON legivel:

    ┌───────────────┬──────────────────────────────────┐
    │ 8 bytes       │  payload cifrado pelo DPAPI      │
    │ OTTP v2 flags │  (JSON das contas + marcador)    │
    └───────────────┴──────────────────────────────────┘

O cabecalho e o unico trecho legivel, e ele nao diz o que e. O que identifica
o arquivo como cofre do OpenTOTP — o marcador `app` — fica dentro do texto
cifrado, de modo que nada de fora mostra o que o arquivo guarda. Ao abrir, o
app exige os dois: cabecalho correto e marcador presente.

Cofres do nome anterior (KEEZ, versao 1) continuam sendo lidos e migrados
transparentemente para o novo cabecalho e marcador na primeira gravacao; o
mecanismo DPAPI e o envelope de 8 bytes nao mudam.

Tres consequencias que valem saber:

- O cofre **nao abre em outro PC nem em outra conta**. Para levar as contas a
  outro lugar, reescaneie os QR Codes originais dos servicos.
- **Nao existe senha para esquecer**, entao nao existe o modo de falha mais
  comum em 2FA, que e o usuario ficar trancado fora de tudo de uma vez.
- O cabecalho nao impede ninguem de decifrar: qualquer processo rodando com a
  sua conta Windows chama `CryptUnprotectData`. O formato proprio evita que
  outro programa *reconheça* o arquivo, nao que o *abra contra sua vontade*.

O segredo e gravado em Base32, que e o mesmo formato da URI e do botao
"Ver segredo". Como as DLLs sao carregadas sob demanda, este modulo importa
em qualquer sistema operacional; so `disponivel()` e falso fora do Windows.
"""

from __future__ import annotations

import base64
import binascii
import ctypes
import json
import os
import shutil
import time
from pathlib import Path
from typing import Any, Sequence

from .totp import Account, decode_secret, validate

VERSAO = 2
VERSAO_LEGADO = 1
MARCADOR = "opentopt"
MAGIC = b"OTTP"
# Compatibilidade de leitura com cofres gravados antes da renomeacao (KEEZ v1).
# Nao sao usados na gravacao: toda escrita ja sai no formato OpenTOTP v2.
MARCADOR_LEGADO = "keez"
MAGIC_LEGADO = b"KEEZ"
RESERVADO = b"\x00\x00"
CABECALHO = len(MAGIC) + 1 + 1 + len(RESERVADO)
DESCRICAO = b"OpenTOTP cofre de contas"

# Carregado sob demanda e guardado aqui, com os argtypes ja configurados.
_AMB: dict[str, Any] = {}


class ErroDoCofre(Exception):
    """Erro do cofre, com mensagem que o usuario pode entender."""


class PlataformaIncompativel(ErroDoCofre):
    """O DPAPI nao existe neste sistema."""


class CofreAlterado(ErroDoCofre):
    """O arquivo existe mas esta corrompido, truncado ou em outra versao."""


class CofreInacessivel(ErroDoCofre):
    """O Windows recusou decifrar o arquivo."""


# ---------------------------------------------------------------------- caminho


def caminho_padrao() -> Path:
    """`%LOCALAPPDATA%\\OpenTOTP\\cofre.dat`. `OPENTOPT_DIR` sobrescreve (testes).

    `KEEZ_DIR` e aceito como variavel legada, para nao quebrar automacoes que
    ainda apontam para o diretorio do nome anterior.
    """
    base = os.environ.get("OPENTOPT_DIR") or os.environ.get("KEEZ_DIR")
    if base:
        return Path(base) / "cofre.dat"

    raiz = os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_DATA_HOME")
    if not raiz:
        try:
            raiz = str(Path.home())
        except RuntimeError:
            # Sem LOCALAPPDATA, sem XDG e sem pasta de usuario: melhor gravar
            # junto do programa do que falhar com um erro dificil de entender.
            raiz = str(Path.cwd())
    return Path(raiz) / "OpenTOTP" / "cofre.dat"


def caminho_antigo(caminho: Path) -> Path:
    """O `cofre.json` das versoes anteriores, lido uma vez e migrado."""
    return caminho.with_suffix(".json")


def caminho_respaldo(caminho: Path) -> Path:
    return caminho.with_name(caminho.name + ".bak")


# ---------------------------------------------------------------------- DPAPI


def _ambiente() -> dict[str, Any]:
    """Carrega Crypt32/kernel32 e declara os argtypes. Feito uma vez so."""
    if _AMB:
        return _AMB

    try:
        import ctypes.wintypes as wintypes
    except (ImportError, ValueError) as exc:
        raise PlataformaIncompativel(
            "O cofre usa o DPAPI, que so existe no Windows. "
            "Sem ele, as contas continuam so em memoria, como antes."
        ) from exc

    try:
        ponte = None
        class Blob(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

        ponte = ctypes.POINTER(Blob)
        crypt32 = ctypes.WinDLL("Crypt32.dll", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
    except (OSError, AttributeError, ValueError) as exc:
        # BUG: antes, DLL ausente/corrompida (ex.: Wine sem Crypt32) deixava
        # OSError/AttributeError cru vazar; agora vira erro tratavel do cofre.
        raise PlataformaIncompativel(
            "O cofre usa o DPAPI, que nao esta disponivel neste sistema. "
            "Sem ele, as contas continuam so em memoria, como antes."
        ) from exc

    # CryptUnprotectData usa LPWSTR* no segundo parametro, nao um Blob: deixar
    # como void* evita passar lixo no lugar e faz o erro aparecer na hora.
    crypt32.CryptProtectData.argtypes = [ponte, ctypes.c_char_p, ponte, ctypes.c_void_p,
                                         ctypes.c_void_p, wintypes.DWORD, ponte]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    crypt32.CryptUnprotectData.argtypes = [ponte, ctypes.c_void_p, ponte, ctypes.c_void_p,
                                           ctypes.c_void_p, wintypes.DWORD, ponte]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL

    # LocalFree fica em kernel32, nao em Crypt32. Errar isso derruba a chamada.
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    _AMB.update({"Blob": Blob, "crypt32": crypt32, "kernel32": kernel32})
    return _AMB


def disponivel() -> bool:
    """True se o DPAPI pode ser usado nesta máquina."""
    try:
        _ambiente()
    except ErroDoCofre:
        return False
    return True


def _blob(amb: dict[str, Any], dados: bytes):
    """Monta o DATA_BLOB do Windows. O buffer precisa ficar vivo até a chamada."""
    buffer = ctypes.create_string_buffer(dados, len(dados))
    ponte = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char))
    return amb["Blob"](len(dados), ponte), buffer


def proteger(dados: bytes) -> bytes:
    """Cifra `dados` com a chave implicita da conta Windows."""
    if not isinstance(dados, (bytes, bytearray)) or not dados:
        raise ValueError("Nada para proteger: dados vazios ou invalidos.")
    # BUG: sem limite, um payload gigante (ex.: cofre adulterado na memoria)
    # era entregue ao DPAPI, que aloca de uma vez — trava/aloca demais.
    if len(dados) > 10 * 1024 * 1024:
        raise ValueError(f"Dados grandes demais para proteger ({len(dados)} bytes).")
    amb = _ambiente()
    fonte, fonte_buf = _blob(amb, dados)
    saida = amb["Blob"]()
    ok = amb["crypt32"].CryptProtectData(
        ctypes.byref(fonte), ctypes.c_char_p(DESCRICAO),
        None, None, None, 0x01,  # CRYPTPROTECT_UI_FORBIDDEN
        ctypes.byref(saida),
    )
    if not ok:
        raise CofreInacessivel(
            f"O Windows recusou proteger o arquivo (erro {ctypes.get_last_error()})."
        )
    try:
        return ctypes.string_at(saida.pbData, saida.cbData)
    finally:
        amb["kernel32"].LocalFree(saida.pbData)


def decifrar(dados: bytes) -> bytes:
    """Decifra um blob produzido por `proteger`."""
    if not isinstance(dados, (bytes, bytearray)) or not dados:
        raise CofreInacessivel("Nada para decifrar: blob vazio ou invalido.")
    if len(dados) > 10 * 1024 * 1024:
        raise CofreInacessivel(f"Blob grande demais ({len(dados)} bytes).")
    amb = _ambiente()
    fonte, fonte_buf = _blob(amb, dados)
    saida = amb["Blob"]()
    ok = amb["crypt32"].CryptUnprotectData(
        ctypes.byref(fonte), None, None, None, None, 0x01, ctypes.byref(saida)
    )
    if not ok:
        raise CofreInacessivel(
            "Nao foi possivel decifrar o cofre. Ou ele pertence a outra conta "
            "do Windows ou a outra maquina, ou o arquivo foi alterado."
        )
    try:
        return ctypes.string_at(saida.pbData, saida.cbData)
    finally:
        amb["kernel32"].LocalFree(saida.pbData)


# ---------------------------------------------------------------- serializacao


def conta_para_dict(conta: Account) -> dict:
    """Conta como dicionario JSON. O segredo vai em Base32, nunca em bytes crus."""
    return {
        "issuer": conta.issuer,
        "name": conta.name,
        "secret": base64.b32encode(conta.key).decode().rstrip("="),
        "digits": conta.digits,
        "period": conta.period,
        "algorithm": conta.algorithm,
    }


def _texto_limite(valor: object, campo: str) -> str:
    """Texto do JSON com limite: evita label de MBs travar a UI."""
    if not isinstance(valor, str):
        raise CofreAlterado(f"Uma conta do cofre tem campo `{campo}` invalido: {valor!r}.")
    return valor[:256]


def conta_de_dict(dados: Any) -> Account:
    """Dicionario JSON vira conta, validando antes de devolver.

    A validacao aqui importa: um `period` zero vindo do arquivo derrubaria
    o laco de atualizacao da interface com ZeroDivisionError.
    """
    if not isinstance(dados, dict):
        raise CofreAlterado("Cada conta do cofre precisa ser um objeto JSON.")

    segredo = dados.get("secret")
    if not isinstance(segredo, str) or not segredo.strip():
        raise CofreAlterado("Uma conta do cofre esta sem o campo `secret`.")

    try:
        algoritmo_bruto = dados.get("algorithm", "SHA1")
        # BUG (antes): str(True)="True" passava e int("6.5") levantava ValueError
        # cru; agora bool/float/str-nao-inteira viram CofreAlterado com mensagem.
        if isinstance(algoritmo_bruto, bool) or not isinstance(algoritmo_bruto, str):
            raise CofreAlterado(
                f"Uma conta do cofre tem algoritmo invalido: {algoritmo_bruto!r}."
            )
        algorithm = algoritmo_bruto.upper().replace("-", "")
        digits = dados.get("digits", 6)
        period = dados.get("period", 30)
        for campo, valor in (("digits", digits), ("period", period)):
            if isinstance(valor, bool) or not isinstance(valor, int):
                raise CofreAlterado(
                    f"Uma conta do cofre tem campo invalido: `{campo}`={valor!r}."
                )
    except CofreAlterado:
        raise
    except (TypeError, ValueError) as exc:
        raise CofreAlterado(f"Uma conta do cofre tem campo invalido: {exc}") from exc

    try:
        validate(digits, period, algorithm)
        chave = decode_secret(segredo)
    except ValueError as exc:
        raise CofreAlterado(f"Uma conta do cofre esta invalida: {exc}") from exc

    return Account(
        issuer=_texto_limite(dados.get("issuer", ""), "issuer"),
        name=_texto_limite(dados.get("name", "conta"), "name") or "conta",
        key=chave,
        digits=digits,
        period=period,
        algorithm=algorithm,
    )


def indice_de(contas: Sequence[Account], conta: Account) -> int:
    """Posicao da conta pelo rotulo (issuer + nome). -1 se ainda nao existe.

    Usado para acrescentar uma conta nova e para atualizar o segredo quando o
    usuario reativa o 2FA de um servico que ja estava cadastrado.
    """
    for posicao, existente in enumerate(contas):
        if existente.label == conta.label:
            return posicao
    return -1


# ----------------------------------------------------------------------- Cofre


class Cofre:
    """Contas gravadas em um arquivo so, protegido pelo DPAPI.

    Nao ha chave guardada em memoria nem estado de bloqueio: cada chamada ao
    DPAPI usa a chave implicita da conta Windows. O cofre esta "aberto"
    enquanto o processo roda com esse usuario.
    """

    def __init__(self, caminho: Path) -> None:
        self.caminho = Path(caminho)

    @property
    def existe(self) -> bool:
        return self.caminho.is_file()

    def carregar(self) -> list[Account]:
        """Le todas as contas. Devolve lista vazia se o arquivo ainda nao existe."""
        if not self.existe:
            legado = self._caminho_legado()
            if legado:
                return Cofre(legado)._carregar_legado()
            # Cofre do nome anterior (KEEZ v1): lido uma vez; a proxima gravacao
            # ja cria o arquivo no caminho e formato OpenTOTP v2.
            antigo_dat = self._caminho_legado_dat()
            if antigo_dat:
                return Cofre(antigo_dat).carregar()
            return []

        try:
            bruto = self.caminho.read_bytes()
        except OSError as exc:
            raise CofreAlterado(
                f"Nao foi possivel ler o cofre {self.caminho.name}: {exc}"
            ) from exc
        # BUG: sem limite, um .dat gigante (ex.: 2 GB colocado a mao) era lido
        # inteiro na RAM antes de qualquer validacao (DoS local).
        if len(bruto) > 10 * 1024 * 1024:
            raise CofreAlterado(
                f"O cofre {self.caminho.name} e grande demais ({len(bruto)} bytes)."
            )
        payload = self._abrir_envelope(bruto)
        return self._ler_payload(payload)

    def salvar(self, contas: Sequence[Account]) -> None:
        """Grava por cima, de forma atomica, guardando a versao anterior em .bak"""
        payload = json.dumps(
            {"app": MARCADOR,
             "contas": [conta_para_dict(c) for c in contas],
             "atualizado_em": int(time.time())},
            ensure_ascii=False,
        ).encode("utf-8")

        conteudo = MAGIC + bytes([VERSAO, 0]) + RESERVADO + proteger(payload)

        self.caminho.parent.mkdir(parents=True, exist_ok=True)
        if self.existe:
            # O cofre e a unica copia que o usuario nao consegue regenerar.
            try:
                shutil.copy2(self.caminho, caminho_respaldo(self.caminho))
            except OSError as exc:
                raise CofreInacessivel(
                    f"Nao foi possivel preservar a versao anterior do cofre: {exc}"
                ) from exc

        temporario = self.caminho.with_name(self.caminho.name + ".tmp")
        try:
            # BUG: .tmp herdava permissoes padrao e podia ficar legivel para
            # outros usuarios se a gravacao falhasse. Cria restrito (0600) e
            # remove em caso de falha para nao deixar payload cifrado solto.
            fd = os.open(str(temporario), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(conteudo)
            except BaseException:
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise
            try:
                os.chmod(temporario, 0o600)
            except OSError:
                pass
            os.replace(temporario, self.caminho)
            try:
                os.chmod(self.caminho, 0o600)
            except OSError:
                pass
        except OSError as exc:
            try:
                temporario.unlink(missing_ok=True)
            except OSError:
                pass
            raise CofreInacessivel(
                f"Nao foi possivel gravar o cofre {self.caminho.name}: {exc}"
            ) from exc

    # ------------------------------------------------------------- interno

    def _caminho_legado(self) -> Path | None:
        """O `cofre.json` das versoes anteriores, se ainda existir."""
        antigo = caminho_antigo(self.caminho)
        return antigo if antigo.is_file() else None

    def _caminho_legado_dat(self) -> Path | None:
        """O `cofre.dat` do nome anterior (KEEZ), se existir no LOCALAPPDATA."""
        if os.environ.get("OPENTOPT_DIR") or os.environ.get("KEEZ_DIR"):
            return None  # ambiente isolado (testes) nao procura fora da pasta
        raiz = os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_DATA_HOME")
        if not raiz:
            try:
                raiz = str(Path.home())
            except RuntimeError:
                return None
        antigo = Path(raiz) / "KEEZ" / "cofre.dat"
        return antigo if antigo.is_file() else None

    def _carregar_legado(self) -> list[Account]:
        """Le o envelope JSON antigo e converte para o formato novo."""
        antigo = self._caminho_legado()
        if antigo is None:
            return []
        try:
            arquivo = json.loads(antigo.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise CofreAlterado(
                f"O arquivo {antigo.name} esta corrompido ou ilegivel: {exc}"
            ) from exc

        if not isinstance(arquivo, dict) or not isinstance(arquivo.get("contas"), str):
            raise CofreAlterado("O cofre antigo nao tem o formato esperado.")

        versao = arquivo.get("versao")
        if versao != VERSAO_LEGADO:
            raise CofreAlterado(
                f"Cofre versao {versao}, mas o formato antigo usa a {VERSAO_LEGADO}."
            )

        # Passa o blob ainda cifrado: quem decifra e _ler_payload.
        try:
            blob = base64.b64decode(arquivo["contas"], validate=True)
        except (ValueError, binascii.Error) as exc:
            raise CofreAlterado(f"O cofre antigo tem dados invalidos: {exc}") from exc
        return self._ler_payload(blob, exigir_marcador=False)

    def _abrir_envelope(self, bruto: bytes) -> bytes:
        """Confere o cabecalho (atual ou legado) e devolve o blob cifrado."""
        assinatura = bruto[: len(MAGIC)]
        if assinatura == MAGIC:
            versao_esperada = VERSAO
        elif assinatura == MAGIC_LEGADO:
            versao_esperada = VERSAO_LEGADO
        else:
            if bruto.lstrip()[:1] == b"{":
                raise CofreAlterado(
                    f"Encontrei um {self.caminho.name} no formato antigo. "
                    "Rode a migracao ou apague o arquivo e leia os QR Codes de novo."
                )
            raise CofreAlterado(
                f"Isto nao e um cofre do OpenTOTP: {self.caminho.name} "
                "nao comeca com a assinatura esperada."
            )
        if len(bruto) <= CABECALHO:
            raise CofreAlterado(f"O cofre {self.caminho.name} esta truncado.")

        versao = bruto[len(MAGIC)]
        if versao != versao_esperada:
            raise CofreAlterado(
                f"Cofre versao {versao}, mas esta versao do OpenTOTP usa a {VERSAO}."
            )
        return bruto[CABECALHO:]

    def _ler_payload(self, payload: bytes, exigir_marcador: bool = True) -> list[Account]:
        """Decifra, confere o marcador e transforma as contas."""
        try:
            conteudo = json.loads(decifrar(payload).decode("utf-8"))
        except ErroDoCofre:
            raise
        except (ValueError, UnicodeDecodeError) as exc:
            raise CofreAlterado(f"O conteudo do cofre nao e um JSON valido: {exc}") from exc

        if not isinstance(conteudo, dict):
            raise CofreAlterado("O conteudo cifrado do cofre nao e um objeto JSON.")

        if exigir_marcador and conteudo.get("app") not in (MARCADOR, MARCADOR_LEGADO):
            raise CofreAlterado(
                "Isto foi cifrado, mas nao e um cofre do OpenTOTP (falta a assinatura interna)."
            )

        contas = conteudo.get("contas", [])
        if not isinstance(contas, list):
            raise CofreAlterado("A lista de contas do cofre nao e uma lista.")
        return [conta_de_dict(item) for item in contas]
