"""Pipeline de leitura de QR: captura → decodificação → interpretação → entrega.

Contratos explicitos (Protocols) injetados por construtor, erros como dados
(`ErroCaptura`, `ResultadoLeitura`) e nenhuma excecao atravessando threads.
O orquestrador `PipelineLeituraQR` e a Facade do subsistema; adaptadores
(`FonteCamera`, `FonteArquivo`) e cadeias (`qr`, interpretacao) sao trocaveis.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Protocol

from . import qr as qr_mod
from .camera import LeitorCamera
from .qr import ErroCaptura, Quadro
from .totp import Account, from_secret, parse_uri

MAX_TEXTO_CHARS = qr_mod.MAX_QR_TEXTO_CHARS
DEBOUNCE_SEGUNDOS = 1.5
_BASE32 = re.compile(r"[A-Za-z2-7][A-Za-z2-7 \-=\s]*")
_REJEICAO = (
    "Isso nao parece uma URI otpauth:// nem um segredo Base32 "
    "(letras A-Z e numeros 2-7)."
)


@dataclass(frozen=True)
class ResultadoLeitura:
    """Entrega do pipeline: conta lida, erro amigavel ou nenhum dos dois."""

    conta: Account | None = None
    erro: str | None = None
    origem: str = ""


# ------------------------------------------------------------------- contratos


class FonteQuadros(Protocol):
    def proximo(self) -> Quadro | ErroCaptura | None: ...


class FonteErros(Protocol):
    def consumir_erro(self) -> str | None: ...


class FonteControlavel(Protocol):
    @property
    def ativa(self) -> bool: ...

    def parar(self) -> None: ...


class Decodificador(Protocol):
    def decodificar(self, quadro: Quadro) -> list[str]: ...


class Interpretador(Protocol):
    def interpretar(self, texto: str) -> Account: ...


class ObservadorResultado(Protocol):
    def __call__(self, resultado: ResultadoLeitura) -> None: ...


# ------------------------------------------------------------------ adaptadores


class FonteCamera:
    """Adapta `LeitorCamera` ao contrato de captura, sem callback cross-thread.

    A thread daemon e a fila limitada (maxsize=2, load-shedding) pertencem ao
    leitor adaptado; `proximo()` e nao-bloqueante e os erros ficam como dados
    ate `consumir_erro()` ser chamado pela thread da interface.
    """

    def __init__(self, leitor: LeitorCamera | None = None) -> None:
        self._leitor = leitor if leitor is not None else LeitorCamera()

    @property
    def leitor(self) -> LeitorCamera:
        return self._leitor

    @property
    def ativa(self) -> bool:
        return self._leitor.ativa

    def proximo(self) -> Quadro | ErroCaptura | None:
        bruto = self._leitor.proximo()
        if bruto is None:
            return None
        return Quadro(bruto, "camera")

    def consumir_erro(self) -> str | None:
        return self._leitor.consumir_erro()

    def parar(self) -> None:
        self._leitor.parar()


class FonteArquivo:
    """Adapter de imagem de arquivo: valida o teto de 20 MB antes de alocar.

    `escolher()` carrega `filedialog` sob demanda, somente quando o usuario
    aciona "Ler imagem...", nunca no startup da GUI.
    """

    def __init__(self, caminho: str | Path, origem: str = "imagem") -> None:
        self.caminho = Path(caminho)
        self.origem = origem
        self._consumido = False

    @classmethod
    def escolher(cls, parent: Any = None, origem: str = "imagem") -> FonteArquivo | None:
        from tkinter import filedialog  # lazy: so no clique do usuario

        caminho = filedialog.askopenfilename(
            parent=parent,
            title="Escolher imagem com QR Code",
            filetypes=[("Imagens", "*.png *.jpg *.jpeg *.bmp *.webp"), ("Todos", "*.*")],
        )
        return cls(caminho, origem) if caminho else None

    @property
    def ativa(self) -> bool:
        return False

    def proximo(self) -> Quadro | ErroCaptura | None:
        if self._consumido:
            return None
        self._consumido = True
        try:
            if not self.caminho.is_file():
                return ErroCaptura(f"Arquivo nao encontrado: {self.caminho}", self.origem)
            tamanho = self.caminho.stat().st_size
            if tamanho > qr_mod.MAX_IMAGEM_BYTES:
                return ErroCaptura(
                    f"Imagem grande demais ({tamanho // (1024 * 1024)} MB, maximo "
                    f"{qr_mod.MAX_IMAGEM_BYTES // (1024 * 1024)} MB).",
                    self.origem,
                )
            return Quadro(self.caminho.read_bytes(), self.origem)
        except OSError as exc:
            return ErroCaptura(f"Nao foi possivel ler a imagem: {exc}", self.origem)

    def consumir_erro(self) -> str | None:
        return None

    def parar(self) -> None:
        self._consumido = True


# --------------------------------------------------- interpretacao (Chain of Responsibility)


class ManipuladorInterpretacao:
    """No da cadeia texto → Account, com teto de 8192 caracteres."""

    def __init__(self, sucessor: ManipuladorInterpretacao | None = None) -> None:
        self._sucessor = sucessor

    def interpretar(self, texto: str) -> Account:
        if not isinstance(texto, str):
            raise ValueError("Texto invalido.")
        texto = texto.strip()
        if len(texto) > MAX_TEXTO_CHARS:
            raise ValueError(f"Texto longo demais (maximo {MAX_TEXTO_CHARS} caracteres).")
        return self._tratar(texto)

    def _tratar(self, texto: str) -> Account:
        if self._sucessor is None:
            raise ValueError(_REJEICAO)
        return self._sucessor.interpretar(texto)


class OtpauthUriHandler(ManipuladorInterpretacao):
    def _tratar(self, texto: str) -> Account:
        if texto.lower().startswith("otpauth://"):
            return parse_uri(texto)
        return super()._tratar(texto)


class Base32Handler(ManipuladorInterpretacao):
    def _tratar(self, texto: str) -> Account:
        if _BASE32.fullmatch(texto):
            return from_secret(texto)
        return super()._tratar(texto)


class RejeicaoHandler(ManipuladorInterpretacao):
    def _tratar(self, texto: str) -> Account:
        raise ValueError(_REJEICAO)


def cadeia_interpretacao_padrao() -> ManipuladorInterpretacao:
    """OtpauthUriHandler → Base32Handler → RejeicaoHandler."""
    return OtpauthUriHandler(Base32Handler(RejeicaoHandler()))


def interpretar_texto(texto: str, cadeia: Interpretador | None = None) -> Account:
    """Interpreta URI otpauth:// ou Base32; ValueError em PT-BR se rejeitar."""
    return (cadeia or cadeia_interpretacao_padrao()).interpretar(texto)


# ------------------------------------------------------------- entrega (Observer)


class EntregadorResultado:
    """Publica `ResultadoLeitura` aos observadores, sempre na thread Tk.

    Com `root` informado, cada callback e agendado via `root.after(0, ...)`:
    produtores em worker threads nunca tocam widgets diretamente. Na GUI o
    pipeline e consumido por polling no `_tick` (ja na thread Tk), portanto
    o entregador sem `root` publica de forma sincrona.
    """

    def __init__(self, root: Any | None = None) -> None:
        self._root = root
        self._observadores: list[ObservadorResultado] = []

    def inscrever(self, observador: ObservadorResultado) -> None:
        self._observadores.append(observador)

    def publicar(self, resultado: ResultadoLeitura) -> None:
        for observador in tuple(self._observadores):
            self._despachar(lambda o=observador, r=resultado: o(r))

    def _despachar(self, acao: Callable[[], None]) -> None:
        if self._root is None:
            acao()
            return
        try:
            import tkinter as tk  # lazy
        except ImportError:
            acao()
            return
        try:
            self._root.after(0, acao)
        except tk.TclError:
            return  # janela ja fechada


# ------------------------------------------------------------------ orquestrador


class PipelineLeituraQR:
    """Facade: captura → decodificação → interpretação → entrega.

    `processar()` consome no maximo um item da fonte (erro ou quadro) e
    devolve o `ResultadoLeitura` correspondente, tambem publicado aos
    observadores. Nenhuma excecao de captura/decodificacao escapa.
    """

    def __init__(
        self,
        fonte: FonteQuadros | FonteErros | None = None,
        decodificador: Decodificador | None = None,
        interpretador: Interpretador | None = None,
        entregador: EntregadorResultado | None = None,
        debounce_segundos: float = DEBOUNCE_SEGUNDOS,
        agora: Callable[[], float] = time.monotonic,
    ) -> None:
        self._fonte = fonte
        self._decodificador = decodificador or qr_mod.cadeia_padrao()
        self._interpretador = interpretador or cadeia_interpretacao_padrao()
        self._entregador = entregador or EntregadorResultado()
        self._debounce_segundos = debounce_segundos
        self._agora = agora
        self._ultimo_texto = ""
        self._ultima_leitura = 0.0

    @property
    def entregador(self) -> EntregadorResultado:
        return self._entregador

    @property
    def ultimo_texto(self) -> str:
        return self._ultimo_texto

    def reiniciar_debounce(self) -> None:
        self._ultimo_texto = ""
        self._ultima_leitura = 0.0

    def processar(self, fonte: Any | None = None) -> ResultadoLeitura | None:
        """Consome erros e no maximo um quadro da fonte informada (ou a padrao)."""
        origem_fonte = fonte if fonte is not None else self._fonte
        if origem_fonte is None:
            return None

        consumir_erro = getattr(origem_fonte, "consumir_erro", None)
        if consumir_erro is not None:
            erro = consumir_erro()
            if erro:
                return self._publicar(
                    ResultadoLeitura(
                        erro=erro, origem=getattr(origem_fonte, "origem", "camera")
                    )
                )

        item = origem_fonte.proximo()
        if item is None:
            return None
        if isinstance(item, ErroCaptura):
            return self._publicar(
                ResultadoLeitura(erro=item.mensagem, origem=item.origem)
            )
        return self.processar_quadro(item)

    def processar_quadro(self, quadro: Quadro) -> ResultadoLeitura | None:
        """Decodifica, interpreta e entrega o resultado de um unico quadro."""
        try:
            textos = self._decodificador.decodificar(quadro)
        except RuntimeError as exc:
            return self._publicar(
                ResultadoLeitura(erro=str(exc), origem=quadro.origem)
            )

        for texto in textos:
            texto = (texto or "").strip()
            if not texto:
                continue
            agora = self._agora() if quadro.origem == "camera" else 0.0
            if (
                quadro.origem == "camera"
                and self._ultima_leitura
                and agora - self._ultima_leitura < self._debounce_segundos
            ):
                # Debounce de 1,5 s + dedupe por texto na janela: quadros
                # repetidos nao geram leituras duplicadas nem spam de erro.
                continue
            try:
                conta = self._interpretador.interpretar(texto)
            except ValueError as exc:
                if quadro.origem == "camera":
                    self._ultimo_texto, self._ultima_leitura = texto, agora
                return self._publicar(
                    ResultadoLeitura(erro=str(exc), origem=quadro.origem)
                )
            if quadro.origem == "camera":
                self._ultimo_texto, self._ultima_leitura = texto, agora
            return self._publicar(
                ResultadoLeitura(conta=conta, origem=quadro.origem)
            )
        return None

    def _publicar(self, resultado: ResultadoLeitura) -> ResultadoLeitura:
        self._entregador.publicar(resultado)
        return resultado
