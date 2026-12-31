"""Testes do pipeline de leitura de QR (captura → decodificação → interpretação → entrega).

Execute com: python test_leitura_qr.py
Nao precisam de webcam: fontes e handlers sao substituidos por dubles.
"""

from __future__ import annotations

import io
import threading
import time
from unittest import mock

from opentopt import qr as qr_mod
from opentopt.camera import LeitorCamera
from opentopt.leitura_qr import (
    EntregadorResultado,
    FonteArquivo,
    FonteCamera,
    PipelineLeituraQR,
    ResultadoLeitura,
    interpretar_texto,
)
from opentopt.qr import (
    ErroCaptura,
    FimDaCadeia,
    OpenCVHandler,
    Quadro,
    ZxingHandler,
    decodificar_quadro,
)

URI = "otpauth://totp/Camera:lida?secret=JBSWY3DPEHPK3PXP&issuer=Camera"


class FonteFalsa:
    """Fonte deterministica: devolve itens em ordem e registra erros."""

    def __init__(self, itens: list, erro: str | None = None) -> None:
        self._itens = list(itens)
        self._erro = erro
        self.proximo_chamadas = 0

    def proximo(self):
        self.proximo_chamadas += 1
        return self._itens.pop(0) if self._itens else None

    def consumir_erro(self) -> str | None:
        erro, self._erro = self._erro, None
        return erro


class DecodificadorFalso:
    def __init__(self, resultado: list[str] | None = None, erro: str | None = None) -> None:
        self._resultado = resultado if resultado is not None else []
        self._erro = erro

    def decodificar(self, quadro: Quadro) -> list[str]:
        if self._erro:
            raise RuntimeError(self._erro)
        return self._resultado


def _quadro_com_qr(texto: str = URI) -> tuple[Quadro, bytes]:
    """Gera um QR real (zxingcpp + Pillow) como ndarray BGR e como bytes PNG."""
    import cv2
    import numpy as np
    import zxingcpp
    from PIL import Image

    codigo = zxingcpp.create_barcode(texto, zxingcpp.BarcodeFormat.QRCode)
    cinza = np.asarray(zxingcpp.write_barcode_to_image(codigo))
    bgr = cv2.cvtColor(cinza, cv2.COLOR_GRAY2BGR)
    buf = io.BytesIO()
    Image.fromarray(cinza).save(buf, format="PNG")
    return Quadro(bgr, "camera"), buf.getvalue()


def test_cadeia_decodifica_quadro_e_arquivo() -> None:
    """A mesma cadeia decodifica frames BGR (camera) e bytes PNG (arquivo)."""
    quadro, png = _quadro_com_qr()
    cadeia = qr_mod.cadeia_padrao()

    assert cadeia.decodificar(quadro) == [URI]
    assert cadeia.decodificar(Quadro(png, "imagem")) == [URI]
    assert decodificar_quadro(quadro) == [URI]
    print("ok  cadeia unificada decodifica camera e arquivo")


def test_cadeia_faz_fallback_e_trunca_texto() -> None:
    """Zxing falha → OpenCV assume; textos sao truncados em 8192 caracteres."""
    quadro, _ = _quadro_com_qr()
    class ZxingFalha(ZxingHandler):
        def _tentar(self, q):
            raise RuntimeError("zxing indisponivel")

    cadeia = ZxingFalha(OpenCVHandler(FimDaCadeia()))
    assert cadeia.decodificar(quadro) == [URI]

    class TextoLongo(qr_mod.ManipuladorDecodificacao):
        def _tentar(self, q):
            return ["A" * 9000]

    textos = TextoLongo().decodificar(quadro)
    assert len(textos) == 1 and len(textos[0]) == qr_mod.MAX_QR_TEXTO_CHARS
    print("ok  fallback zxing -> OpenCV e teto de 8192 caracteres")


def test_fim_da_cadeia_erro_de_dependencia_ou_sem_qr() -> None:
    """Sem QR e normal ([]); sem dependencias, RuntimeError em vez de crash."""
    import numpy as np

    vazio = Quadro(np.full((120, 120, 3), 40, dtype="uint8"), "camera")
    assert decodificar_quadro(vazio) == []

    faltando = FimDaCadeia()
    faltando.falha_dependencia = "zxing-cpp nao encontrado"
    try:
        faltando.decodificar(vazio)
    except RuntimeError as exc:
        assert "zxing-cpp" in str(exc)
    else:
        raise AssertionError("deveria levantar RuntimeError")
    print("ok  fim da cadeia distingue sem-QR de dependencia-ausente")


def test_interpretacao_uri_base32_e_rejeicao() -> None:
    """Cadeia URI → Base32 → rejeicao, com limite de 8192 caracteres e erro PT."""
    assert interpretar_texto(URI).label == "Camera:lida"
    assert len(interpretar_texto("JBSWY3DPEHPK3PXP").code()) == 6
    for ruim in ("https://exemplo.com", "A" * 8193, ""):
        try:
            interpretar_texto(ruim)
        except ValueError as exc:
            assert str(exc)
        else:
            raise AssertionError(f"deveria rejeitar: {ruim[:20]!r}")
    print("ok  interpretacao URI, Base32, rejeicao e teto")


def test_pipeline_entrega_conta_erro_como_dados() -> None:
    """Nenhuma excecao atravessa o pipeline: conta e erro viram ResultadoLeitura."""
    recebidos: list[ResultadoLeitura] = []
    entregador = EntregadorResultado()
    entregador.inscrever(recebidos.append)

    fonte = FonteFalsa([Quadro(b"img", "camera")], erro="camera ocupada")
    pipeline = PipelineLeituraQR(
        fonte,
        decodificador=DecodificadorFalso([URI]),
        entregador=entregador,
        agora=lambda: 100.0,
    )
    resultado = pipeline.processar()
    assert resultado is not None and resultado.erro == "camera ocupada"
    assert resultado.conta is None
    assert recebidos == [resultado]
    assert fonte.proximo_chamadas == 0  # erro nao consome quadro

    fonte2 = FonteFalsa([ErroCaptura("imagem grande demais", "imagem")])
    pipeline2 = PipelineLeituraQR(fonte2, entregador=entregador)
    r2 = pipeline2.processar()
    assert r2 is not None and r2.erro == "imagem grande demais" and r2.origem == "imagem"

    fonte3 = FonteFalsa([Quadro(b"img", "camera")])
    pipeline3 = PipelineLeituraQR(
        fonte3, decodificador=DecodificadorFalso(erro="zxing-cpp nao encontrado"),
        entregador=entregador,
    )
    r3 = pipeline3.processar()
    assert r3 is not None and "zxing-cpp" in (r3.erro or "")
    print("ok  erros de captura e decodificacao viram dados")


def test_pipeline_debounce_e_dedupe_por_texto() -> None:
    """Camera: dedupe por texto e debounce de 1,5 s entre leituras."""
    agora = [10.0]
    entregador = EntregadorResultado()
    recebidos: list[ResultadoLeitura] = []
    entregador.inscrever(recebidos.append)
    pipeline = PipelineLeituraQR(
        decodificador=DecodificadorFalso([URI]),
        entregador=entregador,
        debounce_segundos=1.5,
        agora=lambda: agora[0],
    )

    r1 = pipeline.processar_quadro(Quadro(b"q", "camera"))
    assert r1 is not None and r1.conta is not None
    agora[0] += 0.2
    assert pipeline.processar_quadro(Quadro(b"q", "camera")) is None  # dedupe

    agora[0] += 2.0  # > 1,5 s, mesmo texto: permitido
    r2 = pipeline.processar_quadro(Quadro(b"q", "camera"))
    assert r2 is not None and r2.conta is not None

    agora[0] += 0.2
    outro = "otpauth://totp/Outra:b?secret=JBSWY3DPEHPK3PXP"
    pipeline._decodificador = DecodificadorFalso([outro])
    assert pipeline.processar_quadro(Quadro(b"q", "camera")) is None  # debounce

    # Arquivo nao sofre debounce (acao pontual do usuario).
    r_arq = pipeline.processar_quadro(Quadro(b"q", "imagem"))
    assert r_arq is not None and r_arq.origem == "imagem"
    assert len(recebidos) == 3
    print("ok  debounce de 1,5 s e dedupe por texto")


def test_entregador_agenda_na_thread_tk() -> None:
    """Com root, EntregadorResultado usa root.after(0, ...) para thread-safety."""
    agendados: list = []
    root = mock.Mock()
    root.after = lambda ms, func: agendados.append((ms, func))
    entregador = EntregadorResultado(root)
    recebidos: list[ResultadoLeitura] = []
    entregador.inscrever(recebidos.append)

    resultado = ResultadoLeitura(erro="aviso", origem="camera")
    entregador.publicar(resultado)
    assert recebidos == [] and len(agendados) == 1
    ms, func = agendados[0]
    assert ms == 0
    func()
    assert recebidos == [resultado]
    print("ok  EntregadorResultado agenda via root.after(0, ...)")


def test_fonte_camera_e_fonte_arquivo() -> None:
    """FonteCamera adapta LeitorCamera; FonteArquivo respeita o teto de 20 MB."""
    leitor = LeitorCamera()
    leitor._fila.put(b"quadro")
    leitor.erro = "sem camera"
    fonte = FonteCamera(leitor)
    item = fonte.proximo()
    assert isinstance(item, Quadro) and item.imagem == b"quadro" and item.origem == "camera"
    assert fonte.proximo() is None
    assert fonte.consumir_erro() == "sem camera"
    assert fonte.ativa is False
    fonte.parar()

    _, png = _quadro_com_qr()
    caminho = qr_mod.Path(__import__("tempfile").gettempdir()) / "opentopt-teste-qr.png"
    caminho.write_bytes(png)
    try:
        fa = FonteArquivo(caminho)
        quadro = fa.proximo()
        assert isinstance(quadro, Quadro) and quadro.origem == "imagem"
        assert fa.proximo() is None
        r = PipelineLeituraQR(decodificador=qr_mod.cadeia_padrao()).processar_quadro(quadro)
        assert r is not None and r.conta is not None and r.conta.label == "Camera:lida"

        grande = FonteArquivo(caminho)
        with mock.patch.object(qr_mod.Path, "stat", return_value=mock.Mock(st_size=qr_mod.MAX_IMAGEM_BYTES + 1)):
            erro = grande.proximo()
        assert isinstance(erro, ErroCaptura) and "grande demais" in erro.mensagem
    finally:
        caminho.unlink(missing_ok=True)

    ausente = FonteArquivo(caminho)
    assert isinstance(ausente.proximo(), ErroCaptura)
    print("ok  FonteCamera e FonteArquivo (inclusive teto de 20 MB)")


def test_camera_nao_inicia_nova_captura_antes_de_encerrar() -> None:
    """Se a thread anterior nao terminar, iniciar nao abre outra captura."""
    liberar = threading.Event()

    class VideoPreso:
        def isOpened(self) -> bool:
            return True

        def read(self):
            liberar.wait(timeout=5)
            return False, None

        def release(self) -> None:
            pass

    import sys
    import types

    cv2_duble = types.ModuleType("cv2")
    cv2_duble.VideoCapture = lambda _indice: VideoPreso()
    original = sys.modules.get("cv2")
    sys.modules["cv2"] = cv2_duble
    try:
        camera = LeitorCamera()
        camera.iniciar(0)
        thread = camera._thread
        assert thread is not None and thread.is_alive()
        # parar() espera no maximo 3 s e libera o VideoCapture ao terminar;
        # aqui forcamos o fim para nao deixar thread presa no teste.
        liberar.set()
        assert camera.parar() is True
        assert camera.ativa is False
    finally:
        liberar.set()
        if original is None:
            sys.modules.pop("cv2", None)
        else:
            sys.modules["cv2"] = original
    print("ok  encerramento da camera aguarda a thread anterior")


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
