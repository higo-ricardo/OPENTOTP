"""Decodificacao de QR Code a partir de quadros e imagens.

Cadeia de responsabilidade unificada (zxing-cpp → OpenCV → FimDaCadeia),
reaproveitada tanto pela camera (`Quadro` com ndarray BGR) quanto por arquivos
(`Quadro` com bytes). As dependencias externas sao importadas sob demanda,
apenas dentro do handler que precisa delas.
"""

from __future__ import annotations

import io
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

_ZXING_HINT = "zxing-cpp nao encontrado. Instale com:  pip install -r requirements.txt"
_PIL_HINT = "Pillow nao encontrado. Instale com:  pip install -r requirements.txt"
_OPENCV_HINT = "OpenCV nao encontrado (apenas usado como reserva)."

# Imagem de 20 MB ja e muito acima de um QR real; acima disso recusa antes
# de alocar pixels (protecao contra DoS via PNG gigante / decompression bomb).
MAX_IMAGEM_BYTES = 20 * 1024 * 1024
MAX_QR_TEXTO_CHARS = 8192


@dataclass(frozen=True)
class Quadro:
    """Imagem a decodificar: ndarray (BGR/cinza) ou bytes de arquivo, com origem."""

    imagem: Any
    origem: str = "camera"


@dataclass(frozen=True)
class ErroCaptura:
    """Erro de captura como dado — nunca uma excecao atravessando threads."""

    mensagem: str
    origem: str = "camera"


class DecodificadorQR(Protocol):
    """Contrato minimo da cadeia de decodificacao."""

    def decodificar(self, quadro: Quadro) -> list[str]: ...


def _limpar_textos(textos: list[str]) -> list[str]:
    """Trunca cada texto no teto anti-DoS e descarta vazios."""
    return [t[:MAX_QR_TEXTO_CHARS] for t in textos if t]


class ManipuladorDecodificacao:
    """No da Chain of Responsibility: tenta decodificar ou passa ao sucessor.

    Falha de dependencia e registrada como dado (`falha_dependencia`) e so
    vira `RuntimeError` se a cadeia inteira terminar sem encontrar QR.
    Ausencia de QR em um quadro e condicao normal, nao erro.
    """

    def __init__(self, sucessor: ManipuladorDecodificacao | None = None) -> None:
        self._sucessor = sucessor
        self.falha_dependencia = ""

    @property
    def sucessor(self) -> ManipuladorDecodificacao | None:
        return self._sucessor

    @sucessor.setter
    def sucessor(self, novo: ManipuladorDecodificacao | None) -> None:
        self._sucessor = novo

    def decodificar(self, quadro: Quadro) -> list[str]:
        try:
            textos = self._tentar(quadro)
        except RuntimeError as exc:
            self.falha_dependencia = str(exc)
            textos = []
        except Exception:
            # Imagem corrompida, formato nao suportado ou erro do decoder:
            # deixa o proximo handler tentar; nunca derruba a thread.
            textos = []

        if textos:
            return _limpar_textos(textos)
        if self._sucessor is None:
            return self._encerrar()

        resultado = self._sucessor.decodificar(quadro)
        if not resultado and not self.falha_dependencia:
            self.falha_dependencia = self._sucessor.falha_dependencia
        return resultado

    def _tentar(self, quadro: Quadro) -> list[str]:
        raise NotImplementedError

    def _motivo_falha(self) -> str:
        return self.falha_dependencia or (
            self._sucessor._motivo_falha() if self._sucessor is not None else ""
        )

    def _encerrar(self) -> list[str]:
        motivo = self._motivo_falha()
        if motivo:
            raise RuntimeError(motivo)
        return []


class ZxingHandler(ManipuladorDecodificacao):
    """Primeiro elo: zxing-cpp (rapido, robusto, multi-QR), com Pillow p/ arquivos."""

    def _tentar(self, quadro: Quadro) -> list[str]:
        try:
            import numpy as np
            import zxingcpp
        except ImportError as exc:
            raise RuntimeError(_ZXING_HINT) from exc

        imagem = quadro.imagem
        if isinstance(imagem, np.ndarray):
            pixels = imagem
        else:
            try:
                from PIL import Image
            except ImportError as exc:
                raise RuntimeError(_PIL_HINT) from exc
            try:
                if isinstance(imagem, (bytes, bytearray)):
                    with Image.open(io.BytesIO(imagem)) as img:
                        pixels = np.asarray(img.convert("L"))
                else:
                    with Image.open(imagem) as img:
                        pixels = np.asarray(img.convert("L"))
            except Exception:
                return []

        try:
            results = zxingcpp.read_barcodes(pixels, try_rotate=True, try_downscale=True)
        except Exception:
            results = zxingcpp.read_barcodes(pixels)
        return [r.text for r in results if r.text]


class OpenCVHandler(ManipuladorDecodificacao):
    """Reserva: detector do OpenCV, com ampliacao e binarizacao."""

    def _tentar(self, quadro: Quadro) -> list[str]:
        try:
            import cv2
        except ImportError as exc:
            raise RuntimeError(_OPENCV_HINT) from exc

        cinza = _cinza_cv2(quadro.imagem, cv2)
        if cinza is None:
            return []

        detector = cv2.QRCodeDetector()
        candidatos = [cinza]
        for escala in (2, 3):
            candidatos.append(
                cv2.resize(cinza, None, fx=escala, fy=escala, interpolation=cv2.INTER_CUBIC)
            )
        _, binarizado = cv2.threshold(cinza, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
        candidatos.append(binarizado)

        textos: list[str] = []
        for candidato in candidatos:
            data, _, _ = detector.detectAndDecode(candidato)
            if data:
                textos.append(data)

        ok, texts, _, _ = detector.detectAndDecodeMulti(cinza)
        if ok and texts:
            textos.extend(t for t in texts if t)
        return textos


class FimDaCadeia(ManipuladorDecodificacao):
    """Ultimo elo: nenhum QR legivel, ou erro se todas as dependencias faltaram."""

    def _tentar(self, quadro: Quadro) -> list[str]:
        return []

    def _encerrar(self) -> list[str]:
        motivo = self._motivo_falha()
        if motivo:
            raise RuntimeError(motivo)
        return []


def _cinza_cv2(imagem: Any, cv2: Any) -> Any:
    """Converte ndarray/bytes/caminho para cinza usando OpenCV (lazy)."""
    import numpy as np

    if isinstance(imagem, np.ndarray):
        if imagem.ndim == 2:
            return imagem
        if imagem.ndim == 3 and imagem.shape[2] == 3:
            return cv2.cvtColor(imagem, cv2.COLOR_BGR2GRAY)
        if imagem.ndim == 3 and imagem.shape[2] == 4:
            return cv2.cvtColor(imagem, cv2.COLOR_BGRA2GRAY)
        return None
    if isinstance(imagem, (bytes, bytearray)):
        return cv2.imdecode(np.frombuffer(imagem, dtype=np.uint8), cv2.IMREAD_GRAYSCALE)
    if isinstance(imagem, (str, Path)):
        return cv2.imread(str(imagem), cv2.IMREAD_GRAYSCALE)
    return None


def cadeia_padrao() -> ManipuladorDecodificacao:
    """Cadeia pronta: ZxingHandler → OpenCVHandler → FimDaCadeia."""
    return ZxingHandler(OpenCVHandler(FimDaCadeia()))


def decodificar_quadro(
    quadro: Quadro, cadeia: DecodificadorQR | None = None
) -> list[str]:
    """Decodifica um quadro pela cadeia configurada (padrao: `cadeia_padrao`)."""
    return (cadeia or cadeia_padrao()).decodificar(quadro)


def read_texts(path: str | Path) -> list[str]:
    """Todos os textos dos QR Codes presentes na imagem."""
    arquivo = Path(path)
    if not arquivo.is_file():
        raise FileNotFoundError(f"Arquivo nao encontrado: {arquivo}")

    # Limite antes de alocar pixels: protege tanto camera quanto arquivo.
    try:
        tamanho = arquivo.stat().st_size
    except OSError as exc:
        raise OSError(f"Nao foi possivel ler o arquivo: {arquivo} ({exc})") from exc
    if tamanho > MAX_IMAGEM_BYTES:
        raise ValueError(
            f"Imagem grande demais ({tamanho // (1024 * 1024)} MB, maximo "
            f"{MAX_IMAGEM_BYTES // (1024 * 1024)} MB)."
        )

    dados = arquivo.read_bytes()
    return decodificar_quadro(Quadro(dados, "imagem"))


def read_otpauth_text(path: str | Path) -> str:
    """Primeiro texto `otpauth://` da imagem; levanta ValueError se nao houver."""
    textos = read_texts(path)

    for texto in textos:
        if texto.strip().lower().startswith("otpauth://"):
            return texto

    if textos:
        raise ValueError(
            "O QR Code nao contem uma URI otpauth://.\nConteudo lido: " + textos[0][:120]
        )
    raise ValueError(f"Nenhum QR Code legivel encontrado em {path}.")
