"""Decodificacao de QR Code a partir de imagem.

Usa zxing-cpp (rapido e robusto, inclusive com bordas largas, QR pequenos e
varios codigos na mesma imagem) e, se ele nao encontrar nada, tenta o
OpenCV como reserva.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

_ZXING_HINT = "zxing-cpp nao encontrado. Instale com:  pip install -r requirements.txt"
_OPENCV_HINT = "OpenCV nao encontrado (apenas usado como reserva)."

# Imagem de 20 MB ja e muito acima de um QR real; acima disso recusa antes
# de alocar pixels (protecao contra DoS via PNG gigante / decompression bomb).
MAX_IMAGEM_BYTES = 20 * 1024 * 1024
MAX_QR_TEXTO_CHARS = 8192


def _read_with_zxing(path: str | Path) -> list[str]:
    """Decodifica com zxing-cpp. Retorna lista de textos (vazia se nao houver)."""
    try:
        import numpy as np
        import zxingcpp
    except ImportError as exc:
        # BUG 1 (antes): SystemExit aqui transformava "dependencia ausente" em
        # saida abrupta do processo — e quebrava a GUI/testes que esperam excecao.
        raise RuntimeError(_ZXING_HINT) from exc

    try:
        from PIL import Image
    except ImportError as exc:
        raise RuntimeError("Pillow nao encontrado. Instale com:  pip install -r requirements.txt") from exc

    with Image.open(path) as img:
        # Pillow mantem caminhos com acento/unicode; cv2.imread falharia nesses casos.
        pixels = np.asarray(img.convert("L"))
        try:
            results = zxingcpp.read_barcodes(pixels, try_rotate=True, try_downscale=True)
        except Exception:
            results = zxingcpp.read_barcodes(pixels)
    return [r.text for r in results if r.text]


def _read_with_opencv(path: str | Path) -> list[str]:
    """Reserva usando o detector do OpenCV, com ampliacao e binarizacao."""
    try:
        import cv2
    except ImportError:
        return []

    image = cv2.imread(str(path), cv2.IMREAD_GRAYSCALE)
    if image is None:
        return []

    detector = cv2.QRCodeDetector()
    candidatos = [image]
    for escala in (2, 3):
        candidatos.append(
            cv2.resize(image, None, fx=escala, fy=escala, interpolation=cv2.INTER_CUBIC)
        )
    _, binarizado = cv2.threshold(image, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    candidatos.append(binarizado)

    textos: list[str] = []
    for candidato in candidatos:
        data, _, _ = detector.detectAndDecode(candidato)
        if data:
            textos.append(data)

    ok, texts, _, _ = detector.detectAndDecodeMulti(image)
    if ok and texts:
        textos.extend(t for t in texts if t)

    return textos


def read_texts(path: str | Path) -> list[str]:
    """Todos os textos dos QR Codes presentes na imagem."""
    arquivo = Path(path)
    if not arquivo.is_file():
        raise FileNotFoundError(f"Arquivo nao encontrado: {arquivo}")

    # BUG 2 (antes): sem limite de tamanho, um PNG malicioso de centenas de MB
    # era lido e convertido em array numpy, estourando a memoria (DoS local).
    try:
        tamanho = arquivo.stat().st_size
    except OSError as exc:
        raise OSError(f"Nao foi possivel ler o arquivo: {arquivo} ({exc})") from exc
    if tamanho > MAX_IMAGEM_BYTES:
        raise ValueError(
            f"Imagem grande demais ({tamanho // (1024 * 1024)} MB, maximo "
            f"{MAX_IMAGEM_BYTES // (1024 * 1024)} MB)."
        )

    try:
        textos = _read_with_zxing(arquivo)
    except (RuntimeError, SystemExit) as exc:
        # Dependencia ausente: cai para o OpenCV em vez de abortar o processo.
        textos = []
        _falta_dependencia = str(exc)
    else:
        _falta_dependencia = ""
    if not textos:
        try:
            textos = _read_with_opencv(arquivo)
        except Exception:
            textos = []
    if not textos and _falta_dependencia:
        raise RuntimeError(_falta_dependencia)
    # BUG 3 (antes): QR malicioso podia embutir MBs de texto e propagar isso
    # para a URI/label/JSON do cofre. Trunca na borda do modulo de leitura.
    return [t[:MAX_QR_TEXTO_CHARS] for t in textos if t]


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
