"""Leitura da webcam com deteccao continua de QR Code.

A captura roda em uma thread para que uma webcam lenta ou travada nunca
congele a interface: a UI apenas consome o quadro mais recente da fila.
"""

from __future__ import annotations

import queue
import threading
from typing import Any

INDICES_PADRAO = (0, 1, 2)
# BUG: indice negativo (ex.: -1 lido de config) faz o OpenCV abrir dispositivo
# arbitrario ou falhar de forma estranha; 0..9 cobre webcams reais.
INDICE_MAXIMO = 9
MAX_INDICES_SONDAGEM = 10


def _validar_indice(indice: int) -> int:
    if isinstance(indice, bool) or not isinstance(indice, int):
        raise ValueError(f"Indice de camera invalido: {indice!r}.")
    if not 0 <= indice <= INDICE_MAXIMO:
        raise ValueError(
            f"Indice de camera fora do intervalo 0-{INDICE_MAXIMO}: {indice}."
        )
    return indice


class LeitorCamera:
    """Captura quadros da webcam em segundo plano e os entrega por uma fila.

    Nenhum callback atravessa a thread: erros ficam em `erro` e a interface os
    consome com `consumir_erro()` a partir da propria thread, porque mexer em
    widgets Tk de fora dela nao e seguro.
    """

    def __init__(self) -> None:
        self._fila: queue.Queue = queue.Queue(maxsize=2)
        self._thread: threading.Thread | None = None
        self._parar = threading.Event()
        self._controle = threading.RLock()  # serializa iniciar/parar
        self._estado = threading.Lock()    # protege erro e encontradas
        self.indice = 0
        self._erro: str | None = None
        self._encontradas: list[int] = []

    # ------------------------------------------------------------------ estado

    @property
    def ativa(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    @property
    def erro(self) -> str | None:
        with self._estado:
            return self._erro

    @erro.setter
    def erro(self, valor: str | None) -> None:
        with self._estado:
            self._erro = valor

    @property
    def encontradas(self) -> list[int]:
        with self._estado:
            return list(self._encontradas)

    @encontradas.setter
    def encontradas(self, valor: list[int]) -> None:
        with self._estado:
            self._encontradas = list(valor)

    def consumir_erro(self) -> str | None:
        """Devolve o erro pendente uma unica vez e limpa, para a UI tratar."""
        with self._estado:
            erro, self._erro = self._erro, None
            return erro

    # ---------------------------------------------------------------- sondagem

    def sondar(self, indices: tuple[int, ...] = INDICES_PADRAO) -> threading.Thread:
        """Procura cameras em segundo plano; o resultado fica em `encontradas`.

        Abrir um VideoCapture leva dezenas de milissegundos por indice, entao
        sondar na thread principal congelaria a janela. O chamador guarda a
        thread devolvida e consulta `encontradas` quando ela terminar.
        """
        # BUG: tupla gigante (ex.: range(1000)) abria centenas de VideoCapture
        # e congelava a maquina; limita antes de criar a thread.
        try:
            lista = list(indices)[:MAX_INDICES_SONDAGEM]
            lista = [_validar_indice(i) for i in lista]
        except (TypeError, ValueError) as exc:
            self.erro = f"Lista de cameras invalida: {exc}"
            vazia: threading.Thread = threading.Thread(target=lambda: None, daemon=True)
            vazia.start()
            return vazia
        thread = threading.Thread(target=self._sondar, args=(tuple(lista),), daemon=True)
        thread.start()
        return thread

    def _sondar(self, indices: tuple[int, ...]) -> None:
        try:
            import cv2
        except ImportError:
            self.erro = (
                "OpenCV nao encontrado. A camera precisa dele:  "
                "pip install -r requirements.txt"
            )
            return

        achadas = []
        for indice in indices:
            try:
                video = cv2.VideoCapture(indice)
            except Exception:
                continue
            try:
                if video.isOpened():
                    achadas.append(indice)
            finally:
                try:
                    video.release()
                except Exception:
                    pass
        self.encontradas = achadas

    # ---------------------------------------------------------------- controle

    def iniciar(self, indice: int | None = None) -> None:
        """Abre a camera. `indice=None` mantem a camera atual.

        Nunca inicia uma nova captura enquanto a anterior nao terminou: duas
        threads disputando o mesmo dispositivo deixariam handles vazados.
        """
        if indice is not None:
            _validar_indice(indice)
        with self._controle:
            if not self.parar():
                self._falhar("A camera anterior ainda esta encerrando; tente novamente.")
                return
            if indice is not None:
                self.indice = indice
            self.erro = None
            self._parar.clear()
            self._thread = threading.Thread(target=self._loop, daemon=True)
            self._thread.start()

    def parar(self) -> bool:
        """Fecha a camera e descarta os quadros pendentes.

        Devolve True se a thread de captura terminou. Espera o encerramento
        real (ate 3 s) em vez de abandonar uma thread ativa apos 1,5 s.
        """
        self._parar.set()
        with self._controle:
            thread = self._thread
            if thread is not None and thread.is_alive():
                thread.join(timeout=3.0)
            encerrada = thread is None or not thread.is_alive()
            if encerrada:
                self._thread = None
        self._descartar_fila()
        return encerrada

    def proximo(self) -> Any:
        """Quadro mais recente (numpy, em BGR) ou None se nao chegou nenhum."""
        try:
            return self._fila.get_nowait()
        except queue.Empty:
            return None

    # ----------------------------------------------------------------- interno

    def _descartar_fila(self) -> None:
        while True:
            try:
                self._fila.get_nowait()
            except queue.Empty:
                return

    def _falhar(self, mensagem: str) -> None:
        """Registra o erro. Quem mostra na tela e a thread da interface."""
        self.erro = mensagem

    def _loop(self) -> None:
        try:
            import cv2
        except ImportError:
            self._falhar(
                "OpenCV nao encontrado. A camera precisa dele:  pip install -r requirements.txt"
            )
            return

        try:
            video = cv2.VideoCapture(self.indice)
        except Exception as exc:
            self._falhar(f"Nao foi possivel abrir a camera {self.indice}: {exc}")
            return
        if not video.isOpened():
            try:
                video.release()
            except Exception:
                pass
            self._falhar(self._mensagem_sem_camera())
            return

        try:
            while not self._parar.is_set():
                ok, quadro = video.read()
                if not ok:
                    break
                self._publicar(quadro)
        finally:
            video.release()

    def _publicar(self, quadro: Any) -> None:
        """Enfileira o quadro, descartando os antigos se a UI nao acompanhou."""
        while True:
            try:
                self._fila.put_nowait(quadro)
                return
            except queue.Full:
                try:
                    self._fila.get_nowait()
                except queue.Empty:
                    return

    def _mensagem_sem_camera(self) -> str:
        if self.indice == 0:
            return (
                "Nenhuma camera encontrada. Verifique se a webcam esta conectada "
                "e se o programa tem permissao para usa-la."
            )
        return f"Nao foi possivel abrir a camera {self.indice}."


def listar_cameras(indices: tuple[int, ...] = INDICES_PADRAO) -> list[int]:
    """Indices de camera disponiveis. Devolve lista vazia se nao houver nenhuma."""
    try:
        lista = list(indices)[:MAX_INDICES_SONDAGEM]
        lista = [_validar_indice(i) for i in lista]
    except (TypeError, ValueError):
        return []
    try:
        import cv2
    except ImportError:
        return []

    encontradas = []
    for indice in lista:
        try:
            video = cv2.VideoCapture(indice)
        except Exception:
            continue
        try:
            if video.isOpened():
                encontradas.append(indice)
        finally:
            try:
                video.release()
            except Exception:
                pass
    return encontradas
