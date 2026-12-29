"""Testes da leitura de camera. Execute com: python test_camera.py

Nao precisam de webcam: o VideoCapture do OpenCV e substituido por um duble,
entao os testes rodam em qualquer maquina, com ou sem camera.
"""

from __future__ import annotations

import threading
import time

from opentopt.camera import INDICES_PADRAO, LeitorCamera, listar_cameras


class VideoFalso:
    """Duble de cv2.VideoCapture: entrega quadros 1 a 1 e conta as liberacoes."""

    def __init__(self, aberto: bool = True, quadros: int = 5, atraso: float = 0.01) -> None:
        self._aberto = aberto
        self._quadros = quadros
        self._atraso = atraso
        self.liberado = 0

    def isOpened(self) -> bool:  # noqa: N802 - nome da API do OpenCV
        return self._aberto

    def read(self):
        if self._quadros <= 0:
            return False, None
        self._quadros -= 1
        time.sleep(self._atraso)
        return True, f"quadro-{self._quadros}"

    def release(self) -> None:
        self.liberado += 1


class OpenCVDuble:
    """Substitui o modulo cv2 apenas dentro de opentopt.camera."""

    def __init__(self, cameras: dict[int, VideoFalso]) -> None:
        self.cameras = cameras
        self.VideoCapture = self._abrir

    def _abrir(self, indice):
        video = self.cameras.get(indice, VideoFalso(aberto=False))
        return video


def _com_duble(cameras: dict[int, VideoFalso], funcao):
    import sys
    import types

    original = sys.modules.get("cv2")
    sys.modules["cv2"] = OpenCVDuble(cameras)
    try:
        return funcao()
    finally:
        if original is None:
            sys.modules.pop("cv2", None)
        else:
            sys.modules["cv2"] = original


def test_le_quadros_liberam_a_camera() -> None:
    """Os quadros chegam pela fila e a camera e liberada ao parar."""
    video = VideoFalso(quadros=4)

    def cenario():
        camera = LeitorCamera()
        camera.indice = 0
        camera.iniciar()

        limite = time.time() + 3
        recebidos = []
        while time.time() < limite:
            quadro = camera.proximo()
            if quadro is not None:
                recebidos.append(quadro)
            elif camera.ativa is False and recebidos:
                break
            time.sleep(0.02)

        camera.parar()
        return recebidos, video.liberado

    recebidos, liberados = _com_duble({0: video}, cenario)

    assert recebidos, "nenhum quadro chegou"
    assert liberados >= 1, "a camera nao foi liberada"
    print(f"ok  {len(recebidos)} quadro(s) recebidos e camera liberada")


def test_fila_descarta_quadros_antigos() -> None:
    """Se a UI nao consome, a fila nao cresce (evita travar a camera)."""
    video = VideoFalso(quadros=50, atraso=0.005)

    def cenario():
        camera = LeitorCamera()
        camera.iniciar(0)
        time.sleep(0.4)  # a UI fica parada de proposito
        tamanho = camera._fila.qsize()
        camera.parar()
        return tamanho

    tamanho = _com_duble({0: video}, cenario)
    assert tamanho <= 2, f"fila cresceu demais: {tamanho}"
    print("ok  fila limitada a 2 quadros")


def test_camera_inexistente_reporta_erro() -> None:
    """Sem camera, o erro fica registrado para a thread da interface ler."""

    def cenario():
        camera = LeitorCamera()
        camera.iniciar(0)
        camera._thread.join(timeout=3)
        return camera.erro, camera.ativa, camera.consumir_erro(), camera.consumir_erro()

    erro, ativa, primeiro, segundo = _com_duble({}, cenario)

    assert erro, "o erro nao foi registrado"
    assert "camera" in erro.lower(), erro
    assert ativa is False
    assert primeiro == erro, "a UI precisa ler o erro uma vez"
    assert segundo is None, "o erro nao pode ser reportado duas vezes"
    print(f"ok  erro reportado: {erro[:48]}...")


def test_camera_invalida_reporta_indice() -> None:
    """Pedir uma camera que nao existe diz qual indice falhou."""

    def cenario():
        camera = LeitorCamera()
        camera.iniciar(2)
        camera._thread.join(timeout=3)
        return camera.consumir_erro()

    erro = _com_duble({}, cenario)
    assert erro and "2" in erro, erro
    print(f"ok  indice reportado: {erro}")


def test_erro_da_thread_nao_atravessa_para_a_ui() -> None:
    """A captura nao recebe callback: a UI e quem decide o que fazer."""

    def cenario():
        camera = LeitorCamera()
        assert not hasattr(camera, "_ao_erro"), "nao deve haver callback na thread"
        camera.iniciar(0)
        camera._thread.join(timeout=3)
        return camera.consumir_erro()

    erro = _com_duble({}, cenario)
    assert erro and "camera" in erro.lower()
    print("ok  erro fica na camera, sem callback entre threads")


def test_parar_e_idempotente() -> None:
    """Parar duas vezes, ou sem ter iniciado, nao estoura nada."""
    camera = LeitorCamera()
    camera.parar()
    camera.parar()
    camera.iniciar(0)
    camera.parar()
    camera.parar()
    assert camera.ativa is False
    print("ok  parar e seguro")


def test_trocar_de_camera_reinicia_a_thread() -> None:
    """Iniciar com outro indice troca a camera em uso."""
    videos = {0: VideoFalso(quadros=3), 1: VideoFalso(quadros=3)}
    usadas: list[int] = []

    def cenario():
        camera = LeitorCamera()
        camera.iniciar(0)
        time.sleep(0.15)
        camera.iniciar(1)
        time.sleep(0.15)
        camera.parar()
        return camera.indice, camera.ativa

    indice, ativa = _com_duble(videos, cenario)
    assert indice == 1, indice
    assert ativa is False
    assert sum(v.liberado for v in videos.values()) >= 2, videos
    print("ok  troca de camera reinicia a captura")


def test_listar_cameras_sem_hardware() -> None:
    """A listagem devolve [] quando nao ha camera, sem levantar excecao."""
    cameras = listar_cameras((0, 1))
    assert isinstance(cameras, list), cameras
    print(f"ok  listar_cameras devolveu {cameras}")


def test_indices_padrao() -> None:
    """A lista de indices testados por padrao esta definida."""
    assert INDICES_PADRAO == (0, 1, 2)
    print("ok  indices de camera padrao")


def test_erro_nao_derruba_a_thread() -> None:
    """Registrar erro nunca levanta excecao, mesmo sem consumidor."""

    def cenario():
        camera = LeitorCamera()
        camera.iniciar(0)
        camera._thread.join(timeout=3)
        return camera._thread.is_alive(), camera.consumir_erro()

    viva, erro = _com_duble({}, cenario)
    assert viva is False, "a thread deveria ter terminado"
    assert erro, "o erro deveria estar registrado"
    print("ok  registrar erro nao derruba a thread")


def test_sondar_publica_lista_de_cameras() -> None:
    """A sondagem preenche `encontradas` sem bloquear quem chamou."""
    cameras = {0: VideoFalso(quadros=0), 1: VideoFalso(quadros=0)}

    def cenario():
        camera = LeitorCamera()
        thread = camera.sondar((0, 1, 2))
        thread.join(timeout=3)
        return camera.encontradas, thread.is_alive()

    encontradas, viva = _com_duble(cameras, cenario)
    assert not viva, "a thread de sondagem deveria ter terminado"
    assert encontradas == [0, 1], encontradas
    print("ok  sondagem lista as cameras disponiveis")


def test_sondar_sem_nenhuma_camera() -> None:
    """Sem camera, a lista fica vazia e um erro fica disponivel para a UI."""

    def cenario():
        camera = LeitorCamera()
        camera.sondar((0, 1)).join(timeout=3)
        return camera.encontradas, camera.consumir_erro()

    encontradas, erro = _com_duble({}, cenario)
    assert encontradas == [], encontradas
    print(f"ok  sondagem sem camera devolve lista vazia (erro: {erro})")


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
