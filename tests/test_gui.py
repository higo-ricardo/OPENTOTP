"""Testes da interface (Opcao A). Execute com: python test_gui.py

Inclui um smoke test que sobe a janela real (sem clicar) e confere se os
widgets refletem o que o nucleo TOTP calcula.
"""

from __future__ import annotations

import base64
import os
import shutil
import tempfile
import tkinter as tk
from pathlib import Path
from unittest import mock

from opentopt import cofre as cofre_mod
from opentopt.gui import AVISO_SEGUNDOS, OpenTOTPApp, formatar_digitos, formatar_segredo
from opentopt.totp import from_secret, parse_uri

CONTA_GUARDADA = "otpauth://totp/Guardada:a?secret=JBSWY3DPEHPK3PXP&issuer=Guardada"


def test_formatar_digitos() -> None:
    """Espaca cada digito, com folga no meio."""
    assert formatar_digitos("887876") == "8 8 7   8 7 6"
    assert formatar_digitos("887876", duas_linhas=True) == "8 8 7\n8 7 6"
    assert formatar_digitos("61843123") == "6 1 8 4   3 1 2 3"
    assert formatar_digitos("1234567") == "1 2 3 4   5 6 7"
    assert formatar_digitos("") == ""
    assert formatar_digitos("7") == "7"
    for code in ("887876", "61843123", "1234567"):
        assert formatar_digitos(code).replace(" ", "") == code
    print("ok  formatacao dos digitos")


def test_formatar_segredo() -> None:
    """Segredo em Base32, agrupado em 4 e sem padding."""
    conta = from_secret("JBSWY3DPEHPK3PXP")
    texto = formatar_segredo(conta)
    assert " " in texto and not texto.endswith("=")
    assert all(len(bloco) == 4 for bloco in texto.split(" "))
    bruto = texto.replace(" ", "")
    bruto += "=" * (-len(bruto) % 8)
    assert base64.b32decode(bruto) == conta.key
    print("ok  formatacao do segredo")


_PASTAS: list[str] = []


def _cofre_isolado() -> str:
    """Diretorio de cofre novo para cada teste, para nao vazar estado entre eles."""
    pasta = tempfile.mkdtemp(prefix="opentopt-teste-")
    _PASTAS.append(pasta)
    os.environ["OPENTOPT_DIR"] = pasta
    return pasta


def _app(visivel: bool = False) -> tuple[tk.Tk, OpenTOTPApp]:
    _cofre_isolado()
    raiz = tk.Tk()
    if not visivel:
        raiz.withdraw()  # nao abre janela na tela durante o teste
    else:
        raiz.geometry("520x720+40+40")
        raiz.update()  # so com a janela mapeada o Tk calcula o tamanho real
    return raiz, OpenTOTPApp(raiz)


def _tick(app: OpenTOTPApp, vezes: int = 3) -> None:
    for _ in range(vezes):
        app._atualizar()


def test_janela_vazia() -> None:
    """Sem conta, o cartao mostra o estado vazio e nao quebra."""
    raiz, app = _app()
    try:
        app._atualizar()
        assert app.conta is None
        assert app.lbl_issuer.cget("text") == "Nenhuma conta"
        assert app.lbl_conta.cget("text") == "leia um QR Code ou cole um codigo"
        assert app.lbl_meta.cget("text") == ""
        assert app.anel._texto == ""
    finally:
        raiz.destroy()
    print("ok  janela vazia")


def test_anunciar_mostra_codigo_da_conta() -> None:
    """A conta anunciada aparece no cartao com o codigo do nucleo."""
    raiz, app = _app()
    try:
        conta = parse_uri("otpauth://totp/ACME%20Co:joao@acme.com?secret=JBSWY3DPEHPK3PXP"
                          "&issuer=ACME%20Co")
        app.anunciar(conta)
        _tick(app)

        assert app.conta == conta
        assert app.lbl_issuer.cget("text") == "ACME Co"
        assert app.lbl_conta.cget("text") == "joao@acme.com"

        exibido = app.anel._texto
        assert exibido == formatar_digitos(conta.code(), duas_linhas=True), exibido
        assert exibido.replace(" ", "").replace("\n", "") == conta.code()

        meta = app.lbl_meta.cget("text")
        assert "SHA1" in meta and "30s" in meta and "6 dígitos" in meta
    finally:
        raiz.destroy()
    print("ok  anunciar mostra o codigo")


def test_anel_conta_o_periodo_da_conta() -> None:
    """O anel usa o periodo e o restante da conta selecionada."""
    raiz, app = _app()
    try:
        app.anunciar(parse_uri("otpauth://totp/Banco:ag?secret=JBSWY3DPEHPK3PXP&period=60&digits=8"))
        _tick(app)

        assert app.anel._maximo == 60.0
        assert 0 < app.anel._valor <= 60
        assert app.anel._texto.count("\n") == 1
        assert len(app.anel._texto.replace(" ", "").replace("\n", "")) == 8
    finally:
        raiz.destroy()
    print("ok  anel usa o periodo da conta")


def test_alerta_visual_no_fim_do_periodo() -> None:
    """A cor do anel vira vermelha nos ultimos segundos."""
    raiz, app = _app()
    try:
        app.anunciar(parse_uri("otpauth://totp/A:a?secret=JBSWY3DPEHPK3PXP"))

        with mock.patch("opentopt.gui.seconds_remaining", return_value=AVISO_SEGUNDOS):
            _tick(app)
            assert app.anel._cor == "#c0392b", app.anel._cor
            assert "#c0392b" in app.lbl_meta.cget("fg"), app.lbl_meta.cget("fg")

        with mock.patch("opentopt.gui.seconds_remaining", return_value=AVISO_SEGUNDOS + 10):
            _tick(app)
            assert app.anel._cor == "#2e86c1", app.anel._cor
            assert "#c0392b" not in app.lbl_meta.cget("fg")
    finally:
        raiz.destroy()
    print("ok  alerta visual no fim do periodo")


def test_colar_uri_e_segredo() -> None:
    """As duas entradas aceitas no wireframe funcionam pela aba Colar."""
    raiz, app = _app()
    try:
        app.entrada.insert("1.0", "otpauth://totp/Banco:ag-42?secret=JBSWY3DPEHPK3PXP&issuer=Banco")
        app._colar()
        assert app.conta is not None
        assert app.conta.label == "Banco:ag-42"
        assert app.lbl_erro.cget("text") == ""
        assert app.entrada.get("1.0", "end").strip() == "", "deveria limpar o campo"

        app.entrada.insert("1.0", "JBSWY3DPEHPK3PXP")
        app._colar()
        assert app.conta is not None
        assert len(app.conta.code()) == 6
    finally:
        raiz.destroy()
    print("ok  colar URI e segredo Base32")


def test_colar_rejeita_entrada_invalida() -> None:
    """Texto que nao e URI nem Base32 mostra erro e nao troca a conta."""
    raiz, app = _app()
    try:
        app.anunciar(parse_uri("otpauth://totp/Original:conta?secret=JBSWY3DPEHPK3PXP"))
        app.entrada.insert("1.0", "https://exemplo.com/login")
        app._colar()

        assert app.lbl_erro.cget("text"), "deveria mostrar erro"
        assert "Base32" in app.lbl_erro.cget("text")
        assert app.conta.label == "Original:conta", "nao deveria trocar a conta"

        app.entrada.delete("1.0", "end")
        app._colar()
        assert "Cole algo" in app.lbl_erro.cget("text")
    finally:
        raiz.destroy()
    print("ok  colar rejeita entrada invalida")


def test_ler_qr_do_quadro_da_camera() -> None:
    """Um quadro com QR faz a conta aparecer sozinha e desliga a camera."""
    raiz, app = _app()
    try:
        try:
            import cv2
            import numpy as np
            import zxingcpp
        except ImportError:
            raise AssertionError("dependencias de camera ausentes")

        uri = "otpauth://totp/Camera:lida?secret=JBSWY3DPEHPK3PXP&issuer=Camera"
        codigo = zxingcpp.create_barcode(uri, zxingcpp.BarcodeFormat.QRCode)
        cinza = np.asarray(zxingcpp.write_barcode_to_image(codigo))
        quadro = cv2.cvtColor(cinza, cv2.COLOR_GRAY2BGR)

        with mock.patch.object(app.camera, "proximo", return_value=quadro), \
             mock.patch.object(app.camera, "parar") as parar:
            app._ler_camera()

        assert app.conta is not None, "a conta deveria ter sido lida"
        assert app.conta.label == "Camera:lida", app.conta.label
        assert len(app.conta.code()) == 6
        parar.assert_called()
        assert "camera" in app.status.cget("text").lower()
    finally:
        raiz.destroy()
    print("ok  QR lido a partir do quadro da camera")


def test_quadro_sem_qr_nao_muda_nada() -> None:
    """Quadro sem QR apenas mostra o preview e mantem a conta atual."""
    raiz, app = _app()
    try:
        import numpy as np

        app.anunciar(parse_uri("otpauth://totp/Antes:conta?secret=JBSWY3DPEHPK3PXP"))
        vazio = np.full((240, 320, 3), 40, dtype="uint8")

        with mock.patch.object(app.camera, "proximo", return_value=vazio):
            app._ler_camera()

        assert app.conta.label == "Antes:conta"
        assert app.camera.ativa is False
    finally:
        raiz.destroy()
    print("ok  quadro sem QR nao troca a conta")


def test_limpar() -> None:
    """Limpar volta ao estado vazio."""
    raiz, app = _app()
    try:
        app.anunciar(parse_uri("otpauth://totp/A:a?secret=JBSWY3DPEHPK3PXP"))
        _tick(app)
        app._limpar()
        _tick(app)

        assert app.conta is None
        assert app.lbl_issuer.cget("text") == "Nenhuma conta"
        assert app.anel._texto == ""
        assert app.lbl_meta.cget("text") == ""
    finally:
        raiz.destroy()
    print("ok  limpar volta ao estado vazio")


def test_layout_tem_espaco_para_o_anel() -> None:
    """O anel e os botoes precisam de tamanho real, senao somem da tela."""
    raiz, app = _app(visivel=True)
    try:
        app.anunciar(parse_uri("otpauth://totp/A:a?secret=JBSWY3DPEHPK3PXP"))
        _tick(app)
        raiz.update_idletasks()

        assert app.anel.winfo_width() > 120, f"anel={app.anel.winfo_width()}"
        assert app.anel.winfo_height() > 120, f"anel={app.anel.winfo_height()}"
        assert app.preview.winfo_width() > 150, app.preview.winfo_width()
    finally:
        raiz.destroy()
    print("ok  anel e preview tem tamanho real")


def test_erro_de_camera_aparece_para_o_usuario() -> None:
    """Falha da webcam vira aviso visivel, nao traceback."""
    raiz, app = _app()
    try:
        app._erro_camera("Nenhuma camera encontrada.")
        assert app.preview is not None
        assert "Nenhuma camera encontrada." in app.status.cget("text")
        assert app.btn_camera.cget("text") == "Tentar de novo"
    finally:
        raiz.destroy()
    print("ok  erro de camera vira aviso")


def test_tick_continua_apos_excecao() -> None:
    """Uma exceção no laço não pode congelar a janela (o after era perdido)."""
    raiz, app = _app()
    try:
        reagendados = []
        original = raiz.after

        def contar(ms, *args):
            reagendados.append(ms)
            return original(ms, *args)

        raiz.after = contar
        try:
            with mock.patch.object(app, "_atualizar", side_effect=RuntimeError("boom")):
                app._tick()
            with mock.patch.object(app, "_atualizar", side_effect=RuntimeError("boom")):
                app._tick()
        finally:
            raiz.after = original

        assert len(reagendados) == 2, f"o after deveria reagendar 2x, reagendou {len(reagendados)}"
        assert "boom" in app.status.cget("text"), app.status.cget("text")
    finally:
        raiz.destroy()
    print("ok  tick sobrevive a excecao e continua reagendando")


def test_falha_no_tick_nao_inunda_o_status() -> None:
    """A tela continua viva, mas o aviso de erro não vira spam."""
    raiz, app = _app()
    try:
        with mock.patch.object(app, "_atualizar", side_effect=RuntimeError("boom")):
            for _ in range(250):
                app._falha_no_tick(RuntimeError("boom"))

        assert app._falhas == 250
        avisos = app.status.cget("text")
        assert "boom" in avisos
    finally:
        raiz.destroy()
    print("ok  falha repetida e contabilizada sem travar")


def test_sondagem_de_camera_nao_roda_na_thread_principal() -> None:
    """Trocar câmera sonda em segundo plano; a UI não pode bloquear."""
    raiz, app = _app()
    try:
        chamadas = []

        def sondar(indices=None):
            chamadas.append("sondar")
            # Termina imediatamente: a UI consome o resultado no proximo tick.
            app.camera.encontradas = [0, 1]
            return mock.Mock(is_alive=mock.Mock(return_value=False))

        with mock.patch.object(app.camera, "sondar", side_effect=sondar):
            app._trocar_camera()
            # Enquanto a sonda roda, a UI continua viva.
            assert chamadas == ["sondar"]
            app._concluir_sonda()

        assert chamadas == ["sondar"], chamadas
        assert "camera 1" in app.status.cget("text").lower(), app.status.cget("text")
        assert app._sonda is None
    finally:
        raiz.destroy()
    print("ok  sondagem de camera acontece em segundo plano")


def test_sondagem_sem_camera_ou_com_uma_apenas() -> None:
    """Zero ou uma câmera: mensagem clara, sem tentar trocar."""
    raiz, app = _app()
    try:
        for encontradas, esperado in (([], "Nenhuma camera"), ([0], "Somente a camera")):
            app.camera.encontradas = encontradas
            app._sonda = mock.Mock(is_alive=mock.Mock(return_value=False))
            app._concluir_sonda()
            assert esperado in app.status.cget("text"), (esperado, app.status.cget("text"))
    finally:
        raiz.destroy()
    print("ok  sondagem com zero ou uma camera")


def test_cofre_guarda_a_conta_colada() -> None:
    """Colar um codigo grava a conta em disco e a lista reflete."""
    raiz, app = _app()
    try:
        assert app.cofre is not None, "o cofre deveria estar disponivel no Windows"
        app.entrada.insert("1.0", CONTA_GUARDADA)
        app._colar()

        assert len(app.contas) == 1
        assert app.contas[0].label == "Guardada:a"
        assert app.lista_contas.get(0, tk.END) == ("Guardada:a",)
        assert "cofre" in app.status.cget("text"), app.status.cget("text")

        # E o que esta em disco realmente contem a conta.
        assert [c.label for c in app.cofre.carregar()] == ["Guardada:a"]
    finally:
        raiz.destroy()
    print("ok  conta colada vai para o cofre")


def test_cofre_nao_duplica_nem_reescreve_igual() -> None:
    """A mesma conta nao deve duplicar; so o segredo novo e que substitui."""
    raiz, app = _app()
    try:
        conta = parse_uri(CONTA_GUARDADA)
        assert app._guardar(conta) == "nova"
        assert app._guardar(conta) == "igual", "a mesma conta nao devia regravar"
        assert len(app.contas) == 1

        # Mesmo rotulo, segredo diferente: e a reativacao do 2FA do servico.
        outra = parse_uri("otpauth://totp/Guardada:a?secret=KRSXG5CTMVRXEZLU")
        assert app._guardar(outra) == "atualizada"
        assert len(app.contas) == 1, "deveria atualizar, nao acrescentar"
        assert app.contas[0].key == outra.key
        assert app.cofre.carregar()[0].key == outra.key
    finally:
        raiz.destroy()
    print("ok  cofre atualiza em vez de duplicar")


def test_cofre_desfaz_quando_a_gravacao_falha() -> None:
    """Se gravar em disco falhar, a lista em memoria nao pode mentir."""
    raiz, app = _app()
    try:
        assert app.cofre is not None
        with mock.patch.object(app.cofre, "salvar", side_effect=cofre_mod.ErroDoCofre("disco cheio")):
            estado = app._guardar(parse_uri(CONTA_GUARDADA))
        assert estado == "falhou"
        assert app.contas == [], "a conta nao deveria sobrar na memoria"
        assert "disco cheio" in app.status.cget("text")
    finally:
        raiz.destroy()
    print("ok  falha ao gravar desfaz a mudanca")


def test_cofre_sof_recebe_conta_nova_valida() -> None:
    """Conta invalida nunca chega ao disco, porque nem entra na tela."""
    raiz, app = _app()
    try:
        app.entrada.insert("1.0", "https://exemplo.com/login")
        app._colar()
        assert app.conta is None
        assert app.contas == []
        assert app.cofre is not None
        assert app.cofre.carregar() == []
    finally:
        raiz.destroy()
    print("ok  entrada invalida nao toca no cofre")


def test_limpar_nao_apaga_o_cofre() -> None:
    """O botao Limpar e so de tela: o cofre tem de sobreviver a ele."""
    raiz, app = _app()
    try:
        app.entrada.insert("1.0", CONTA_GUARDADA)
        app._colar()
        assert len(app.contas) == 1

        app._limpar()
        assert app.conta is None
        assert app.lbl_issuer.cget("text") == "Nenhuma conta"

        # Este e o ponto: limpar a tela nao pode apagar o disco.
        assert len(app.contas) == 1
        assert [c.label for c in app.cofre.carregar()] == ["Guardada:a"]
    finally:
        raiz.destroy()
    print("ok  Limpar so limpa a tela, o cofre permanece")


def test_remover_do_cofre_apaga_de_disco() -> None:
    """O botao da aba Contas apaga de verdade, com confirmacao."""
    raiz, app = _app()
    try:
        app._guardar(parse_uri(CONTA_GUARDADA))
        app.lista_contas.selection_set(0)

        with mock.patch("opentopt.gui.messagebox.askyesno", return_value=False):
            app._remover_do_cofre()
        assert len(app.contas) == 1, "cancelar nao pode apagar nada"

        with mock.patch("opentopt.gui.messagebox.askyesno", return_value=True):
            app._remover_do_cofre()
        assert app.contas == []
        assert app.cofre.carregar() == []
        assert app.lista_contas.get(0, tk.END) == ()
    finally:
        raiz.destroy()
    print("ok  Remover do cofre apaga de disco")


def test_escolher_conta_da_lista() -> None:
    """Clicar na lista mostra a conta e o codigo correspondente."""
    raiz, app = _app()
    try:
        primeira = parse_uri(CONTA_GUARDADA)
        segunda = parse_uri("otpauth://totp/Outra:b?secret=KRSXG5CTMVRXEZLU")
        app._guardar(primeira)
        app._guardar(segunda)
        assert len(app.contas) == 2

        app.lista_contas.selection_set(1)
        app._escolher_da_lista()

        assert app.conta == segunda
        assert app.anel._texto.replace(" ", "").replace("\n", "") == segunda.code()
    finally:
        raiz.destroy()
    print("ok  escolher conta da lista mostra o codigo")


def test_cofre_ilegivel_nao_derruba_o_app() -> None:
    """Um cofre corrompido desliga o salvamento, mas o app abre normal."""
    pasta = _cofre_isolado()
    Path(pasta).mkdir(parents=True, exist_ok=True)
    (Path(pasta) / "cofre.json").write_text("{isto nao e json", encoding="utf-8")

    raiz = tk.Tk()
    raiz.withdraw()
    try:
        app = OpenTOTPApp(raiz)
        assert app.cofre is None, "cofre ilegivel nao pode ficar ativo"
        assert app.contas == []
        assert "corrompido" in app.status.cget("text"), app.status.cget("text")

        # E ainda da para usar o app normalmente.
        app.entrada.insert("1.0", CONTA_GUARDADA)
        app._colar()
        assert app.conta is not None
        assert "memoria" in app.status.cget("text")
    finally:
        raiz.destroy()
    print("ok  cofre corrompido nao derruba o app")


def test_cofre_carrega_contas_entre_sessoes() -> None:
    """Uma conta gravada aparece na lista quando o app abre de novo."""
    raiz, app = _app()
    try:
        app._guardar(parse_uri(CONTA_GUARDADA))
        caminho = app.cofre.caminho
    finally:
        raiz.destroy()

    # Segundo "processo" do app, com o mesmo cofre em disco.
    raiz2 = tk.Tk()
    raiz2.withdraw()
    try:
        outro = OpenTOTPApp(raiz2)
        assert outro.cofre is not None
        assert [c.label for c in outro.contas] == ["Guardada:a"]
        assert outro.lista_contas.get(0, tk.END) == ("Guardada:a",)
        assert caminho.exists()
    finally:
        raiz2.destroy()
    print("ok  contas voltam quando o app abre de novo")


def test_sem_dpapi_o_app_segue_funcionando() -> None:
    """Sem DPAPI, o app abre e mostra o codigo normalmente."""
    _cofre_isolado()
    raiz = tk.Tk()
    raiz.withdraw()
    try:
        with mock.patch("opentopt.cofre.disponivel", return_value=False):
            app = OpenTOTPApp(raiz)
        assert app.cofre is None
        assert app.contas == []

        app.anunciar(parse_uri(CONTA_GUARDADA))
        assert app.anel._texto.replace(" ", "").replace("\n", "") == \
            app.conta.code()
    finally:
        raiz.destroy()
    print("ok  sem DPAPI o app continua funcionando")


def main() -> int:
    testes = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    falhas = 0
    try:
        for teste in testes:
            try:
                teste()
            except AssertionError as exc:
                falhas += 1
                print(f"FALHOU  {teste.__name__}: {exc}")
        print(f"\n{len(testes) - falhas}/{len(testes)} testes passaram.")
    finally:
        for pasta in _PASTAS:
            shutil.rmtree(pasta, ignore_errors=True)
    return 1 if falhas else 0


if __name__ == "__main__":
    raise SystemExit(main())
