"""Interface grafica do OpenTOTP (Tkinter): uma conta por vez, estilo Google Auth.

Duas formas de obter o segredo:
  - Camera: le o QR Code continuamente e preenche a conta sozinha.
  - Colar:  a URI otpauth:// ou o segredo Base32 vem de outro aplicativo.

Nada e gravado em disco; a conta vive so enquanto a janela estiver aberta.
"""

from __future__ import annotations

import base64
import re
import threading
import tkinter as tk
from tkinter import font as tkfont
from tkinter import messagebox, ttk

from .camera import LeitorCamera
from . import cofre as cofre_mod
from .cofre import Cofre
from .totp import Account, from_secret, parse_uri, seconds_remaining

REFRESH_MS = 50
AVISO_SEGUNDOS = 5
PREVIEW_LARGURA = 340
PREVIEW_ALTURA = 250

FUNDO = "#f5f6f8"
CARD = "#ffffff"
TEXTO = "#2c3e50"
# Contraste ~5.5:1 sobre FUNDO (WCAG AA). Antes #7f8c8d (~4.0:1, reprovava).
TEXTO_SUAVE = "#5d6d7e"
ALERTA = "#c0392b"
DESTAQUE = "#2e86c1"
BORDA = "#dfe4e8"
CAMERA_FUNDO = "#101418"


def formatar_digitos(code: str, duas_linhas: bool = False) -> str:
    """Espaca cada digito com folga no meio: 887876 -> '8 8 7   8 7 6'."""
    if len(code) <= 1:
        return code
    metade = (len(code) + 1) // 2
    separador = "\n" if duas_linhas else "   "
    return " ".join(code[:metade]) + separador + " ".join(code[metade:])


def _mascarar(texto: str) -> str:
    """Troca dígitos por • mantendo espaços/quebras (layout do anel intacto)."""
    return "".join("•" if ch.isdigit() else ch for ch in texto)


def formatar_segredo(account: Account) -> str:
    """Segredo Base32 legivel, agrupado em blocos de 4, sem padding."""
    bruto = base64.b32encode(account.key).decode().rstrip("=")
    return " ".join(bruto[i : i + 4] for i in range(0, len(bruto), 4))


def _fonte_mono(tamanho: int, peso: str = "normal") -> tuple:
    """Primeira fonte monoespacada disponivel no sistema."""
    disponiveis = set(tkfont.families())
    for familia in ("Consolas", "Cascadia Mono", "Menlo", "DejaVu Sans Mono", "Courier New"):
        if familia in disponiveis:
            return (familia, tamanho, peso)
    return ("Courier", tamanho, peso)


class AnelProgresso(tk.Canvas):
    """Codigo grande com anel de contagem regressiva ao redor (estilo Google Auth)."""

    def __init__(self, pai: tk.Misc, diametro: int = 170) -> None:
        super().__init__(pai, width=diametro, height=diametro, bg=CARD,
                         highlightthickness=0, borderwidth=0)
        # Anel copia ao clicar: cursor de mao + foco fora (não rouba Tab).
        self.configure(cursor="hand2", takefocus=False)
        self.diametro = diametro
        self._texto = ""
        self._texto_visivel = ""
        self._valor = 0.0
        self._maximo = 1.0
        self._cor = TEXTO
        self._tamanho_fonte = 26
        self._fonte = _fonte_mono(self._tamanho_fonte, "bold")
        self._medida = tkfont.Font(font=self._fonte)
        self.bind("<Configure>", lambda _e: self._desenhar())
        self.bind("<Button-1>", lambda _e: self._ao_clicar())

    def definir(self, texto: str, valor: float, maximo: float, cor: str) -> None:
        self._texto, self._valor = texto, float(valor)
        self._maximo, self._cor = float(maximo or 1), cor
        self._texto_visivel = texto  # o que desenhar; olho pode mascarar
        self._desenhar()

    def definir_visivel(self, mostrar: bool) -> None:
        """Olho Mostrar/Ocultar: mascara só a exibição, `_texto` segue real."""
        self._texto_visivel = self._texto if mostrar else _mascarar(self._texto)
        self._desenhar()

    def _desenhar(self) -> None:
        self.delete("all")
        largura, altura = self.winfo_width(), self.winfo_height()
        if largura <= 1 or altura <= 1:
            return

        menor = min(largura, altura) / 2 - 10
        cx, cy = largura / 2, altura / 2
        caixa = (cx - menor, cy - menor, cx + menor, cy + menor)

        self.create_oval(*caixa, fill=CARD, outline=BORDA, width=6)

        fracao = max(0.0, min(1.0, self._valor / self._maximo))
        if fracao > 0:
            # Comeca embaixo e esvazia no sentido anti-horario, como no Google Auth.
            self.create_arc(*caixa, start=90, extent=-359.9 * fracao,
                            style=tk.ARC, outline=self._cor, width=6)

        self.create_text(cx, cy, text=getattr(self, "_texto_visivel", self._texto),
                         fill=self._cor,
                         font=self._fonte_que_cabe(2 * menor - 16), justify="center")

    def _fonte_que_cabe(self, disponivel: float):
        """Reduz a fonte ate o codigo caber dentro do anel (contas de 10 digitos)."""
        tamanho = self._tamanho_fonte
        while tamanho > 10 and self._largura_texto() > disponivel:
            tamanho -= 2
        return (_fonte_mono(tamanho, "bold") if tamanho != self._tamanho_fonte else self._fonte)

    def _largura_texto(self) -> float:
        if not self._texto:
            return 0.0
        return max(self._medida.measure(linha) for linha in self._texto.split("\n"))

    def _ao_clicar(self) -> None:
        self.event_generate("<<AnelClicado>>")


class PreviewCamera(tk.Canvas):
    """Area de exibicao do quadro da camera, mantendo a proporcao do video.

    Nao pede altura fixa: cresce com o espaco que sobrar na aba, para o
    preview nao empurrar os botoes para fora da janela em telas baixas.
    """

    def __init__(self, pai: tk.Misc) -> None:
        super().__init__(pai, width=1, height=1, bg=CAMERA_FUNDO,
                         highlightthickness=1, highlightbackground=BORDA, borderwidth=0)
        # Canvas nao e interativo: fora do Tab para nao roubar o foco.
        self.configure(takefocus=False)
        self._imagem = None  # referencia necessaria para o Tk nao liberar a foto
        self.mensagem("Camera desligada")

    def _centro(self) -> tuple[float, float]:
        largura = self.winfo_width() if self.winfo_width() > 1 else PREVIEW_LARGURA
        altura = self.winfo_height() if self.winfo_height() > 1 else PREVIEW_ALTURA
        return largura / 2, altura / 2

    def mensagem(self, texto: str) -> None:
        self._imagem = None
        self.delete("all")
        cx, cy = self._centro()
        self.create_text(cx, cy, text=texto, fill=TEXTO_SUAVE, font=("TkDefaultFont", 10),
                         width=max(120, self.winfo_width() - 40), justify="center")

    def mostrar(self, quadro) -> None:
        """Exibe um quadro BGR do OpenCV, centralizado e sem distorcer."""
        from PIL import Image, ImageTk

        import cv2

        largura_tela = self.winfo_width() or PREVIEW_LARGURA
        altura_tela = self.winfo_height() or PREVIEW_ALTURA
        if largura_tela <= 1 or altura_tela <= 1:
            return

        altura, largura = quadro.shape[:2]
        escala = min(largura_tela / largura, altura_tela / altura)
        alvo = (max(1, int(largura * escala)), max(1, int(altura * escala)))

        imagem = Image.fromarray(cv2.cvtColor(quadro, cv2.COLOR_BGR2RGB))
        imagem = imagem.resize(alvo, Image.BILINEAR)
        self._imagem = ImageTk.PhotoImage(imagem)

        self.delete("all")
        self.create_image((largura_tela - alvo[0]) / 2, (altura_tela - alvo[1]) / 2,
                          image=self._imagem, anchor=tk.NW)


class OpenTOTPApp:
    """Opcao A: um cartao com o codigo da conta e as formas de importar."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.conta: Account | None = None
        self.contas: list[Account] = []
        self.cofre: Cofre | None = None
        self._timer: str | None = None
        self._ultimo_texto = ""
        self._falhas = 0
        self._sonda: threading.Thread | None = None
        self.camera = LeitorCamera()

        root.title("OpenTOTP - Autenticador")
        root.configure(bg=FUNDO)
        root.protocol("WM_DELETE_WINDOW", self._fechar)
        root.bind("<Destroy>", self._ao_destruir, add="+")
        root.bind("<<AnelClicado>>", lambda _e: self._copiar())
        # Atalhos: Ctrl+C copia, Ctrl+1/2/3 troca de aba,
        # Delete remove (com confirmacao), Escape desliga a camera.
        self.root.bind("<Control-c>", lambda _e: self._copiar())
        self.root.bind("<Control-C>", lambda _e: self._copiar())
        self.root.bind("<Control-1>", lambda _e: self._ir_para_aba(0))
        self.root.bind("<Control-2>", lambda _e: self._ir_para_aba(1))
        self.root.bind("<Control-3>", lambda _e: self._ir_para_aba(2))
        self.root.bind("<Delete>", lambda _e: self._atalho_delete())
        self.root.bind("<Escape>", lambda _e: self._escape())


        self._montar_estilos()
        self._montar_widgets()
        self._abrir_cofre()
        self._ajustar_tamanho()
        self._iniciar_timer()
        self._atualizar()

    def _abrir_cofre(self) -> None:
        """Carrega as contas salvas. Sem DPAPI, o app continua so em memoria."""
        if not cofre_mod.disponivel():
            self._avisar("Cofre indisponivel neste sistema: as contas ficam so em memoria.")
            return

        self.cofre = Cofre(cofre_mod.caminho_padrao())
        try:
            self.contas = self.cofre.carregar()
        except cofre_mod.ErroDoCofre as exc:
            # Um cofre ilegivel nao pode derrubar o app: segue sem salvar e avisa.
            self.cofre = None
            self._avisar(str(exc))
            return

        self._reconstruir_lista()
        if self.contas:
            self._avisar(f"{len(self.contas)} conta(s) carregada(s) de {self.cofre.caminho}.")

    def _ajustar_tamanho(self) -> None:
        """Tamanho inicial: altura natural + reserva do preview, limitado à tela.

        Só chamado na abertura. Depois disso o usuário é dono da janela:
        ligar/desligar a câmera ajusta via `_altura_dinamica` (delta com
        histerese) e nada mais força `geometry` — o grid expansível
        (`_montar_widgets`) absorve redimensionamentos manuais.
        """
        self.root.update_idletasks()
        largura = max(self.root.winfo_reqwidth(), 520)
        disponivel = self.root.winfo_screenheight() - 90
        conteudo = self.root.winfo_reqheight()
        altura = max(min(conteudo, disponivel), 440)
        self.root.geometry(f"{largura}x{altura}")
        # minsize baixo: permite encolher; só as abas absorvem o resize.
        self.root.minsize(420, 440)

    def _altura_dinamica(self) -> None:
        """Encolhe ~PREVIEW_ALTURA ao desligar; expande ao ligar.

        Delta direto (reqheight já inclui o preview renderizado e não varia
        entre ligada/desligada). Limitado à tela e ao mínimo; histerese de
        40 px evita a janela "pular" em ajustes pequenos.
        """
        try:
            atual = self.root.winfo_height()
            largura = self.root.winfo_width()
            teto = self.root.winfo_screenheight() - 90
        except tk.TclError:
            return
        delta = PREVIEW_ALTURA if self.camera.ativa else -PREVIEW_ALTURA
        nova = max(440, min(atual + delta, teto))
        if abs(nova - atual) < 40:
            return
        try:
            self.root.geometry(f"{largura}x{nova}")
        except tk.TclError:
            pass

    # ---------------------------------------------------------------- estilos

    def _montar_estilos(self) -> None:
        estilo = ttk.Style()
        try:
            estilo.theme_use("clam")
        except tk.TclError:
            pass

        for novo, base in (
            ("Primario.TButton", "TButton"),
            ("Abas.TNotebook", "TNotebook"),
        ):
            try:
                estilo.layout(novo, estilo.layout(base))
            except tk.TclError:
                pass

        estilo.configure("Primario.TButton", font=("TkDefaultFont", 10, "bold"))
        estilo.configure("Primario.TButton", padding=(10, 7))
        estilo.configure("Abas.TNotebook", background=FUNDO, borderwidth=0)
        estilo.map("Primario.TButton", background=[("active", "#1f6a9c")])

    # ---------------------------------------------------------------- widgets

    def _montar_widgets(self) -> None:
        # Grid responsivo: coluna 0 expande; linhas do notebook expandem.
        # Cartão e status têm altura natural; só as abas absorvem resize.
        self.root.grid_columnconfigure(0, weight=1)
        self.root.grid_rowconfigure(1, weight=0)  # cartao: altura natural
        self.root.grid_rowconfigure(2, weight=1)  # abas: absorvem o resize
        self.root.grid_rowconfigure(3, weight=0)  # status: altura natural
        tk.Label(self.root, text="OpenTOTP", bg=FUNDO, fg=TEXTO,
                 font=("TkDefaultFont", 16, "bold")).grid(row=0, column=0, pady=(16, 8),
                                                          sticky=tk.EW)
        self._montar_cartao()

        abas = ttk.Notebook(self.root, style="Abas.TNotebook")
        abas.grid(row=2, column=0, sticky=tk.NSEW, padx=18, pady=(14, 6))
        self.abas = abas  # atalhos Ctrl+1/2/3 precisam trocar de aba
        self._montar_aba_camera(abas)
        self._montar_aba_colar(abas)
        self._montar_aba_contas(abas)

        self.status = tk.Label(self.root, text="pronto", anchor=tk.W, bg=FUNDO,
                               fg=TEXTO_SUAVE, font=("TkDefaultFont", 9))
        self.status.grid(row=3, column=0, sticky=tk.EW, padx=18, pady=(0, 12))

    def _montar_cartao(self) -> None:
        cartao = tk.Frame(self.root, bg=CARD, highlightbackground=BORDA,
                          highlightthickness=1)
        cartao.grid(row=1, column=0, sticky=tk.EW, padx=18, pady=(0, 4))

        self.lbl_issuer = tk.Label(cartao, text="Nenhuma conta", bg=CARD, fg=TEXTO,
                                   font=("TkDefaultFont", 14, "bold"))
        self.lbl_issuer.pack(pady=(14, 0))
        self.lbl_conta = tk.Label(cartao, text="leia um QR Code ou cole um codigo",
                                  bg=CARD, fg=TEXTO_SUAVE, font=("TkDefaultFont", 10))
        self.lbl_conta.pack(pady=(2, 0))

        self.anel = AnelProgresso(cartao)
        self.anel.pack(pady=(12, 8))

        self.lbl_meta = tk.Label(cartao, text="", bg=CARD, fg=TEXTO_SUAVE,
                                 font=("TkDefaultFont", 10))
        self.lbl_meta.pack(pady=(0, 2))

        # O anel copia ao clicar: deixa isso visivel no cartao.
        tk.Label(cartao, text="Clique no codigo ou pressione Ctrl+C para copiar.",
                 bg=CARD, fg=TEXTO_SUAVE, font=("TkDefaultFont", 8)).pack(pady=(0, 2))

        acoes = tk.Frame(cartao, bg=CARD)
        acoes.pack(pady=(4, 14))
        self.btn_copiar = ttk.Button(acoes, text="Copiar codigo", command=self._copiar,
                                     style="Primario.TButton")
        self.btn_copiar.pack(side=tk.LEFT)
        # Olho: código nasce OCULTO (padrão invisível); copiar funciona igual.
        self._mostrar_codigo = False
        self.btn_olho = ttk.Button(acoes, text="Mostrar", command=self._alternar_olho,
                                   width=9)
        self.btn_olho.pack(side=tk.LEFT, padx=(8, 0))
        ttk.Button(acoes, text="Ver segredo", command=self._ver_segredo).pack(
            side=tk.LEFT, padx=(8, 0))
        ttk.Button(acoes, text="Limpar", command=self._limpar).pack(side=tk.RIGHT)

    def _montar_aba_camera(self, abas: ttk.Notebook) -> None:
        quadro = tk.Frame(abas, bg=FUNDO)
        quadro.pack_propagate(False)  # a aba nao cresce com o preview
        self.preview = PreviewCamera(quadro)
        self.preview.pack(fill=tk.BOTH, expand=True, padx=14, pady=(14, 8))

        botoes = tk.Frame(quadro, bg=FUNDO)
        botoes.pack(side=tk.BOTTOM, pady=(0, 4))
        self.btn_camera = ttk.Button(botoes, text="Ligar camera", style="Primario.TButton",
                                     command=self._alternar_camera)
        self.btn_camera.pack(side=tk.LEFT)
        self.btn_trocar = ttk.Button(botoes, text="Trocar camera", command=self._trocar_camera)
        self.btn_trocar.pack(side=tk.LEFT, padx=(8, 0))
        self.btn_imagem = ttk.Button(botoes, text="Ler imagem...", command=self._ler_imagem)
        self.btn_imagem.pack(side=tk.LEFT, padx=(8, 0))

        dica = tk.Label(quadro, text="Aponte a camera para o QR Code \u2014 ou leia de um print com Ler imagem.",
                        bg=FUNDO, fg=TEXTO_SUAVE, font=("TkDefaultFont", 9))
        dica.pack(side=tk.BOTTOM, pady=(0, 14))
        abas.add(quadro, text="Camera")

    def _montar_aba_colar(self, abas: ttk.Notebook) -> None:
        quadro = tk.Frame(abas, bg=FUNDO)
        tk.Label(quadro, text="Cole a URI ou o segredo mostrado pelo outro aplicativo.",
                 bg=FUNDO, fg=TEXTO_SUAVE, font=("TkDefaultFont", 9),
                 justify=tk.LEFT).pack(anchor=tk.W, padx=14, pady=(14, 6))

        self.entrada = tk.Text(quadro, height=4, font=_fonte_mono(10), relief=tk.SOLID,
                               borderwidth=1, highlightthickness=0, wrap=tk.WORD,
                               bg=CARD, fg=TEXTO)
        self.entrada.pack(fill=tk.X, padx=14)
        # Enter puro quebra linha; so Ctrl+Enter confirma (antes o bind
        # "<Return>" inseria "\n" E disparava _colar ao mesmo tempo).
        self.entrada.bind("<Control-Return>", lambda _e: self._colar_com_break())
        self.entrada.bind("<Control-KP_Enter>", lambda _e: self._colar_com_break())

        self.lbl_erro = tk.Label(quadro, text="", bg=FUNDO, fg=ALERTA,
                                 font=("TkDefaultFont", 9), justify=tk.LEFT, wraplength=460)
        self.lbl_erro.pack(anchor=tk.W, padx=14, pady=(6, 0))

        ttk.Button(quadro, text="Adicionar conta", style="Primario.TButton",
                   command=self._colar).pack(pady=(12, 14))
        abas.add(quadro, text="Colar")

    def _montar_aba_contas(self, abas: ttk.Notebook) -> None:
        quadro = tk.Frame(abas, bg=FUNDO)
        self.lbl_cofre = tk.Label(quadro, text="", bg=FUNDO, fg=TEXTO_SUAVE,
                                  font=("TkDefaultFont", 9), justify=tk.LEFT, wraplength=460)
        self.lbl_cofre.pack(anchor=tk.W, padx=14, pady=(14, 6))

        busca_linha = tk.Frame(quadro, bg=FUNDO)
        busca_linha.pack(fill=tk.X, padx=14, pady=(0, 6))
        tk.Label(busca_linha, text="Buscar:", bg=FUNDO, fg=TEXTO_SUAVE,
                 font=("TkDefaultFont", 9)).pack(side=tk.LEFT)
        self.busca_var = tk.StringVar()
        self.busca = ttk.Entry(busca_linha, textvariable=self.busca_var, width=24)
        self.busca.pack(side=tk.LEFT, padx=(6, 0), fill=tk.X, expand=True)
        self.busca.bind('<KeyRelease>', lambda _e: self._filtrar_lista())

        lista = tk.Frame(quadro, bg=FUNDO)
        lista.pack(fill=tk.BOTH, expand=True, padx=14)
        rolagem = ttk.Scrollbar(lista, orient=tk.VERTICAL)
        self.lista_contas = tk.Listbox(lista, height=7, bg=CARD, fg=TEXTO,
                                       relief=tk.SOLID, borderwidth=1,
                                       highlightthickness=0, selectmode=tk.BROWSE,
                                       font=("TkDefaultFont", 10), activestyle="none",
                                       yscrollcommand=rolagem.set)
        self.lista_contas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        rolagem.pack(side=tk.RIGHT, fill=tk.Y)
        self.lista_contas.bind("<<ListboxSelect>>", lambda _e: self._escolher_da_lista())
        self.lista_contas.bind("<Double-Button-1>", lambda _e: self._escolher_da_lista())

        botoes = tk.Frame(quadro, bg=FUNDO)
        botoes.pack(fill=tk.X, padx=14, pady=(10, 14))
        tk.Button(botoes, text="Remover do cofre", command=self._remover_do_cofre,
                  bg=FUNDO, fg=ALERTA, relief=tk.FLAT, cursor="hand2",
                  font=("TkDefaultFont", 9)).pack(side=tk.LEFT)
        self.lbl_vazio = tk.Label(quadro, text="", bg=FUNDO, fg=TEXTO_SUAVE,
                                  font=("TkDefaultFont", 9))
        self.lbl_vazio.pack(anchor=tk.W, padx=14)
        abas.add(quadro, text="Contas")

    def _contas_visiveis(self) -> list[Account]:
        """Contas filtradas pelo campo Buscar (issuer ou nome)."""
        termo = (self.busca_var.get() if hasattr(self, "busca_var") else "").strip().lower()
        if not termo:
            return list(self.contas)
        return [c for c in self.contas
                if termo in c.label.lower() or termo in c.name.lower()]

    def _filtrar_lista(self) -> None:
        self._reconstruir_lista()

    def _selecionar_por_rotulo(self, rotulo: str) -> None:
        for i in range(self.lista_contas.size()):
            if self.lista_contas.get(i) == rotulo:
                self.lista_contas.selection_clear(0, tk.END)
                self.lista_contas.selection_set(i)
                self.lista_contas.see(i)
                return

    def _reconstruir_lista(self) -> None:
        """Redesenha a lista de contas salvas (respeitando a busca)."""
        selecionado = self.lista_contas.curselection()
        rotulo_sel = self.lista_contas.get(selecionado[0]) if selecionado else None
        self.lista_contas.delete(0, tk.END)
        for conta in self._contas_visiveis():
            self.lista_contas.insert(tk.END, conta.label)
        if rotulo_sel is not None:
            self._selecionar_por_rotulo(rotulo_sel)

        if self.cofre is None:
            self.lbl_cofre.config(text="Cofre indisponivel: as contas nao estao sendo salvas.")
            self.lbl_vazio.config(text="")
        else:
            self.lbl_cofre.config(text=f"Protegido pelo DPAPI em\n{self.cofre.caminho}")
            self.lbl_vazio.config(
                text="" if self.contas
                else "Nenhuma conta salva ainda. Leia um QR Code ou cole um codigo."
            )

    # ------------------------------------------------------------ atualizacao

    def _iniciar_timer(self) -> None:
        self._timer = self.root.after(REFRESH_MS, self._tick)

    def _tick(self) -> None:
        # O `after` e reagendado no `finally`: se `_atualizar` ou `_ler_camera`
        # levantarem, o erro e reportado e a interface continua viva. Sem isso,
        # uma unica excecao congelava a janela em silencio.
        try:
            erro = self.camera.consumir_erro()
            if erro:
                self._erro_camera(erro)

            self._concluir_sonda()
            self._atualizar()
            self._ler_camera()
        except Exception as exc:  # noqa: BLE001 - a interface nao pode morrer aqui
            self._falha_no_tick(exc)
        finally:
            self._reagendar()

    def _reagendar(self) -> None:
        try:
            self._timer = self.root.after(REFRESH_MS, self._tick)
        except tk.TclError:
            self._timer = None  # janela ja fechada

    def _falha_no_tick(self, exc: Exception) -> None:
        """Avisa sem inundar: no maximo nas 3 primeiras e depois de 100 em 100."""
        self._falhas += 1
        if self._falhas <= 3 or self._falhas % 100 == 0:
            self._avisar(f"Erro ao atualizar a tela: {exc}")

    def _atualizar(self) -> None:
        if self.conta is None:
            self.anel.definir("", 0, 1, BORDA)
            self.lbl_meta.config(text="")
            return

        restante = seconds_remaining(self.conta.period)
        urgente = restante <= AVISO_SEGUNDOS
        cor = ALERTA if urgente else DESTAQUE

        self.anel.definir(formatar_digitos(self.conta.code(), duas_linhas=True),
                          restante, self.conta.period, cor)
        # Olho: cada tick entrega código novo; reaplica a máscara se oculto.
        # `_texto` segue com o código real (testes + copiar usam ele).
        self.anel.definir_visivel(getattr(self, "_mostrar_codigo", False))
        self.lbl_meta.config(
            text=f"{self.conta.algorithm}  ·  {self.conta.digits} dígitos  ·  "
                 f"{self.conta.period}s  ·  renova em {restante}s",
            fg=ALERTA if urgente else TEXTO_SUAVE,
        )

    def _ler_camera(self) -> None:
        """Pega o quadro mais recente, exibe e procura um QR Code nele."""
        quadro = self.camera.proximo()
        if quadro is None:
            return

        try:
            import cv2
            import zxingcpp
        except ImportError:
            self.preview.mensagem("Faltam dependencias para ler a camera.")
            self.camera.parar()
            return

        self.preview.mostrar(quadro)

        try:
            cinza = cv2.cvtColor(quadro, cv2.COLOR_BGR2GRAY)
            achados = zxingcpp.read_barcodes(cinza)
        except Exception:
            return

        for achado in achados:
            texto = (achado.text or "").strip()
            if not texto.lower().startswith("otpauth://"):
                continue
            if texto != self._ultimo_texto:
                self._ultimo_texto = texto
                try:
                    conta = parse_uri(texto)
                except ValueError as exc:
                    self._avisar(str(exc))
                    return
                self._desligar_camera()
                self._anunciar_entrada(conta, "camera")
                return

    # ------------------------------------------------------------------ acoes

    def anunciar(self, conta: Account, mensagem: str = "") -> None:
        """Mostra `conta` no cartao."""
        self.conta = conta
        self.lbl_issuer.config(text=conta.issuer or conta.name)
        self.lbl_conta.config(text=conta.name if conta.issuer else conta.label)
        self._atualizar()
        self._avisar(mensagem or f"{conta.label} pronta.")

    def _colado_para_conta(self, texto: str) -> Account:
        """Converte o texto colado em conta, aceitando URI ou Base32."""
        if not isinstance(texto, str):
            raise ValueError("Texto colado invalido.")
        texto = texto.strip()
        # BUG corrigido: colar de MBs alocava tudo de uma vez; limite honesto.
        if len(texto) > 8192:
            raise ValueError("Texto colado longo demais (maximo 8192 caracteres).")
        if texto.lower().startswith("otpauth://"):
            return parse_uri(texto)
        if re.fullmatch(r"[A-Za-z2-7][A-Za-z2-7 \-=\s]*", texto):
            return from_secret(texto)
        raise ValueError(
            "Isso nao parece uma URI otpauth:// nem um segredo Base32 "
            "(letras A-Z e numeros 2-7)."
        )

    def _colar(self) -> None:
        texto = self.entrada.get("1.0", "end").strip()
        if not texto:
            self.lbl_erro.config(text="Cole algo antes de adicionar.")
            return
        try:
            conta = self._colado_para_conta(texto)
        except ValueError as exc:
            self.lbl_erro.config(text=str(exc).replace("\n", " "))
            return

        self.lbl_erro.config(text="")
        self.entrada.delete("1.0", "end")
        self._anunciar_entrada(conta, "codigo colado")

    def _guardar(self, conta: Account) -> str:
        """Acrescenta ou atualiza a conta no cofre.

        Devolve 'nova', 'atualizada', 'igual', 'sem-cofre' ou 'falhou'.
        Conta que ja existe pelo rotulo tem o segredo substituido: e o caso de
        o usuario reativar o 2FA de um servico e escanear o QR Code novo.
        """
        if self.cofre is None:
            return "sem-cofre"

        posicao = cofre_mod.indice_de(self.contas, conta)
        if posicao >= 0:
            anterior = self.contas[posicao]
            if anterior.key == conta.key:
                return "igual"
            self.contas[posicao] = conta
            novo = False
        else:
            self.contas.append(conta)
            novo = True

        try:
            self.cofre.salvar(self.contas)
        except cofre_mod.ErroDoCofre as exc:
            # Falhou em disco: desfaz a mudanca para a tela nao mentir.
            if novo:
                self.contas.pop()
            else:
                self.contas[posicao] = anterior
            self._avisar(f"Nao foi possivel salvar no cofre: {exc}")
            return "falhou"

        self._reconstruir_lista()
        # Conta nova/atualizada ja aparece selecionada: sem isso o usuario
        # precisava adivinhar que devia clicar na aba Contas.
        self._selecionar_por_rotulo(conta.label)
        return "nova" if novo else "atualizada"

    def _anunciar_entrada(self, conta: Account, origem: str) -> None:
        """Guarda a conta e a mostra, montando a mensagem conforme o resultado."""
        estado = self._guardar(conta)
        if estado == "falhou":
            self.anunciar(conta)  # ja avisou o erro do cofre
        elif estado == "sem-cofre":
            self.anunciar(conta, f"Conta da {origem}, so em memoria.")
        elif estado == "nova":
            self.anunciar(conta, f"{conta.label} guardada no cofre ({origem}).")
        else:
            self.anunciar(conta, f"{conta.label} pronta.")

    def _escolher_da_lista(self) -> None:
        selecao = self.lista_contas.curselection()
        if not selecao:
            return
        # Com busca ativa o indice visivel difere do indice em self.contas:
        # resolve pelo rotulo em vez da posicao.
        rotulo = self.lista_contas.get(selecao[0])
        conta = next((c for c in self.contas if c.label == rotulo), None)
        if conta is None:
            return
        self.anunciar(conta, f"{conta.label} guardada no cofre.")

    def _remover_do_cofre(self) -> None:
        """Apaga a conta do disco. Distinto de `_limpar`, que so limpa a tela."""
        selecao = self.lista_contas.curselection()
        if not selecao:
            self._avisar("Selecione uma conta na aba Contas para remover.")
            return
        if self.cofre is None:
            self._avisar("Nao ha cofre para remover a conta.")
            return

        rotulo = self.lista_contas.get(selecao[0])
        alvos = [i for i, c in enumerate(self.contas) if c.label == rotulo]
        if not alvos:
            return
        posicao = alvos[0]
        conta = self.contas[posicao]
        if not messagebox.askyesno(
            "Remover do cofre",
            f"Apagar {conta.label} do cofre?\n\nSe o QR Code original for perdido, "
            "esta conta nao pode mais ser lida.",
            parent=self.root,
        ):
            return

        restantes = [c for i, c in enumerate(self.contas) if i != posicao]
        try:
            self.cofre.salvar(restantes)
        except cofre_mod.ErroDoCofre as exc:
            self._avisar(f"Nao foi possivel remover: {exc}")
            return

        self.contas = restantes
        self._reconstruir_lista()
        if self.conta is not None and self.conta.label == conta.label:
            self._limpar()
        self._avisar(f"{conta.label} removida do cofre.")

    def _copiar(self) -> None:
        if self.conta is None:
            self._avisar("Nenhuma conta na tela.")
            return
        codigo = self.conta.code()
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(codigo)
        except tk.TclError as exc:
            # BUG: clipboard indisponivel (ex.: sessao RDP/VM sem clipboard)
            # levantava TclError e quebrava o clique; agora avisa e segue.
            self._avisar(f"Nao foi possivel copiar: {exc}")
            return
        # BUG: codigo ficava no clipboard para sempre; agenda limpeza em 30s
        # para nao vazar o TOTP para o proximo Ctrl+V de outro app.
        self._limpar_clipboard_apos(codigo)
        self._avisar(f"Codigo {codigo} copiado (limpa em 30s).")
        # Feedback no proprio botao: o status some no proximo tick (50 ms).
        if hasattr(self, "btn_copiar"):
            try:
                self.btn_copiar.config(text="Copiado!")
                self.root.after(2000, lambda: self.btn_copiar.config(text="Copiar codigo"))
            except tk.TclError:
                pass

    # ------------------------------------------------------ metodos novos (A+B)

    def _colar_com_break(self) -> str:
        """Ctrl+Enter na aba Colar: confirma sem inserir quebra de linha."""
        self._colar()
        return "break"

    def _ir_para_aba(self, indice: int) -> None:
        """Ctrl+1/2/3: troca de aba sem tirar a conta da tela."""
        try:
            self.abas.select(indice)
        except (tk.TclError, AttributeError):
            pass

    def _atalho_delete(self) -> None:
        """Delete so remove com foco na lista (com confirmacao).

        Sem o guarda de foco, Delete com cursor no campo Colar apagaria
        a conta selecionada por acidente.
        """
        try:
            focado = str(self.root.focus_get())
        except (tk.TclError, AttributeError):
            return
        if focado == str(self.lista_contas):
            self._remover_do_cofre()

    def _escape(self) -> None:
        """Escape: desliga a camera ligada, senao limpa o campo Colar."""
        if self.camera.ativa:
            self._desligar_camera()
            return
        try:
            self.entrada.delete("1.0", "end")
            self.lbl_erro.config(text="")
        except (tk.TclError, AttributeError):
            pass

    def _ler_imagem(self) -> None:
        """Le QR Code de um print/arquivo (quem nao tem camera usa isto)."""
        from tkinter import filedialog
        from . import qr as qr_mod
        caminho = filedialog.askopenfilename(
            parent=self.root,
            title="Escolher imagem com QR Code",
            filetypes=[("Imagens", "*.png *.jpg *.jpeg *.bmp *.webp"), ("Todos", "*.*")],
        )
        if not caminho:
            return
        try:
            texto = qr_mod.read_otpauth_text(caminho)
        except (ValueError, FileNotFoundError, OSError, RuntimeError) as exc:
            self._avisar(f"Nao foi possivel ler a imagem: {exc}")
            return
        try:
            conta = parse_uri(texto)
        except ValueError as exc:
            self._avisar(str(exc))
            return
        self._desligar_camera()
        self._anunciar_entrada(conta, "imagem")

    def _limpar_clipboard_apos(self, codigo: str, ms: int = 30000) -> None:
        def _limpar() -> None:
            try:
                atual = self.root.clipboard_get()
            except tk.TclError:
                return
            if atual == codigo:
                try:
                    self.root.clipboard_clear()
                except tk.TclError:
                    pass
        try:
            self.root.after(ms, _limpar)
        except tk.TclError:
            pass

    def _ver_segredo(self) -> None:
        if self.conta is None:
            self._avisar("Nenhuma conta na tela.")
            return
        self._avisar(f"Segredo Base32: {formatar_segredo(self.conta)}")

    def _alternar_olho(self) -> None:
        """Alterna Mostrar/Ocultar. Copiar e _texto não dependem disso."""
        self._mostrar_codigo = not getattr(self, "_mostrar_codigo", False)
        try:
            self.btn_olho.config(text="Ocultar" if self._mostrar_codigo else "Mostrar")
        except (tk.TclError, AttributeError):
            pass
        try:
            self.anel.definir_visivel(self._mostrar_codigo)
        except (tk.TclError, AttributeError):
            pass
        self._avisar("Codigo visivel." if self._mostrar_codigo else "Codigo oculto.")

    def _limpar(self) -> None:
        self.conta = None
        self._ultimo_texto = ""
        self.lbl_issuer.config(text="Nenhuma conta")
        self.lbl_conta.config(text="leia um QR Code ou cole um codigo")
        self.lbl_meta.config(text="")
        self.anel.definir("", 0, 1, BORDA)
        self._avisar("Conta removida da tela.")

    # ---------------------------------------------------------------- camera

    def _alternar_camera(self) -> None:
        if self.camera.ativa:
            self._desligar_camera()
        else:
            self._ligar_camera()

    def _ligar_camera(self) -> None:
        self.preview.mensagem("Abrindo a camera...")
        self.btn_camera.config(text="Desligar camera")
        self.camera.iniciar()
        self._altura_dinamica()
        self._avisar("Procurando um QR Code...")

    def _desligar_camera(self) -> None:
        self.camera.parar()
        self.btn_camera.config(text="Ligar camera")
        self.preview.mensagem("Camera desligada")
        self._altura_dinamica()

    def _trocar_camera(self) -> None:
        """Sonda as cameras em segundo plano e troca quando o resultado chegar."""
        if self._sonda is not None and self._sonda.is_alive():
            return
        self._avisar("Procurando cameras disponiveis...")
        self._sonda = self.camera.sondar()

    def _concluir_sonda(self) -> None:
        """Chamado no _tick: aplica o resultado da sondagem, se ja tiver vindo."""
        sonda = self._sonda
        if sonda is None or sonda.is_alive():
            return
        self._sonda = None

        disponiveis = self.camera.encontradas
        if not disponiveis:
            self._avisar("Nenhuma camera encontrada.")
            return
        if len(disponiveis) < 2:
            self._avisar(f"Somente a camera {disponiveis[0]} esta disponivel.")
            return

        try:
            posicao = disponiveis.index(self.camera.indice)
        except ValueError:
            posicao = -1
        proxima = disponiveis[(posicao + 1) % len(disponiveis)]
        self._avisar(f"Trocando para a camera {proxima}...")
        self.camera.iniciar(proxima)

    def _erro_camera(self, mensagem: str) -> None:
        self.preview.mensagem(mensagem)
        self.btn_camera.config(text="Tentar de novo")
        self._avisar(mensagem)
        self._altura_dinamica()

    # ----------------------------------------------------------------- varios

    def _avisar(self, texto: str) -> None:
        self.status.config(text=texto)

    def _fechar(self) -> None:
        self._parar_timer()
        self.camera.parar()
        self.root.destroy()

    def _parar_timer(self) -> None:
        if self._timer is not None:
            try:
                self.root.after_cancel(self._timer)
            except tk.TclError:
                pass
            self._timer = None

    def _ao_destruir(self, evento: tk.Event) -> None:
        """Garante que camera e timer parem, mesmo fechando fora do botao."""
        if evento.widget is self.root:
            self._parar_timer()
            self.camera.parar()


def main() -> int:
    raiz = tk.Tk()
    OpenTOTPApp(raiz)
    raiz.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
