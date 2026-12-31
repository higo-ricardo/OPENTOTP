# OpenTOTP — Spec-as-Source (fonte normativa do comportamento)

> **Versão:** 0.2.0 · **Data:** 2026-12-29 · **Status:** normativo.
> Renomeação de KEEZ para OpenTOTP: pacote, CLI, GUI, variável de ambiente e
> formato do cofre (v2), com migração transparente do cofre v1.
> Este arquivo é a fonte da verdade sobre o que o app faz.
> Código e testes devem obedecer a ele; em caso de divergência,
> corrige-se o código (ou atualiza-se este spec com justificativa).
> Itens marcados **[T]** têm cobertura em `test_*.py`.
> Convenção de IDs: `RF` = funcional, `RNF` = não-funcional.

## 0. Visão e modelo mental

Autenticador TOTP (2FA) em Python, com CLI e GUI Tkinter.
A janela tem duas áreas sempre visíveis: **cartão da conta ativa**
(anel + código + metadados + ações) e **três abas**
(Câmera / Colar / Contas). Fluxo em < 3 cliques [T]:
câmera lê sozinha após Ligar; colar = colar + confirmar;
trocar de conta = 1 clique. Conta ativa persiste entre abas.

Sem DPAPI o app abre só-em-memória; sem senha mestra por decisão
(modelo = Google Authenticator; ver §7 e `auditoria.md` §4).

## 1. Árvore de arquivos e responsabilidade

```
OpenTOTP/
├── main.py               # entrada CLI → opentopt.cli:main
├── gui.py                # entrada GUI → opentopt.gui:main
├── requirements.txt      # zxing-cpp, Pillow; opencv-python (reserva)
├── spec.md               # ESTE ARQUIVO (normativo)
├── auditoria.md          # bugs/vulns encontrados e corrigidos
├── README.md             # guia de uso (não-normativo)
├── opentopt/
│   ├── __init__.py       # API pública: Account, parse_uri,
│   │                     #   from_secret, generate_totp (7 linhas)
│   ├── totp.py           # núcleo RFC 4226/6238, só stdlib (244 linhas)
│   ├── qr.py             # Quadro/ErroCaptura + cadeia zxing-cpp → OpenCV
│   ├── camera.py         # webcam em thread + fila, estado sincronizado
│   ├── leitura_qr.py     # pipeline captura → QR → interpretação → entrega
│   ├── cofre.py          # persistência DPAPI, binário próprio
│   ├── cli.py            # argparse: imagem/URL/secret, --watch
│   └── gui.py            # Tkinter: cartão + 3 abas + olho + busca
├── tests/
│   ├── test_totp.py (18) · test_cofre.py (31)
│   ├── test_camera.py (12) · test_gui.py (27)
│   └── test_leitura_qr.py (9)
└── .gitignore
```

Dependências apontam para dentro: `gui/cli → cofre/qr/camera → totp`.
`totp.py` não importa ninguém do pacote (só stdlib).
`cofre.py` importa só `totp` + `ctypes`. Nenhum módulo de domínio
importa `gui`/`cli` (sem ciclo).

## 2. Arquitetura e fluxo de dados

```
Captura ──Quadro/ErroCaptura──▶ ZxingHandler → OpenCVHandler → FimDaCadeia
  ──▶ OtpauthUriHandler → Base32Handler → RejeicaoHandler ──▶ Account
  ──▶ ResultadoLeitura ──▶ EntregadorResultado ──▶ _anunciar_entrada
Colar / imagem usam as mesmas cadeias de interpretação e decodificação.
Account ──cofre.salvar──▶ JSON+DPAPI→.dat (DPAPI = conta+ máquina Win)
Account.code() = hotp(key, time//period) [RFC 6238 sobre RFC 4226]
GUI tick 50 ms: _atualizar (anel) + _ler_camera (debounce 1,5 s)
```

Formato em disco (8 B header + blob DPAPI):
`OTTP | ver u8 | flags u8 | 00 00 | CryptProtectData(JSON{app,contas})`,
com `VERSAO = 2` e `MARCADOR = "opentopt"`.
Migração: `cofre.json` legado via `_carregar_legado` e cofre `KEEZ` v1
(`MAGIC_LEGADO`/`MARCADOR_LEGADO`, ou `LOCALAPPDATA/KEEZ/cofre.dat`) lidos
uma vez e regravados em v2; mecanismo DPAPI e envelope de 8 B intactos.
Segredos em Base32 canônico (== formato da URI e de "Ver segredo").

## 3. Design de código e design patterns (onde)

- **Value Object imutável** — `Account` é `@dataclass(frozen=True)`
  (`totp.py`): identidade por valor; `cli` usa `dataclasses.replace`
  para overrides; testes comparam por igualdade.
- **Template Method / push-vs-pull na câmera** — `LeitorCamera`
  (`camera.py`) produz em thread, UI consome por polling
  (`proximo()`/`consumir_erro()`); zero callback cross-thread
  (Tk não é thread-safe) — erros como dados, não exceções.
- **Bounded Queue / Load-shedding** — `queue(maxsize=2)` +
  `_publicar` descarta antigos (`camera.py`).
- **Lazy Loading + Memoize** — DPAPI (`_ambiente`, `cofre.py`):
  `WinDLL` sob demanda, `argtypes` uma vez, cache em `_AMB`;
  módulo importa em qualquer OS.
- **Hierarquia de exceções de domínio** — `ErroDoCofre` →
  `PlataformaIncompativel` / `CofreAlterado` / `CofreInacessivel`
  (`cofre.py`); chamadores tratam num só `except`.
- **Chain of Responsibility (decodificação e interpretação)** — `qr.py`
  (`ZxingHandler → OpenCVHandler → FimDaCadeia`) e `leitura_qr.py`
  (`OtpauthUriHandler → Base32Handler → RejeicaoHandler`), ambas
  configuráveis por injeção do sucessor.
- **Facade + Adapter + Observer** — `PipelineLeituraQR` orquestra
  `FonteCamera`/`FonteArquivo`, cadeias e `EntregadorResultado`
  (`root.after(0, ...)` quando publicado de worker thread).
- **Strategy** — `ALGORITHMS = {SHA1,SHA256,SHA512 → hashlib.*}`
  (`totp.py`); normalização (`upper`, `-`→`""`) num ponto só.
- **Observer (Tk)** — `«AnelClicado»`, `after(50)`, `StringVar`
  + `<KeyRelease>` na busca (`gui.py`).
- **Separação apresentação/desenho no olho** — `AnelProgresso`
  guarda `_texto` (real) vs `_texto_visivel` (máscara) (`gui.py`).
- **Fail-safe defaults** — sem cofre/DPAPI/câmera/dependência
  o app abre degradado e avisa (nunca aborta fora da CLI).
- **Guard Clauses + erros em português** — validação na borda
  (`decode_secret`, `parse_uri`, `_inteiro_da_query`, `validate`),
  `ValueError` claro em vez de `KeyError`/`IndexError`/`TypeError` crus.
- **Atomic Write + Backup** — `.tmp(0600)` + `os.replace` + `.bak`
  (`cofre.py :: salvar`).

## 4. Requisitos funcionais (RF) + critérios de aceite

### RF-01 Núcleo TOTP/HOTP (`totp.py`, só stdlib)
- **RF-01.1** `hotp(key,counter,digits,algorithm)` = RFC 4226
  (HMAC truncado mod 10**digits). **Aceite:** 6 vetores RFC [T].
- **RF-01.2** `totp(key,ts,digits,period,algorithm)` = RFC 6238
  (`counter = ts//period`). **Aceite:** 18 vetores Anexo B [T].
- **RF-01.3** `decode_secret` aceita Base32 c/ ou s/ `=`, qualquer
  `\s`, `-`, minúsculas; rejeita não-Base32 c/ round-trip
  (ex.: "ADDACCOUNT" rejeitado; "OLAMUNDO" aceito se canônico) [T].
  Limite 512 chars → `ValueError`.
- **RF-01.4** `validate`: `digits` int 1–10, `period` int 1–86400,
  `algorithm` ∈ {SHA1,SHA256,SHA512} (aceita `sha256`,`SHA-1`);
  `bool` rejeitado [T].
- **RF-01.5** `parse_uri`: scheme `otpauth`, tipo `totp`, `secret`
  obrigatório não-vazio, `nome` obrigatório, label `Iss:conta`,
  `issuer` param > label, `digits`/`period` ∈ int (erro PT),
  URI ≤ 8192, label/issuer ≤ 256 [T].
- **RF-01.6** `seconds_remaining(period,ts)` = `period-(ts%period`;
  valida `period`/`ts` (nada de `ZeroDivisionError`) .

### RF-02 Leitura de QR (`qr.py`)
- **RF-02.1** `read_texts(path)`: `FileNotFoundError` se ausente;
  recusa > 20 MB; zxing-cpp → OpenCV → `RuntimeError`;
  trunca cada texto em 8192.
- **RF-02.2** `read_otpauth_text`: primeiro `otpauth://`;
  se QR sem URI, `ValueError` mostra 120 chars; se vazio,
  `ValueError "Nenhum QR legível"`.

### RF-02.3 Pipeline de leitura (`leitura_qr.py`, `qr.py`) [T]
- **RF-02.3.1** `Quadro(imagem, origem)` e `ErroCaptura` como dados;
  decodificação `ZxingHandler → OpenCVHandler → FimDaCadeia` reaproveitada
  por câmera (ndarray) e arquivo (bytes); texto truncado em 8192.
- **RF-02.3.2** Interpretação `OtpauthUriHandler → Base32Handler →
  RejeicaoHandler`, teto 8192, `ValueError` em PT-BR.
- **RF-02.3.3** `PipelineLeituraQR` devolve/publica `ResultadoLeitura`
  sem exceções entre threads; câmera usa debounce 1,5 s + dedupe;
  `EntregadorResultado` agenda via `root.after(0, ...)` quando há root.
  **Aceite:** `test_leitura_qr` (9) + `test_gui` (27) verdes.

### RF-03 Câmera (`camera.py`)
- **RF-03.1** Captura em thread daemon, fila máx. 2 (descarta
  antigos); `proximo()` não-bloqueante; `parar()` idempotente
  (`join` 1,5 s + limpa fila) [T].
- **RF-03.2** Erros como dados (`erro` + `consumir_erro()` uma vez);
  zero callback cross-thread [T].
- **RF-03.3** `sondar()` assíncrona, máx. 10 índices 0–9;
  lista inválida → thread vazia + `erro` [T].
- **RF-03.4** `iniciar(None)` mantém índice; índice fora 0–9 →
  `ValueError` antes de abrir.
- **RF-03.5** `erro`/`encontradas` sincronizados; `parar()` aguarda o
  encerramento real (até 3 s) e `iniciar()` não abre outra captura
  enquanto a anterior estiver viva. [T]

### RF-04 Cofre (`cofre.py`, DPAPI Windows)
- **RF-04.1** `salvar(lista)`: JSON{app,contas}+Base32 →
  DPAPI → header 8 B → `.tmp(0600)` + `os.replace`;
  `.bak` da versão anterior; lista vazia limpa sem invalidar [T].
- **RF-04.2** `carregar()`: inexistente → `[]`; legado `.json`
  migrado; header/versão/truncado→`CofreAlterado`;
  DPAPI negado→`CofreInacessivel`; sem marcador→`CofreAlterado`;
  `.dat` > 10 MB recusado [T].
- **RF-04.3** `conta_de_dict`: tipos estritos (`bool`→`CofreAlterado`),
  `issuer`/`name` str ≤ 256; `conta_para_dict` round-trip [T].
- **RF-04.4** `disponivel()` = DPAPI responde; `False` fora do
  Windows; DLL ausente → `PlataformaIncompativel` (nunca cru).
- **RF-04.5** Caminho: `OPENTOPT_DIR` > (`KEEZ_DIR` legado) >
  `LOCALAPPDATA/OpenTOTP` > `XDG` > `home` > `cwd`; arquivo `cofre.dat`
  (+`.bak`/`.json`) [T].

### RF-05 CLI (`cli.py`, `main.py`)
- **RF-05.1** Fontes: `imagem` | `--url` | `--secret`;
  sem fonte → `Erro` + exit 1. URI tem prioridade; flags só
  sobrescrevem se explícitas (validadas).
- **RF-05.2** Sem `--watch`: imprime label + params + código; exit 0.
- **RF-05.3** `--watch`: loop 4 Hz, barra máx. 60, label ≤ 80,
  `period` > 86400 recusado; `Ctrl+C` sai limpo.
- **RF-05.4** Erros (`ValueError,FileNotFoundError,OSError,
  RuntimeError`) → stderr + exit 1; `argparse --algorithm`
  restrito às chaves de `ALGORITHMS`.

### RF-06 GUI — cartão e conta ativa (`gui.py`)
- **RF-06.1** Cartão mostra emissor/conta/metadados/anel;
  sem conta → estado vazio ("Nenhuma conta") [T].
- **RF-06.2** Tick 50 ms atualiza anel+cor (vermelho ≤ 5 s);
  código do núcleo (`_texto` == `conta.code()` formatado) [T].
- **RF-06.3** Olho Mostrar/Ocultar, padrão **oculto** (`•`,
  layout preservado); `_texto` sempre real; tick reaplica
  máscara; copiar independe da máscara.
- **RF-06.4** Copiar: clipboard + auto-limpeza 30 s (se inalterado)
  + botão "Copiado!" 2 s; `TclError` → aviso.
- **RF-06.5** Clique no anel ou `<<AnelClicado>>` copia;
  hint visível + `hand2`; `takefocus=False`.
- **RF-06.6** "Ver segredo" exibe Base32 em blocos de 4 na status;
  sem conta → avisa.

### RF-07 GUI — abas e atalhos
- **RF-07.1 Câmera:** Ligar/Desligar, Trocar (sondagem fundo),
  "Ler imagem..." (`filedialog` → `read_otpauth_text` → anuncia);
  erro vira aviso no preview [T]; QR achado anuncia + desliga [T];
  debounce 1,5 s; sem QR não troca conta [T].
- **RF-07.2 Colar:** URI ou Base32; erro inline, cofre intacto [T];
  Ctrl+Enter confirma (`break`), Enter puro quebra linha;
  sucesso limpa campo e guarda.
- **RF-07.3 Contas:** busca issuer/nome; seleção/remoção por
  rótulo (vale com filtro); duplo-clique/Enter exibe [T];
  Remover pede `askyesno`, cancela sem tocar [T];
  conta removida da tela limpa se era a ativa [T].
- **RF-07.4 Atalhos:** Ctrl+C copia; Ctrl+1/2/3 abas;
  Delete só com foco na lista; Escape desliga câmera/limpa campo.
- **RF-07.5 Conta nova auto-selecionada e visível (`see`);
  recarregar app restaura lista do disco [T].

## 5. Requisitos não-funcionais (RNF) + critérios de aceite

- **RNF-01 Desempenho:** gravar 20 contas ≤ 50 ms; carregar ≤ 20 ms;
  tick O(1) por ciclo (1 `code()` + 1 decode de QR no máx);
  fila câmera ≤ 2 (RAM constante) [T parcial: fila].
- **RNF-02 Confiabilidade:** timer nunca para (reagenda no `finally`)
  [T]; gravação atômica (queda no meio → `.dat` anterior intacto,
  sem `.tmp` residual) [T]; erro de um subsistema não derruba
  os outros (câmera/cofre/QR degradam avisando).
- **RNF-03 Segurança:** segredo/emissor/marcador nunca legíveis
  no `.dat` [T]; `.tmp`/`.dat` `0600`; clipboard auto-limpa 30 s;
  tetos anti-DoS: imagem 20 MB, QR-texto 8192, URI 8192,
  segredo 512, `.dat` 10 MB, labels 256, sondagem 10, colar 8192.
  Limite conhecido: processo da mesma conta Win decifra (§7).
- **RNF-04 Portabilidade:** `totp` só-stdlib (roda em qualquer OS);
  `cofre/camera/qr` importam em qualquer OS e degradam
  (`disponivel()=False`, `[]`, `RuntimeError` claro);
  Pillow preferido p/ unicode paths (cv2 falha com acento).
- **RNF-05 Usabilidade/acessibilidade:** fluxo < 3 cliques;
  contraste ≥ 4.5:1 (suave `#5d6d7e`); Tab só em interativos;
  Enter comporta-se como Enter; feedback ≤ 1 tick (botão 2 s);
  código oculto por padrão (anti-shoulder-surfing).
- **RNF-06 Manutenibilidade:** sem ciclo de import; validação na
  borda com PT-BR; `py_compile` limpo; 97 testes verdes como gate
  (18+31+12+27+9).
- **RNF-07 Compatibilidade:** RFC 6238 Anexo B + RFC 4226 §A
  bit-a-bit [T]; URIs Google/Authy/1Password (`totp`, `SHA-1`,
  padding ausente, `issuer` só-param ou só-label).

## 6. Rastreabilidade requisito ↔ código ↔ teste

| Req | Código | Teste |
|-----|--------|-------|
| RF-01.1/01.2 | `totp.hotp/totp` | `test_totp` RFC |
| RF-01.3–01.5 | `decode_secret/validate/parse_uri` | `test_totp` + fuzz 20 vetores (`auditoria.md` §3) |
| RF-02 | `qr.read_texts/read_otpauth_text` | smoke CLI + `test_gui` QR-do-quadro |
| RF-03 | `camera.LeitorCamera/listar_cameras` | `test_camera` 12 |
| RF-04 | `cofre.Cofre/proteger/decifrar` | `test_cofre` 29 |
| RF-05 | `cli.main/_build_account` | manual (`--watch`, flags) |
| RF-06/07 | `gui.OpenTOTPApp/AnelProgresso/PreviewCamera` | `test_gui` 27 |
| RF-02.3 / RF-03.5 | `leitura_qr.PipelineLeituraQR`, `qr` cadeias, `camera` sincronizada | `test_leitura_qr` (9) |
| RNF-02/03 | `salvar` atômica, `.bak`, tetos, migração v1→v2 | `test_cofre` + `test_gui` falha-gravação |

## 7. Fora de escopo (decisões, não lacunas)

1. Sem senha mestra: DPAPI = conta+máquina; processo da mesma
   conta decifra (igual Keystore/Keychain). Alternativa seria
   Argon2 + lockout total — rejeitada (modo de falha pior).
2. Sem edição de conta (recolar evita erro de digitação).
3. Sem tema em disco, paginação, modo escuro (nesta versão).

## 8. Regras de evolução deste spec

1. Novo comportamento → novo ID (RF/RNF) + aceite + teste [T].
2. Mudança de formato do cofre → bump `VERSAO` + migração +
   teste de ida; nunca quebra leitura da versão anterior
   sem caminho de migração. Aplicado em 2026-12-29: `VERSAO 1 → 2`,
   `MAGIC KEEZ → OTTP`, `MARCADOR keez → opentopt`, com leitura
   e migração dos cofres v1 (mesmo DPAPI).
3. Remover requisito exige justificativa nesta seção
   (data + motivo), nunca edição silenciosa.

