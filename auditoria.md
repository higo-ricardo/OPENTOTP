# Auditoria de Bugs e Vulnerabilidades — OpenTOTP

**Data:** 14/10/2026
**Escopo:** `opentopt/totp.py`, `opentopt/qr.py`, `opentopt/camera.py`, `opentopt/cofre.py`, `opentopt/cli.py`, `opentopt/gui.py`, `main.py`, `gui.py`
**Veredito pós-correção:** 86 testes passando (totp 18/18 · cofre 29/29 · camera 12/12 · gui 27/27), `py_compile` limpo, vetores RFC 6238/4226 intactos.

> Registra o que foi **encontrado**, a severidade e a **correção aplicada**. Tudo reproduzido com a stdlib + testes do próprio repo.

## 1. Bugs funcionais (quebravam uso legítimo)

### B1 — CRÍTICO — `opentopt/cofre.py :: _carregar_legado` lia o arquivo errado
Lia `self.caminho` (o `.dat` novo) em vez do `.json` legado de `_caminho_legado()`. Migração de versão antiga nunca funcionava. **Correção:** lê `antigo.read_text()`; erro cita `antigo.name`; `b64decode(..., validate=True)` com `CofreAlterado` em dado inválido (antes `binascii.Error` vazava cru).

### B2 — `opentopt/cofre.py :: conta_de_dict` — coerção silenciosa
`str(True)` → `"True"` passava como algoritmo; `int("6.5")` vazava `ValueError` em inglês; `issuer=123` virava `"123"`. **Correção:** rejeita `bool`/tipo errado em `algorithm`/`digits`/`period` com `CofreAlterado` claro; `issuer`/`name` validados como `str` com limite de 256 chars (`_texto_limite()`).

### B3 — `opentopt/totp.py :: hotp` — `KeyError` em algoritmo inválido
`ALGORITHMS[algorithm.upper()]` derrubava a GUI com `KeyError` (fora do `except ValueError`). **Correção:** lookup com `try/except KeyError` → `ValueError`; normaliza `"SHA-1"` → `"SHA1"` (antes só `parse_uri` fazia isso).

### B4 — `opentopt/qr.py :: _read_with_zxing` — `SystemExit` por dependência ausente
`raise SystemExit` matava o processo no meio da GUI/testes e impedia fallback ao OpenCV. **Correção:** virou `RuntimeError`; `read_texts()` captura, tenta OpenCV e só então reporta.

### B5 — `opentopt/totp.py :: decode_secret` — só removia espaço literal
`.replace(" ", "")` deixava `\t\n\r`. Segredo copiado de e-mail com quebra de linha falhava. **Correção:** `_normalizar_segredo()` com `re.sub(r"\s+", "", ...)`.

### B6 — `opentopt/totp.py :: validate` — aceitava `bool` e `period` absurdo
`digits=True` passava (`bool` é `int`); `period=10**12` gerava barra gigante no `--watch`. **Correção:** rejeita `bool`; `period` em `1..86400`; `algorithm` aceita `str` + normaliza hífen.

### B7 — `opentopt/totp.py :: parse_uri` — `IndexError` e conta sem nome
`?secret` sem valor dava `IndexError`; path vazio criava conta com `name=""`. **Correção:** checa lista vazia → `ValueError`; exige nome não-vazio; `_inteiro_da_query` usa regex `^[+-]?\d+$` (rejeita `6.5`, `0x10` em português).

### B8 — `opentopt/gui.py :: _copiar` — `TclError` quebrava o clique
Clipboard indisponível (RDP/VM) levantava exceção não tratada. **Correção:** `try/except TclError` com aviso na status bar.

### B9 — `opentopt/camera.py` — handle de câmera podia vazar
Exceção entre `VideoCapture()` e `release()` deixava dispositivo aberto. **Correção:** `try/finally` com `release()` protegido em `_sondar` e `listar_cameras`.

## 2. Vulnerabilidades e vetores de DoS / endurecimento

> Sem RCE remota (app sem rede). Risco real: DoS local, vazamento de TOTP e exceção crua.

| ID | Vetor | Sev. | Antes | Depois |
|----|-------|------|-------|--------|
| V1 | PNG de 500 MB | Média | lido inteiro p/ numpy → estouro RAM | recusado > 20 MB via `stat()` antes de alocar (`qr.py`) |
| V2 | QR com MBs de texto | Média | propagava p/ URI/label/cofre | truncado em 8192 chars na leitura (`qr.py`) |
| V3 | URI de 100 KB | Baixa | label gigante travava UI | recusada > 8 KB; label/issuer máx 256 (`totp.py`) |
| V4 | Segredo de 10 mil chars | Baixa | `b32decode` alocava tudo | recusado > 512 chars (`totp.py`) |
| V5 | `.dat` de 2 GB plantado | Média | `read_bytes()` inteiro na RAM | recusado > 10 MB (`cofre.py :: carregar`) |
| V6 | `sondar(range(1000))` | Média | centenas de `VideoCapture` | máx 10 índices, validados 0–9 (`camera.py`) |
| V7 | `iniciar(-1)` | Baixa | negativo chegava ao OpenCV | validado `0..9` (`camera.py`) |
| V8 | Colar de MBs na GUI | Baixa | regex sobre texto inteiro | limite 8192 chars (`gui.py`) |
| V9 | TOTP no clipboard p/ sempre | Média | próximo `Ctrl+V` vazava código | auto-limpa em 30 s se inalterado (`gui.py`) |
| V10 | `.tmp`/`.dat` com ACL herdada | Média | legível p/ outros usuários; `.tmp` abandonado na falha | criado `0600` via `os.open()`; `.tmp` removido no `except` (`cofre.py`) |
| V11 | `Crypt32.dll` ausente (Wine) | Baixa | `OSError` cru vazava | vira `PlataformaIncompativel`, app segue em memória (`cofre.py`) |
| V12 | `proteger`/`decifrar` sem checagem | Baixa | `b""`/blob gigante ia ao DPAPI | valida tipo/não-vazio + teto 10 MB (`cofre.py`) |
| V13 | `totp`/`seconds_remaining` sem validar | Baixa | `period=0` → `ZeroDivisionError` | validam tudo, levantam `ValueError` (`totp.py`) |
| V14 | CLI `--watch` c/ `period` absurdo | Baixa | barra de `period` chars a 4 fps | barra máx 60; `period > 86400` recusado; label máx 80 (`cli.py`) |
| V15 | Falha `copy2`/`replace` | Baixa | `OSError` cru | vira `CofreInacessivel`; `.tmp` limpo (`cofre.py`) |

Notas: `decode_secret` captura `(ValueError, binascii.Error)` (em algumas versões `b32decode` levanta `binascii.Error`, que não herda de `ValueError`); `cli.py` captura `RuntimeError` (falta de `zxing-cpp`/`Pillow`); `_colado_para_conta` aceita `\s` consistente com `_normalizar_segredo`.

## 3. Matriz de vetores testados (fuzz manual, 20 casos)

```
ok  decode int → ValueError            ok  totp digits True → ValueError
ok  parse None → ValueError            ok  totp digits 99 → ValueError
ok  hotp alg "MD5" → ValueError        ok  remaining(0) → ValueError
    (antes: KeyError)                      (antes: ZeroDivisionError)
ok  hotp counter -1 → ValueError       ok  remaining(-5) → ValueError
ok  hotp counter True → ValueError     ok  segredo 600 chars → ValueError
    (antes: aceitava)                      (teto 512)
ok  hotp key vazia → ValueError        ok  segredo c/ tab/newline → ACEITO
ok  totp timestamp "x" → ValueError         (correto: whitespace é legítimo)
    (antes: TypeError)                 ok  uri sem nome → ValueError
ok  totp period 0 → ValueError             (antes: nome vazio)
    (antes: ZeroDivisionError)         ok  uri ?secret= vazio → ValueError
ok  totp period 10**12 → ValueError         (antes: IndexError)
    (antes: aceitava)                  ok  uri digits=6.5 → ValueError PT
                                       ok  uri digits=0x10 → ValueError
                                       ok  uri 9 KB → ValueError (teto 8 KB)
Resultado: 19/20 rejeitados com ValueError + 1 aceito corretamente.
```

Compatibilidade: RFC 6238 Anexo B (SHA1/256/512) e RFC 4226 HOTP intactos; segredos com padding/minúsculos/espaçados aceitos; `"SHA-1"` e `"sha256"` normalizam; round-trip do cofre + migração + `.bak` + atomicidade cobertos pelos testes.

## 4. Limitação honesta (não corrigível neste modelo)

**Qualquer processo na mesma conta Windows decifra o cofre via `CryptUnprotectData`.** Inerente ao DPAPI sem senha mestra — mesmo modelo do Google Authenticator (Keystore/Keychain). O formato binário impede que outro programa *reconheça* o arquivo, não que o *abra*. Proteção contra malware na própria sessão exigiria outro modelo (não guardar segredo em disco, ou senha mestra com Argon2 — que cria risco de lockout total). O `README.md` já documenta isso; nenhum código promete o contrário sem mudar o modelo.

## 5. Como revalidar

```bash
python test_totp.py     # 18 testes
python test_cofre.py    # 29 testes
python test_camera.py   # 12 testes
python test_gui.py      # 27 testes
python -m py_compile opentopt/totp.py opentopt/qr.py opentopt/camera.py opentopt/cofre.py opentopt/cli.py opentopt/gui.py main.py gui.py
```

*Revisão de código + verificação manual em 14/10/2026. Escopo: código-fonte; sem rede (o app não tem rede) e sem pentest de malware.*
