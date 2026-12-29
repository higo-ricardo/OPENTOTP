# OpenTOTP

Autenticador TOTP (2FA) em Python. Tem interface de linha de comando e
interface gráfica: ambas geram o número de 6 dígitos a partir de um QR Code.

## Instalação

```bash
pip install -r requirements.txt
```

Só a leitura de imagem, a câmera e o cofre usam dependências externas
(`zxing-cpp`, `Pillow`, `opencv-python`, `numpy`). O algoritmo TOTP em si
roda com a biblioteca padrão do Python, e o cofre usa só `ctypes`.

## Cofre de contas

As contas lidas pela câmera ou coladas são gravadas em
`%LOCALAPPDATA%\OpenTOTP\cofre.dat`, protegidas pelo **DPAPI** do Windows
(`CryptProtectData`), sem dependência externa. A aba **Contas** lista o que
está guardado, permite trocar de conta e apagar.

O arquivo é um contêiner binário próprio, não um JSON legível:

```
┌───────────────┬──────────────────────────────────┐
│ 8 bytes       │  payload cifrado pelo DPAPI      │
│ OTTP v2 flags │  (JSON das contas + marcador)    │
└───────────────┴──────────────────────────────────┘
O T T P 02 00 00 00 | d0 8c 9d df ...
```

O cabeçalho é o único trecho legível, e ele não diz o que é. O que identifica
o arquivo como cofre do OpenTOTP — o marcador `app` — fica **dentro** do texto
cifrado, então nada de fora revela o que o arquivo guarda. Ao abrir, o app
exige os dois: cabeçalho correto **e** marcador presente. Arquivo com
assinatura errada, versão desconhecida ou truncado é recusado com mensagem
clara.

Nem o segredo, nem o emissor, nem a conta, nem o marcador aparecem legíveis.
20 contas ocupam **2,8 KB**; gravar leva 5 ms, carregar 1 ms.

O arquivo guarda a versão anterior em `cofre.dat.bak` e é escrito de forma
atômica (temporário + `os.replace`): uma queda de energia no meio da gravação
não deixa um cofre truncado.

### O que isto protege — e o que não protege

| | |
|---|---|
| ✅ **Outro usuário ou outra máquina** não abrem | Garantia forte, é o DPAPI |
| ✅ **Editores, gerenciadores de senha e outros apps** não reconhecem o arquivo | Contêiner binário com assinatura e marcador próprios |
| ⚠️ **Outro programa rodando com a sua conta Windows** consegue decifrar | Qualquer processo seu chama `CryptUnprotectData` |

O formato próprio impede que outro programa *reconheça* o arquivo, não que o
*abra contra sua vontade*. Impedir isso de verdade só seria possível não
guardando segredo em disco — e aí a solução seria escanear o QR original a
cada sessão, como fez o Google Authenticator até 2023.

### Por que DPAPI e não senha mestra

É o mesmo modelo do **Google Authenticator**, que amarra a chave ao Android
Keystore e ao iOS Keychain em vez de pedir senha. O DPAPI é o equivalente
direto disso no Windows.

O motivo é o modo de falha: o problema mais comum de 2FA não é o atacante, é
o usuário **trancar-se fora de tudo**. Uma senha mestra errada num app de
2FA apaga de uma vez o acesso a todas as contas. Com DPAPI não existe senha
para esquecer.

**A contrapartida:** o cofre é preso à conta do Windows e à máquina. Ele não
abre em outro PC nem em outro usuário. Para levar as contas a outro lugar,
reescaneie os QR Codes originais dos serviços.

Sem DPAPI (fora do Windows), o app abre normalmente e avisa que as contas
ficam só em memória.

Um `cofre.json` de versões anteriores e um `cofre.dat` do antigo nome
(KEEZ v1) continuam sendo lidos e migrados automaticamente no primeiro uso:
as contas passam para `%LOCALAPPDATA%\OpenTOTP\cofre.dat` no formato OTTP v2,
sem alterar o mecanismo DPAPI. `OPENTOPT_DIR` (ou a variável legada
`KEEZ_DIR`) sobrescreve o diretório do cofre.

### Remover é diferente de limpar

O botão **Limpar**, ao lado de "Copiar código", só tira a conta da tela — é o
que se clica por engano. Apagar de verdade é **Remover do cofre**, na aba
Contas, com confirmação que avisa que, perdido o QR original, aquela conta
não pode mais ser lida.

## Interface gráfica

```bash
python gui.py
```

Uma conta por vez, no estilo Google Authenticator: o código grande dentro
de um anel que esvazia conforme o período acaba. Duas formas de obter a
conta:

- **Câmera** — aponte a webcam para o QR Code; ele é lido sozinho e a conta
  é guardada.
- **Colar** — cole a URI `otpauth://` ou o segredo Base32 que o outro
  aplicativo mostrar.

```
┌────────────────────────────────────────┐
│                OpenTOTP                    │
├────────────────────────────────────────┤
│  ┌──────────────────────────────────┐  │
│  │            ACME Co               │  │
│  │         joao@acme.com            │  │
│  │           ╭─────────╮            │  │
│  │         ╭─╯ 1 3 1    ╰─╮          │  │
│  │         │  8 3 4     │          │  │
│  │          ╰─────╯                │  │
│  │  SHA1 · 6 dígitos · 30s · 10s    │  │
│  │  [Copiar código] [Ver segredo]  │  │
│  └──────────────────────────────────┘  │
│                                        │
│  ┌Câmera─┬Colar─┬Contas──────────────┐ │
│  │  ┌────────────────────────────┐  │ │
│  │  │      quadro da webcam      │  │ │
│  │  └────────────────────────────┘  │ │
│  │  [Ligar câmera] [Trocar câmera]  │ │
│  └──────────────────────────────────┘ │
├────────────────────────────────────────┤
│  ACME Co guardada no cofre.             │
└────────────────────────────────────────┘
```

Nos últimos 5 segundos o anel, os dígitos e o texto ficam vermelhos — o
usuário não deve digitar um código que já expirou. Clicar no anel copia o
código.

### Sobre a câmera

A captura roda em uma thread separada, para que uma webcam lenta ou travada
nunca congele a janela. A interface apenas consome o quadro mais recente de
uma fila de tamanho 2: se ela não acompanha, os quadros antigos são
descartados em vez de acumular. Erros da câmera são registrados pela thread
de leitura e consumidos pela interface na thread principal — mexer em widgets
Tk de fora da thread principal não é seguro. A sondagem de câmeras disponíveis
também é assíncrona, pelo mesmo motivo.

Se não houver webcam, a aba Câmera mostra o motivo e o botão vira
"Tentar de novo". Com mais de uma câmera, "Trocar câmera" circula entre elas.

## Linha de comando

Três formas de fornecer o segredo:

```bash
python main.py qrcode.png                    # 1. imagem com o QR Code
python main.py --url "otpauth://totp/..."    # 2. URI colada
python main.py --secret JBSWY3DPEHPK3PXP     # 3. segredo Base32 direto
```

Saída:

```
  ACME Co:joao@acme.com
  SHA1 | 6 digitos | 30s | renova em 21s

      887  876
```

Para acompanhar a contagem regressiva ao vivo (Ctrl+C para sair):

```bash
python main.py qrcode.png --watch
```

```
  ACME Co:joao@acme.com  887  876  [███████████████░░░░░░░░░] 17s
```

### Opções

| Flag | Padrão | Descrição |
|---|---|---|
| `--digits N` | do QR (6) | Número de dígitos (1–10) |
| `--period N` | do QR (30) | Período em segundos |
| `--algorithm` | do QR (SHA1) | `SHA1`, `SHA256` ou `SHA512` |
| `--watch` | — | Atualiza continuamente com contagem regressiva |

**Os valores do QR têm prioridade.** As flags só sobrescrevem quando
informadas explicitamente — omiti-las mantém o que veio no QR Code:

```bash
python main.py qr.png                              # respeita digits/period/algorithm do QR
python main.py qr.png --digits 8 --period 60       # força 8 dígitos a cada 60s
```

## Testes

```bash
python test_totp.py     # 18 testes: RFC 6238, RFC 4226, parser de URI, Base32
python test_cofre.py    # 31 testes: DPAPI, contêiner binário, migração, atomicidade
python test_camera.py   # 12 testes: captura em thread, fila, erros
python test_gui.py      # 27 testes: janela real, anel, abas, cofre
```

Os testes da câmera substituem o `cv2.VideoCapture` por um duble, então rodam
em máquina com ou sem webcam. Os do cofre usam um diretório temporário por
teste, então nada toca no `%LOCALAPPDATA%` de quem roda. Os da interface sobem
a janela de verdade (sem clicar) e comparam os widgets com o núcleo TOTP — foi
assim que apareceram o `pack` que escondia o contador, o diálogo travado em
1×1, o preview empurrando os botões para fora da tela e o `_tick` que
congelava a janela em silêncio quando algo levantava.

## Estrutura

```
main.py            entrada da CLI
gui.py             entrada da interface gráfica
opentopt/totp.py   núcleo RFC 4226/6238 + parser de otpauth://  (só stdlib)
opentopt/qr.py     decodificação de QR em imagem                (zxing-cpp)
opentopt/camera.py captura da webcam em thread                  (OpenCV)
opentopt/cofre.py  contas gravadas com DPAPI                    (só ctypes)
opentopt/cli.py    interface de linha de comando
opentopt/gui.py    interface gráfica (Tkinter)
test_totp.py       testes do núcleo
test_cofre.py      testes do cofre
test_camera.py     testes da câmera
test_gui.py        testes da interface
```

## Como funciona

1. **Câmera:** quadros da webcam são lidos em thread e passam pelo `zxing-cpp`
   continuamente; o primeiro `otpauth://` achado vira a conta e a câmera é
   desligada. **Colar:** o texto é `otpauth://` ou Base32.
   **CLI:** a imagem passa pelo `zxing-cpp` (lida bem QR Codes pequenos, com
   bordas largas, rotacionados e vários na mesma imagem); o OpenCV é a reserva.
2. O texto virado em conta é uma URI `otpauth://totp/...`. Dela saem o
   segredo Base32, o emissor, a conta, o algoritmo, os dígitos e o período.
3. O código é `HMAC(segredo, contador)` truncado e reduzido por módulo
   (`RFC 4226`), onde `contador = hora_unix // período` (`RFC 6238`).
4. Ao guardar, a conta vira JSON com o segredo em Base32 canônico, recebe o
   marcador interno `app`, o JSON inteiro é cifrado com `CryptProtectData` e
   gravado com um cabeçalho de 8 bytes, de forma atômica.

> **Segurança:** o cofre é preso à conta do Windows e à máquina, e não abre
> em outro PC. O formato binário impede que outros programas reconheçam o
> arquivo, mas não que um processo rodando com a sua conta o decifre. O
> segredo Base32 equivale à senha da conta: quem tiver acesso a ele
> reconstrói todos os códigos, mesmo sem abrir o cofre.
