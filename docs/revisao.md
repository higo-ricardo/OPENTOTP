# KEEZ — Revisão técnica e proposta de refatoração

**Documento:** `revisao.md`  
**Escopo:** revisão do aplicativo de autenticação TOTP KEEZ, arquitetura, organização do código, padrões de projeto, segurança e roadmap.

> **Limite da análise:** foram considerados `gui.py`, `main.py`, `README.md`, `requirements.txt`, `spec.md`, `camera.py`, `cli.py`, `cofre.py`, `gui(1).py`, `qr.py`, `totp.py` e `LICENSE`. Os testes citados na documentação não foram disponibilizados, portanto não foi possível confirmar sua execução ou cobertura. O upload pode ter achatado a árvore original; a estrutura proposta abaixo é uma recomendação, não uma afirmação sobre a organização original.

## 1. Resumo executivo

Recomenda-se **refatoração incremental**, sem reescrever o KEEZ do zero. O núcleo TOTP pode ser preservado, enquanto as responsabilidades da interface, persistência, câmera e leitura de QR são separadas.

Arquitetura recomendada: **monólito modular com Clean Architecture e Ports and Adapters (Hexagonal)**. O sistema permanece simples, sem a complexidade desnecessária de microsserviços.

Prioridades:
1. Separar domínio, aplicação, infraestrutura e apresentação.
2. Reduzir a responsabilidade da classe `KeezApp`.
3. Isolar DPAPI, serialização, repositório e migração do cofre.
4. Formalizar o ciclo de vida da câmera e o uso de threads.
5. Executar leitura QR fora da thread principal da GUI.
6. Proteger os fluxos de cópia e exibição de códigos e segredos.
7. Fortalecer validações, testes e automação de qualidade.

## 2. Diagnóstico dos módulos

### `totp.py` — domínio TOTP/HOTP

**Pontos positivos:** implementa HOTP/TOTP; suporta SHA-1, SHA-256 e SHA-512; possui `Account` imutável com `dataclass(frozen=True)`; contém operações de criação por segredo e interpretação de URI.

**Melhorias:**
- Validar invariantes de `Account` na criação (`__post_init__` ou fábricas).
- Validar algoritmo, dígitos, período e segredo em um ponto central.
- Rejeitar timestamps inválidos ou não finitos.
- Definir política para segredos Base32 inválidos ou curtos.
- Validar URI `otpauth://` com parâmetros ausentes, duplicados ou malformados.
- Preservar testes com vetores oficiais das RFC 4226 e RFC 6238.
- Não misturar formatação visual com cálculo criptográfico.

O módulo deve ser independente de GUI, câmera, arquivos e sistema operacional.

### `cofre.py` — persistência e proteção

**Pontos positivos:** utiliza DPAPI via `ctypes`, possui serialização e backup, e usa arquivo temporário com `os.replace`, reduzindo risco de gravação parcial.

**Problema arquitetural:** concentra proteção criptográfica, serialização, persistência, backup e possivelmente migração.

**Separação proposta:**
- `DpapiProvider`: protege/desprotege bytes usando DPAPI.
- `AccountSerializer`: converte contas para/de formato persistido.
- `VaultRepository`: coordena leitura e gravação.
- `VaultMigrator`: migra versões antigas do formato.
- `BackupManager`: gerencia backup e restauração, se necessário.

**Segurança:**
- Nunca registrar segredos, URIs completas ou códigos TOTP.
- Não usar fallback silencioso para texto puro quando DPAPI falhar.
- Testar arquivo truncado/adulterado, versão desconhecida, falha de escrita e restauração.
- Considerar flush/fsync quando aplicável, além da atomicidade de `os.replace`.
- DPAPI já fornece proteção criptográfica e autenticação dos dados protegidos; não adicionar criptografia duplicada sem requisito.
- Objetos `bytes` imutáveis do Python não permitem garantir zeragem segura da memória.

### `camera.py` — captura e concorrência

A captura em thread separada e a fila limitada são uma boa base. Entretanto, o encerramento com espera limitada pode deixar uma thread ativa; uma nova captura não deve começar antes de a anterior terminar. Estado, erros e resultados compartilhados precisam de sincronização.

Formalizar estados:

```python
from enum import Enum, auto

class CameraState(Enum):
    STOPPED = auto()
    STARTING = auto()
    RUNNING = auto()
    STOPPING = auto()
    ERROR = auto()
```

A câmera publica frames/resultados por fila thread-safe. A GUI consome resultados pela thread principal. A decodificação QR deve ocorrer em worker separado, com limite de fila e política para descartar frames antigos.

### `qr.py` — leitura QR

ZXing com OpenCV como alternativa é uma boa direção e se aproxima de Strategy/Chain of Responsibility.

Melhorias:
- Definir contrato `QRReader`.
- Implementar adaptadores independentes para ZXing e OpenCV.
- Padronizar resultados e exceções.
- Limitar resolução/tamanho de imagem e trabalho por frame.
- Não expor detalhes das bibliotecas à GUI.
- Executar decodificação fora da thread principal.

### `gui(1).py` — interface

A classe `KeezApp`, com cerca de 945 linhas no arquivo analisado, concentra construção visual, navegação, contas, TOTP, cofre, câmera, QR, clipboard e erros. Isso viola SRP e dificulta testes.

Decomposição sugerida:
- `MainWindow`: composição da janela.
- `AccountsView`: lista e seleção.
- `AccountCard`: apresentação de conta.
- `CameraView`: visualização e controles.
- `ProgressRing`: indicador de tempo.
- `AccountController`: ações de conta.
- `TotpController`: atualização de código.
- `CameraController`: coordenação da câmera.
- Casos de uso: operações de negócio.

**Tkinter:** widgets só devem ser manipulados pela thread principal. Workers publicam resultados em filas; a GUI os consome via `root.after(...)`. Não atualizar widgets diretamente de threads secundárias.

**Temporização TOTP:** código e tempo restante devem derivar de uma única leitura do timestamp por atualização. Separar atualização do código (quando muda o período) da animação visual. Um timer de 50 ms/20 FPS pode ser desnecessário para o código TOTP.

### Clipboard e segredos

- Não incluir códigos ou segredos em logs e mensagens de status.
- Evitar que um timer antigo apague uma cópia mais recente.
- Associar a limpeza agendada a um identificador/geração da cópia.
- Antes de limpar, verificar se o clipboard ainda contém o valor copiado pelo KEEZ.
- Distinguir “copiar código” de “revelar segredo”; manter segredo oculto por padrão.

### `cli.py` e pontos de entrada

`argparse` é adequado. GUI e CLI devem chamar os mesmos casos de uso, sem duplicar regras. Os pontos de entrada devem apenas montar dependências, selecionar interface e iniciar a aplicação.

### Dependências

NumPy é importado pelo código de QR, mas não aparece explicitamente em `requirements.txt` no material analisado. Se for importação direta, deve ser dependência direta. Recomenda-se centralizar dependências e ferramentas em `pyproject.toml`.

## 3. Arquitetura proposta

```text
┌────────────────────────────────────────────────────┐
│ PRESENTATION                                       │
│ GUI Tkinter · CLI argparse · Controllers           │
└──────────────────────┬─────────────────────────────┘
                       │
                       ▼
┌────────────────────────────────────────────────────┐
│ APPLICATION                                        │
│ Use Cases · Services · Ports                       │
│ AddAccount · RemoveAccount · GenerateCode          │
│ ImportAccount · ListAccounts · SelectAccount       │
└──────────────────────┬─────────────────────────────┘
                       │
                       ▼
┌────────────────────────────────────────────────────┐
│ DOMAIN                                             │
│ Account · Secret · TotpConfig · HOTP/TOTP          │
│ Regras de negócio e exceções                       │
└────────────────────────────────────────────────────┘

INFRASTRUCTURE implementa as portas:
DPAPI · Vault Repository · Serializer · QR · Camera · Clipboard

BOOTSTRAP / COMPOSITION ROOT:
instancia implementações e injeta dependências.
```

Regras de dependência:
- Domínio não importa Tkinter, OpenCV, ZXing, DPAPI ou módulos de sistema.
- Aplicação depende de contratos (`Protocol`), não de implementações concretas.
- Infraestrutura implementa os contratos.
- Apresentação chama casos de uso e apresenta resultados.
- `bootstrap` monta as dependências.

## 4. Estrutura de diretórios sugerida

```text
keez/
├── pyproject.toml
├── README.md
├── LICENSE
├── spec.md
├── src/
│   └── keez/
│       ├── __init__.py
│       ├── __main__.py
│       ├── domain/
│       │   ├── entities/account.py
│       │   ├── value_objects/secret.py
│       │   ├── value_objects/totp_config.py
│       │   ├── services/totp_generator.py
│       │   ├── services/hotp_generator.py
│       │   └── exceptions.py
│       ├── application/
│       │   ├── ports/account_repository.py
│       │   ├── ports/qr_reader.py
│       │   ├── ports/camera.py
│       │   ├── ports/clipboard.py
│       │   ├── use_cases/add_account.py
│       │   ├── use_cases/remove_account.py
│       │   ├── use_cases/list_accounts.py
│       │   ├── use_cases/select_account.py
│       │   ├── use_cases/generate_code.py
│       │   └── use_cases/import_account.py
│       ├── infrastructure/
│       │   ├── persistence/vault_repository.py
│       │   ├── persistence/dpapi_provider.py
│       │   ├── persistence/serializer.py
│       │   ├── persistence/migrations.py
│       │   ├── persistence/backup_manager.py
│       │   ├── qr/zxing_decoder.py
│       │   ├── qr/opencv_decoder.py
│       │   ├── camera/opencv_camera.py
│       │   ├── camera/camera_worker.py
│       │   └── system/clipboard.py
│       ├── presentation/
│       │   ├── cli/commands.py
│       │   ├── cli/formatter.py
│       │   └── gui/
│       │       ├── app.py
│       │       ├── controllers/account_controller.py
│       │       ├── controllers/camera_controller.py
│       │       ├── controllers/totp_controller.py
│       │       ├── views/main_window.py
│       │       ├── views/accounts_view.py
│       │       ├── views/account_card.py
│       │       ├── views/camera_view.py
│       │       └── widgets/progress_ring.py
│       └── bootstrap/container.py
└── tests/
    ├── unit/domain/
    ├── unit/application/
    ├── integration/persistence/
    ├── integration/qr/
    ├── integration/camera/
    └── e2e/
```

A estrutura é um destino evolutivo. Não criar arquivos vazios sem responsabilidade real.

## 5. SOLID aplicado

- **SRP:** separar janela, controladores, casos de uso, persistência e dispositivos.
- **OCP:** permitir novos repositórios e leitores QR por implementação de contratos.
- **LSP:** todas as implementações devem respeitar retornos, estados e exceções definidos no contrato.
- **ISP:** usar interfaces pequenas (`AccountRepository`, `QRReader`, `Camera`, `Clipboard`).
- **DIP:** casos de uso dependem de abstrações; `bootstrap` injeta implementações.

## 6. Design patterns

| Padrão | Aplicação | Prioridade |
|---|---|---|
| Repository | Isolar persistência do cofre | Alta |
| Dependency Injection | Injetar repositório, câmera, QR e clipboard | Alta |
| Adapter | Encapsular DPAPI, OpenCV, ZXing e clipboard | Alta |
| Strategy | Leitores QR e políticas substituíveis | Média |
| State | Estados do ciclo de vida da câmera | Alta |
| Facade | Simplificar importação de URI/QR | Média |
| Observer/Event | Comunicar resultados da câmera e alterações | Média |
| Command | Ações CLI/GUI, se trouxer benefício concreto | Baixa |
| Chain of Responsibility | Tentar decodificadores QR em sequência | Média |

Não aplicar padrões por formalidade. Uma função ou dicionário simples é preferível a uma hierarquia desnecessária.

## 7. Exemplos de código

Os trechos são esboços de arquitetura e precisam ser adaptados aos tipos e contratos reais do projeto.

### Porta de repositório

```python
from typing import Protocol
from keez.domain.entities.account import Account

class AccountRepository(Protocol):
    def list_accounts(self) -> list[Account]: ...
    def get(self, account_id: str) -> Account | None: ...
    def save(self, account: Account) -> None: ...
    def delete(self, account_id: str) -> None: ...
```

### Caso de uso

```python
from keez.application.ports.account_repository import AccountRepository
from keez.domain.entities.account import Account

class AddAccount:
    def __init__(self, repository: AccountRepository) -> None:
        self._repository = repository

    def execute(self, account: Account) -> None:
        if self._repository.get(str(account.id)) is not None:
            raise ValueError("Conta já cadastrada.")
        self._repository.save(account)
```

O exemplo pressupõe identificador estável. A proposta é adotar UUID interno, mantendo `issuer` e `name` como atributos de apresentação.

### Porta QR

```python
from typing import Protocol

class QRReader(Protocol):
    def read(self, image: object) -> str | None:
        ...
```

O tipo de imagem deve ser refinado de acordo com a biblioteca utilizada. A aplicação não deve depender dos tipos internos de OpenCV/ZXing.

### Composição de dependências

```python
class AppContainer:
    def __init__(self) -> None:
        self.account_repository = build_account_repository()
        self.add_account = AddAccount(self.account_repository)
        self.list_accounts = ListAccounts(self.account_repository)
        self.generate_code = GenerateCode()
```

As fábricas e os casos de uso precisam ser implementados. O objetivo é concentrar a criação das dependências no bootstrap.

### Snapshot TOTP consistente

```python
import time

def get_totp_snapshot(generator, account):
    now = time.time()
    code = generator.generate(account, timestamp=now)
    remaining = account.period - (int(now) % account.period)
    return {"code": code, "seconds_remaining": remaining}
```

Ajustar a chamada à assinatura real do gerador. O princípio é usar uma única leitura temporal para código e contador.

### Limpeza segura do clipboard

A limpeza agendada deve carregar um identificador de geração. Quando o prazo vencer, só deve limpar se aquela geração continuar atual e se o clipboard ainda contiver o valor copiado pelo KEEZ. Assim, callbacks antigos não apagam cópias novas nem conteúdo de outras aplicações.

## 8. Identidade e validação da conta

Recomenda-se UUID interno estável. `issuer + name` não deve ser a única identidade técnica, pois rótulos iguais podem existir em contas distintas.

Modelo conceitual:

```python
from dataclasses import dataclass
from uuid import UUID

@dataclass(frozen=True)
class Account:
    id: UUID
    issuer: str
    name: str
    secret: bytes
    algorithm: str = "SHA1"
    digits: int = 6
    period: int = 30
```

Validar identificador, emissor, nome, segredo, algoritmo permitido, quantidade de dígitos e período. Se o formato atual não possuir UUID, a migração deve gerar identificadores uma única vez e preservar a associação entre contas e dados.

## 9. Estratégia de testes

A documentação menciona 86 testes em quatro arquivos, mas esses arquivos não foram fornecidos. A quantidade e cobertura não estão confirmadas.

**Unitários**
- Vetores HOTP da RFC 4226 e TOTP da RFC 6238.
- SHA-1, SHA-256 e SHA-512.
- Limites de período e virada de contador.
- Segredos Base32 inválidos.
- URIs `otpauth://` malformadas.
- Invariantes de `Account`.
- Casos de uso com repositório em memória/mock.

**Integração**
- Serialização/desserialização.
- DPAPI em Windows.
- Operações do cofre, backup e restauração.
- Arquivo truncado/adulterado e versão desconhecida.
- Leitores QR com imagens válidas e inválidas.
- Ciclo de vida e encerramento da câmera.

**E2E**
- Inicialização da GUI e CLI.
- Adicionar, selecionar e remover contas.
- Importar por QR.
- Copiar código e limpar clipboard com segurança.
- Tratar falhas de câmera e armazenamento sem travar a interface.

**Ferramentas:** `pytest`, `pytest-cov`, `hypothesis`, `ruff` e `mypy` ou `pyright`. Cobertura percentual não substitui testes explícitos dos fluxos críticos.

## 10. Roadmap

### Etapa 1 — Fundação
- Preservar baseline funcional.
- Identificar árvore real e pontos de entrada.
- Executar testes existentes e registrar resultados.
- Criar `pyproject.toml`; configurar pytest e Ruff.
- Declarar NumPy diretamente, se continuar sendo importado diretamente.

**Aceite:** aplicação executa e resultado dos testes existentes está registrado.

### Etapa 2 — Domínio
- Isolar conta, segredo, configuração e geradores.
- Validar invariantes.
- Preservar vetores RFC.
- Remover dependências de GUI/infraestrutura.

**Aceite:** testes de domínio executam sem Tkinter, OpenCV, DPAPI ou arquivos.

### Etapa 3 — Persistência e segurança
- Separar DPAPI, serializer e repository.
- Versionar formato e definir migração.
- Testar falhas de leitura, escrita, backup e restauração.

**Aceite:** persistência testável por contrato e sem exposição de segredos.

### Etapa 4 — Câmera e QR
- Definir contratos.
- Formalizar estados da câmera.
- Separar captura e decodificação.
- Garantir atualização da GUI pela thread principal.
- Encerrar workers corretamente.

**Aceite:** iniciar/parar repetidamente não deixa threads órfãs nem bloqueia a interface.

### Etapa 5 — GUI e CLI
- Criar casos de uso compartilhados.
- Decompor `KeezApp`.
- Remover acesso direto à infraestrutura pelos widgets.
- Corrigir temporização TOTP e clipboard.

**Aceite:** GUI e CLI usam os mesmos casos de uso e são testáveis separadamente.

### Etapa 6 — Qualidade
- Automatizar testes e lint em CI.
- Adicionar regressões para defeitos corrigidos.
- Documentar arquitetura, backup, recuperação e limites de segurança.

**Aceite:** pipeline reproduzível e documentação coerente com o sistema.

## 11. Decisões arquiteturais pendentes

Estas opções precisam de confirmação; não devem ser tratadas como decisões aprovadas.

| Tema | Alternativas | Padrão sugerido para discussão |
|---|---|---|
| Plataformas | Windows; Windows/Linux/macOS; futura expansão Android | Windows inicialmente |
| GUI | Tkinter; PySide6; Tkinter isolado para substituição | Manter Tkinter inicialmente |
| Armazenamento | DPAPI/equivalentes; senha mestra; híbrido | DPAPI no Windows com abstração |
| Sincronização | Nenhuma; import/export criptografado; nuvem | Nenhuma inicialmente |
| Identidade | UUID; `issuer + name`; UUID com rótulos | UUID interno |
| Migração | Estrita; correções preservando dados; redesign | Conservadora, preservando dados |

Confirmar essas escolhas antes de alterações que afetem persistência, compatibilidade ou plataforma.

## 12. Diretrizes finais

1. Não reescrever o KEEZ inteiro sem evidência de necessidade.
2. Não introduzir microsserviços.
3. Manter o núcleo TOTP pequeno, determinístico e testado.
4. Não deixar a GUI conhecer DPAPI, OpenCV ou ZXing.
5. Não executar operações demoradas na thread principal.
6. Não registrar segredos, códigos ou URIs sensíveis.
7. Preservar os dados em qualquer migração.
8. Adotar padrões somente quando reduzirem acoplamento ou esclarecerem responsabilidades.
9. Refatorar por fatias verticais, mantendo o app utilizável.
10. Tratar a estrutura como destino evolutivo, não como obrigação de criar arquivos vazios.

## 13. Referências técnicas

- RFC 4226 — HOTP: An HMAC-Based One-Time Password Algorithm.
- RFC 6238 — TOTP: Time-Based One-Time Password Algorithm.
- Documentação Python: `dataclasses`, `typing.Protocol`, `threading`, `queue` e `argparse`.
- Documentação Tkinter: loop de eventos e atualização de widgets pela thread principal.
- Documentação Microsoft DPAPI: `CryptProtectData` e `CryptUnprotectData`.

---

**Conclusão:** o KEEZ deve evoluir para um monólito modular, com domínio TOTP independente, casos de uso explícitos, infraestrutura substituível e interfaces finas. O maior ganho imediato está em reduzir o acoplamento da GUI, formalizar a concorrência da câmera e tornar persistência e fluxos sensíveis mais testáveis.
