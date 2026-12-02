# GoDNS

Servidor DNS local com bloqueio de domínios, cache em memória e cliente próprio via terminal, escrito em Go.

Projeto desenvolvido para a disciplina **CIC0093 — Linguagens de Programação** (Turma 01, 2026/2, Prof. Marcelo Ladeira).

## Funcionalidades

- **Servidor DNS UDP (`cmd/godns`)**: escuta em porta configurável (padrão `8053`), processa cada consulta em uma goroutine isolada e protege o processo contra pacotes malformados com `defer`/`recover`.
- **Bloqueio de domínios (`internal/blocklist`)**: bloqueia domínios e subdomínios a partir de uma lista embutida no binário via `go:embed` (`ads.site.com`, `doubleclick.net`, `anuncios.com.br`), com suporte a carregamento de arquivo externo.
- **Protocolo DNS próprio (`internal/dnsmsg`)**: interpreta consultas e respostas DNS manualmente sobre `encoding/binary`, incluindo validação de cabeçalho, ponteiros de compressão (com limite de saltos contra laços infinitos), montagem de respostas (`NXDOMAIN`, `SERVFAIL`, `0.0.0.0` / `::`) e leitura/atualização de TTLs.
- **Cache concorrente (`internal/cache`)**: armazena respostas em memória protegidas por `sync.RWMutex`, clonando os bytes e substituindo os 2 primeiros bytes pelo ID da nova consulta.
- **Painel de estatísticas (`internal/stats`)**: exibe em tempo real no terminal total de pacotes, bloqueios, acertos/erros de cache, erros de pacote, panics, goroutines ativas e os itens mais frequentes.
- **Cliente DNS de linha de comando (`cmd/cliente`)**: envia consultas UDP com timeout configurável, valida a resposta (ID e pergunta) e exibe status, flags, seções (`respostas`, `autoridade`, `adicional`), tamanho e duração.

## Estrutura do projeto

```text
GoDNS/
├── go.mod
├── cmd/
│   ├── godns/
│   │   └── main.go              # Montagem da configuração, dos módulos e do painel
│   └── cliente/
│       ├── main.go              # Cliente DNS de terminal (-server, -domain, -type, -timeout)
│       └── main_test.go         # Testes do cliente com servidor UDP simulado
└── internal/
    ├── blocklist/
    │   ├── blocklist.go         # Carregamento (embutido/arquivo), normalização e verificação de subdomínios
    │   └── default.txt          # Lista padrão embutida com go:embed
    ├── cache/
    │   └── cache.go             # Cache concorrente com RWMutex e substituição de ID
    ├── config/
    │   └── config.go            # Leitura e validação de flags (-port, -upstream, -timeout, -blocklist)
    ├── dnsmsg/
    │   ├── dnsmsg.go            # Parser, montagem de respostas, compressão de nomes e manipulação de TTL
    │   └── dnsmsg_test.go       # Testes unitários, fuzzing e benchmarks do protocolo
    ├── resolver/
    │   ├── upstream.go          # Consulta UDP com deadline e validação da resposta
    │   └── upstream_test.go     # Respostas válidas e inválidas do upstream
    ├── server/
    │   ├── server.go            # Laço UDP, bloqueio, cache, upstream e encerramento
    │   └── server_test.go       # Fluxo de consulta, concorrência e encerramento
    └── stats/
        └── stats.go             # Contadores atômicos e painel no terminal
```

> O servidor valida cada consulta, aplica a blocklist e consulta o cache. Quando precisa do upstream, usa um único prazo para conexão, escrita e leitura. Se a consulta externa falhar, o cliente recebe `SERVFAIL`. Ao receber Ctrl+C, o servidor conclui as consultas em andamento e fecha o socket.

## Pré-requisitos

- **Go** instalado na máquina (versão declarada no `go.mod`: `1.27.3`).

Confira a instalação:

```bash
go version
```

## Como rodar passo a passo

### 1. Subir o servidor GoDNS

Na raiz do repositório (`GoDNS/`), execute:

```bash
go run ./cmd/godns -port 8053
```

O upstream padrão é `1.1.1.1:53` e o timeout é de `2s`. Use `-upstream host:porta` e `-timeout 500ms` para trocá-los. A opção `-blocklist caminho` carrega uma lista do arquivo indicado.

> Use uma porta alta como `8053` durante o desenvolvimento. A porta padrão do DNS (`53`) exige privilégios de administrador no Windows e de root no Linux/macOS (onde também pode estar ocupada pelo `systemd-resolved`).

Se preferir gerar os executáveis primeiro:

```bash
# Linux / macOS
go build -o godns ./cmd/godns
go build -o cliente ./cmd/cliente
./godns -port 8053

# Windows (PowerShell)
go build -o godns.exe ./cmd/godns
go build -o cliente.exe ./cmd/cliente
.\godns.exe -port 8053
```

Com o servidor rodando, o terminal passa a exibir o painel de estatísticas atualizado a cada segundo.

### 2. Fazer consultas com o cliente do projeto

Abra **outro terminal** na raiz do projeto e execute o `cmd/cliente`.

Opções disponíveis no cliente:

| Flag | Padrão | Descrição |
| --- | --- | --- |
| `-server` | `127.0.0.1:8053` | Endereço do servidor DNS (`host:porta`) |
| `-domain` | *(obrigatório)* | Domínio a consultar (também pode ser passado como argumento posicional) |
| `-type` | `A` | Tipo de registro (`A`, `AAAA`, `CNAME`, `MX`, `NS`, `PTR`, `SOA`, `TXT`, `TYPE<n>`) |
| `-timeout` | `2s` | Tempo máximo de espera pela resposta |

Exemplos de uso:

**Consulta normal (registro A):**
```bash
go run ./cmd/cliente -server 127.0.0.1:8053 -domain example.com -type A
```

**Outros tipos de registro (`AAAA`, `MX`, `TXT`):**
```bash
go run ./cmd/cliente -server 127.0.0.1:8053 -domain www.github.com -type AAAA
go run ./cmd/cliente -server 127.0.0.1:8053 -domain gmail.com -type MX
go run ./cmd/cliente -server 127.0.0.1:8053 -domain example.com -type TXT
```

**Testar o bloqueio (domínio e subdomínio):**
```bash
go run ./cmd/cliente -server 127.0.0.1:8053 -domain ads.doubleclick.net -type A
```
A saída mostrará `status: NXDOMAIN` e `;; nenhum registro na resposta`, pois `doubleclick.net` está em `internal/blocklist/default.txt`.

**Testar o cache:**
Rode duas vezes seguidas a mesma consulta para um domínio liberado (ex.: `example.com`). Enquanto a entrada estiver válida, o contador `cache hit` sobe no painel do servidor. O cliente recebe a resposta com o ID da segunda consulta.

### 3. Testar com ferramentas do sistema (opcional)

- **Linux / macOS (`dig`):**
  ```bash
  dig @127.0.0.1 -p 8053 example.com
  dig @127.0.0.1 -p 8053 ads.doubleclick.net
  ```
- **Windows (`nslookup`):**
  O `nslookup` do Windows ignora a flag `-port` e sempre consulta a porta **53**. Para testar com ele, suba o servidor na porta `53` em um PowerShell aberto **como Administrador** (`go run ./cmd/godns -port 53`) e rode em outro terminal:
  ```powershell
  nslookup example.com 127.0.0.1
  nslookup ads.doubleclick.net 127.0.0.1
  ```
  > É normal aparecer `Servidor: UnKnown` (pois `127.0.0.1` não tem registro reverso PTR) e `Não é resposta autoritativa`. Para domínios bloqueados, o retorno esperado é `Non-existent domain`.

## Como configurar o DNS no PC ou no celular

Sistemas operacionais e celulares utilizam por padrão a porta **53/UDP**. Para testar com dispositivos reais na rede local:

1. Rode o GoDNS na porta `53` com privilégios elevados:
   - **Windows (PowerShell como Administrador):** `.\godns.exe -port 53`
   - **Linux / macOS:** `sudo ./godns -port 53`
2. Descubra o IP local da máquina que roda o servidor (`ipconfig` no Windows ou `ip addr` / `ifconfig` no Linux/macOS, ex.: `192.168.1.50`).
3. Libere a porta `53/UDP` no firewall apenas para a **rede local** (nunca exponha um servidor DNS aberto para a internet).
4. Aponte o DNS do dispositivo para o IP da máquina:
   - **Windows:** *Configurações → Rede e Internet → Wi-Fi/Ethernet → Atribuição de servidor DNS → Editar (Manual)* → defina o IPv4 como DNS preferencial.
   - **Linux (NetworkManager):** *Configurações de Rede → IPv4 → DNS* → desative automático e informe o IP do servidor.
   - **macOS:** *Ajustes do Sistema → Rede → Detalhes → DNS* → adicione o IP do servidor.
   - **Android:** *Configurações → Rede e internet → Wi-Fi → (sua rede) → Editar → Opções avançadas → Configurações de IP: Estático* → preencha DNS 1 com o IP do servidor (deixe DNS 2 vazio para não vazar consultas).
   - **iOS:** *Ajustes → Wi-Fi → (i) na rede → Configurar DNS → Manual* → remova os antigos e adicione o IP do servidor.

## Testes, fuzzing e benchmarks

Rodar todos os testes unitários:

```bash
go test ./...
```

Rodar os testes de protocolo e cliente com detalhes:

```bash
go test -v ./internal/dnsmsg ./cmd/cliente
```

Rodar verificações estáticas e formatação:

```bash
go vet ./...
gofmt -l .
```

Rodar benchmarks do parser de mensagens DNS (`internal/dnsmsg`):

```bash
go test -run "^$" -bench . -benchmem ./internal/dnsmsg
```

Rodar testes de fuzzing (garante que pacotes malformados não causam `panic`):

```bash
go test -run "^$" -fuzz "FuzzParse$" -fuzztime 20s ./internal/dnsmsg
go test -run "^$" -fuzz "FuzzParseResposta" -fuzztime 20s ./internal/dnsmsg
```

Detector de condição de corrida (`-race`, requer `gcc` 64-bit com CGO habilitado):

```bash
go test -race ./...
```
