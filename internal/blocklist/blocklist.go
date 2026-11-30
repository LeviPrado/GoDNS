package blocklist

import (
	_ "embed"
	"fmt"
	"os"
	"strings"
)

//go:embed default.txt
var listaPadrao []byte

// Blocklist guarda os domínios bloqueados. A lista é carregada na criação
// e pode ser consultada por várias goroutines sem alterações posteriores.
type Blocklist struct {
	dominios map[string]struct{}
}

// Nova cria uma blocklist com a lista padrão embutida no programa.
func Nova() *Blocklist {
	return novaComDados(listaPadrao)
}

// Carregar usa a lista padrão quando caminho está vazio. Quando um caminho
// é informado, carrega apenas esse arquivo e devolve eventuais erros de leitura.
func Carregar(caminho string) (*Blocklist, error) {
	if caminho == "" {
		return Nova(), nil
	}

	dados, err := os.ReadFile(caminho)
	if err != nil {
		return nil, fmt.Errorf("carregar lista de bloqueio %q: %w", caminho, err)
	}

	return novaComDados(dados), nil
}

func novaComDados(dados []byte) *Blocklist {
	b := &Blocklist{
		dominios: make(map[string]struct{}),
	}
	b.carregarLista(dados)
	return b
}

func (b *Blocklist) carregarLista(dados []byte) {
	for _, linha := range strings.Split(string(dados), "\n") {
		linha = strings.TrimSpace(linha)
		if linha == "" || strings.HasPrefix(linha, "#") {
			continue
		}

		dominio := normalizarDominio(linha)
		if dominio != "" {
			b.dominios[dominio] = struct{}{}
		}
	}
}

func normalizarDominio(dominio string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(dominio), "."))
}

// Bloqueado verifica se o domínio ou algum de seus domínios pais está na lista.
func (b *Blocklist) Bloqueado(dominio string) bool {
	dominio = normalizarDominio(dominio)

	for dominio != "" {
		if _, existe := b.dominios[dominio]; existe {
			return true
		}

		ponto := strings.Index(dominio, ".")
		if ponto == -1 {
			break
		}
		dominio = dominio[ponto+1:]
	}

	return false
}
