package stats

import (
	"fmt"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Stats struct {
	numberPackages     atomic.Uint64
	numberMissPackages atomic.Uint64
	numberPanics       atomic.Uint64
	numberBlocked      atomic.Uint64
	numberCacheHits    atomic.Uint64
	numberCacheMiss    atomic.Uint64

	mu               sync.Mutex     // protege os 3 maps; atomic não serve para map
	missPackagesList map[string]int // mensagem do erro → vezes
	panicsList       map[string]int // texto do panic → vezes
	blocklistedMap   map[string]int // domínio bloqueado → vezes
}

func Novo() *Stats {
	return &Stats{
		missPackagesList: make(map[string]int),
		panicsList:       make(map[string]int),
		blocklistedMap:   make(map[string]int),
	}
}

func (s *Stats) Pacote()    { s.numberPackages.Add(1) }
func (s *Stats) CacheHit()  { s.numberCacheHits.Add(1) }
func (s *Stats) CacheMiss() { s.numberCacheMiss.Add(1) }

func (s *Stats) ErroPacote(msg string) {
	s.numberMissPackages.Add(1)
	s.somar(s.missPackagesList, msg)
}

func (s *Stats) Panic(msg string) {
	s.numberPanics.Add(1)
	s.somar(s.panicsList, msg)
}

func (s *Stats) Bloqueado(dominio string) {
	s.numberBlocked.Add(1)
	s.somar(s.blocklistedMap, dominio)
}

func (s *Stats) somar(m map[string]int, chave string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m[chave]++
}

// Resumo monta o texto do painel. itensCache vem do próprio cache.
func (s *Stats) Resumo(itensCache int) string {
	hits, miss := s.numberCacheHits.Load(), s.numberCacheMiss.Load()

	var b strings.Builder
	fmt.Fprintf(&b, "GoDNS · %s\n\n", time.Now().Format("15:04:05"))
	fmt.Fprintf(&b, "pacotes      %d\n", s.numberPackages.Load())
	fmt.Fprintf(&b, "bloqueados   %d\n", s.numberBlocked.Load())
	fmt.Fprintf(&b, "cache hit    %d\n", hits)
	fmt.Fprintf(&b, "cache miss   %d\n", miss)
	fmt.Fprintf(&b, "acerto       %.1f%%\n", porcentagem(hits, hits+miss))
	fmt.Fprintf(&b, "itens cache  %d\n", itensCache)
	fmt.Fprintf(&b, "erros pacote %d\n", s.numberMissPackages.Load())
	fmt.Fprintf(&b, "panics       %d\n", s.numberPanics.Load())
	fmt.Fprintf(&b, "goroutines   %d\n", runtime.NumGoroutine())

	s.mu.Lock()
	defer s.mu.Unlock()
	lista(&b, "Mais bloqueados", s.blocklistedMap)
	lista(&b, "Erros de pacote", s.missPackagesList)
	lista(&b, "Panics", s.panicsList)
	return b.String()
}

// Painel redesenha o terminal a cada intervalo, para sempre: chame com go.
func (s *Stats) Painel(intervalo time.Duration, itensCache func() int) {
	t := time.NewTicker(intervalo)
	defer t.Stop()
	for range t.C {
		fmt.Print("\033[H\033[2J", s.Resumo(itensCache())) // limpa a tela e redesenha
	}
}

func porcentagem(parte, total uint64) float64 {
	if total == 0 {
		return 0
	}
	return float64(parte) / float64(total) * 100
}

// lista escreve até 5 itens do map, do mais frequente para o menos. Chame com s.mu travado.
func lista(b *strings.Builder, titulo string, m map[string]int) {
	if len(m) == 0 {
		return
	}
	chaves := make([]string, 0, len(m))
	for k := range m {
		chaves = append(chaves, k)
	}
	sort.Slice(chaves, func(i, j int) bool {
		if m[chaves[i]] != m[chaves[j]] {
			return m[chaves[i]] > m[chaves[j]]
		}
		return chaves[i] < chaves[j] // empate: ordem alfabética, para a tela não pular
	})
	if len(chaves) > 5 {
		chaves = chaves[:5]
	}
	fmt.Fprintf(b, "\n%s\n", titulo)
	for _, k := range chaves {
		fmt.Fprintf(b, "  %5d  %s\n", m[k], k)
	}
}
