package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"godns/internal/blocklist"
	"godns/internal/cache"
	"godns/internal/config"
	"godns/internal/resolver"
	"godns/internal/server"
	"godns/internal/stats"
)

func main() {
	cfg, err := config.Ler(os.Args[1:])
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		log.Fatal(err)
	}
	lista, err := blocklist.Carregar(cfg.ArquivoBlocklist)
	if err != nil {
		log.Fatal(err)
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: cfg.Porta})
	if err != nil {
		log.Fatalf("Erro ao abrir porta UDP %d: %v", cfg.Porta, err)
	}

	dnsCache := cache.Novo()
	st := stats.Novo()
	upstream := resolver.Upstream{Endereco: cfg.Upstream, Timeout: cfg.Timeout}
	servidor := server.Novo(lista, dnsCache, upstream, st)

	ctx, parar := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer parar()
	go st.Painel(time.Second, dnsCache.Tamanho)
	log.Printf("GoDNS rodando na porta :%d. Upstream: %s", cfg.Porta, cfg.Upstream)
	if err := servidor.Servir(ctx, conn); err != nil {
		log.Fatal(err)
	}
}
