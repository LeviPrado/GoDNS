package server

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"net"
	"sync"
	"time"

	"godns/internal/dnsmsg"
	"godns/internal/stats"
)

type Bloqueador interface {
	Bloqueado(dominio string) bool
}

type Cache interface {
	Obter(dominio string, tipo, novoID uint16) ([]byte, bool)
	Salvar(dominio string, tipo uint16, resposta []byte, ttlSegundos uint32)
}

// Resolvedor devolve uma resposta DNS validada para a consulta.
type Resolvedor interface {
	Resolver(consulta *dnsmsg.Mensagem) ([]byte, error)
}

type Servidor struct {
	lista    Bloqueador
	cache    Cache
	upstream Resolvedor
	stats    *stats.Stats
}

func Novo(lista Bloqueador, cache Cache, upstream Resolvedor, st *stats.Stats) *Servidor {
	return &Servidor{lista: lista, cache: cache, upstream: upstream, stats: st}
}

// Servir fecha o socket depois que as consultas em andamento terminam.
func (s *Servidor) Servir(ctx context.Context, conn *net.UDPConn) error {
	defer conn.Close()
	parar := context.AfterFunc(ctx, func() { conn.SetReadDeadline(time.Now()) })
	defer parar()

	var consultas sync.WaitGroup
	defer consultas.Wait()
	buf := make([]byte, 65535)
	for ctx.Err() == nil {
		n, cliente, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			return fmt.Errorf("ler consulta UDP: %w", err)
		}
		pacote := bytes.Clone(buf[:n])
		consultas.Go(func() { s.atender(conn, cliente, pacote) })
	}
	return nil
}

func (s *Servidor) atender(conn *net.UDPConn, cliente *net.UDPAddr, pacote []byte) {
	s.stats.Pacote()
	defer func() {
		if falha := recover(); falha != nil {
			s.stats.Panic(fmt.Sprint(falha))
			log.Printf("Pânico ao atender consulta: %v", falha)
		}
	}()

	if resposta := s.processar(pacote); resposta != nil {
		if _, err := conn.WriteToUDP(resposta, cliente); err != nil {
			log.Printf("Erro ao enviar resposta: %v", err)
		}
	}
}

func (s *Servidor) processar(pacote []byte) []byte {
	msg, err := dnsmsg.Parse(pacote)
	if err != nil {
		s.stats.ErroPacote(err.Error())
		if msg != nil {
			return dnsmsg.RespostaErro(msg, dnsmsg.RcodeNotImp)
		}
		return nil
	}
	if s.lista.Bloqueado(msg.Dominio) {
		s.stats.Bloqueado(msg.Dominio)
		return dnsmsg.RespostaBloqueada(msg)
	}

	// A chave do cache não distingue flags nem opções extras, como EDNS.
	simples := msg.Flags == 0x0100 && len(pacote) == msg.FimPergunta
	if simples {
		if resposta, ok := s.cache.Obter(msg.Dominio, msg.Tipo, msg.ID); ok && dnsmsg.ConfereResposta(msg, resposta) == nil {
			s.stats.CacheHit()
			return resposta
		}
	}
	s.stats.CacheMiss()
	resposta, err := s.upstream.Resolver(msg)
	if err != nil {
		log.Printf("Erro na consulta ao upstream: %v", err)
		return dnsmsg.RespostaServFail(msg)
	}

	// Só guarda respostas NOERROR sem o bit TC (truncamento).
	if simples && resposta[3]&0x0f == dnsmsg.RcodeOK && resposta[2]&0x02 == 0 {
		if ttl, ok := dnsmsg.MenorTTL(resposta); ok && ttl > 0 {
			s.cache.Salvar(msg.Dominio, msg.Tipo, resposta, ttl)
		}
	}
	return resposta
}
