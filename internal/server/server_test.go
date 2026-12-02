package server

import (
	"context"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"godns/internal/blocklist"
	"godns/internal/cache"
	"godns/internal/dnsmsg"
	"godns/internal/resolver"
	"godns/internal/stats"
)

type resolverFunc func(*dnsmsg.Mensagem) ([]byte, error)

func (f resolverFunc) Resolver(m *dnsmsg.Mensagem) ([]byte, error) { return f(m) }

func consulta(t *testing.T, id uint16, dominio string) []byte {
	t.Helper()
	pkt, err := dnsmsg.NovaConsulta(id, dominio, dnsmsg.TipoA)
	if err != nil {
		t.Fatal(err)
	}
	return pkt
}

func conferir(t *testing.T, pkt, resp []byte, rcode int) {
	t.Helper()
	msg, err := dnsmsg.Parse(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if err := dnsmsg.ConfereResposta(msg, resp); err != nil {
		t.Fatal(err)
	}
	r, err := dnsmsg.ParseResposta(resp)
	if err != nil {
		t.Fatal(err)
	}
	if r.Rcode() != rcode || r.Dominio != msg.Dominio {
		t.Fatalf("resposta inesperada: %+v", r)
	}
}

func TestBloqueioAntesDoCache(t *testing.T) {
	pkt := consulta(t, 1, "ads.doubleclick.net")
	c := cache.Novo()
	msg, err := dnsmsg.Parse(pkt)
	if err != nil {
		t.Fatal(err)
	}
	c.Salvar(msg.Dominio, msg.Tipo, dnsmsg.RespostaEndereco(msg, 60), 60)
	s := Novo(blocklist.Nova(), c, nil, stats.Novo())
	conferir(t, pkt, s.processar(pkt), dnsmsg.RcodeNXDomain)
}

func TestConsultaPermitidaECache(t *testing.T) {
	chamadas := 0
	up := resolverFunc(func(m *dnsmsg.Mensagem) ([]byte, error) {
		chamadas++
		return dnsmsg.RespostaEndereco(m, 30), nil
	})
	s := Novo(blocklist.Nova(), cache.Novo(), up, stats.Novo())
	for _, id := range []uint16{7, 42} {
		pkt := consulta(t, id, "exemplo.test")
		conferir(t, pkt, s.processar(pkt), dnsmsg.RcodeOK)
	}
	if chamadas != 1 {
		t.Fatalf("upstream recebeu %d consultas, queria 1", chamadas)
	}
}

func abrirUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func iniciarServidor(t *testing.T, up Resolvedor) (*net.UDPAddr, context.CancelFunc) {
	t.Helper()
	conn := abrirUDP(t)
	s := Novo(blocklist.Nova(), cache.Novo(), up, stats.Novo())
	ctx, cancelar := context.WithCancel(context.Background())
	fim := make(chan error, 1)
	go func() { fim <- s.Servir(ctx, conn) }()
	t.Cleanup(func() {
		cancelar()
		select {
		case err := <-fim:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("servidor não encerrou")
		}
	})
	return conn.LocalAddr().(*net.UDPAddr), cancelar
}

func TestUpstreamSemResposta(t *testing.T) {
	silencioso := abrirUDP(t)
	const timeout = 80 * time.Millisecond
	endereco, _ := iniciarServidor(t, resolver.Upstream{Endereco: silencioso.LocalAddr().String(), Timeout: timeout})
	cliente := abrirUDP(t)
	pkt := consulta(t, 21, "sem-resposta.test")
	inicio := time.Now()
	if err := cliente.SetDeadline(inicio.Add(timeout + 500*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := cliente.WriteToUDP(pkt, endereco); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	n, _, err := cliente.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	conferir(t, pkt, buf[:n], dnsmsg.RcodeServFail)
	if duracao := time.Since(inicio); duracao < timeout {
		t.Fatalf("SERVFAIL prematuro em %s", duracao)
	}
}

func TestConsultasSimultaneasEEncerramento(t *testing.T) {
	const total = 12
	entraram := make(chan struct{}, total)
	liberar := make(chan struct{})
	continuar := sync.OnceFunc(func() { close(liberar) })
	defer continuar()
	up := resolverFunc(func(m *dnsmsg.Mensagem) ([]byte, error) {
		entraram <- struct{}{}
		<-liberar
		return dnsmsg.RespostaEndereco(m, 30), nil
	})
	endereco, cancelar := iniciarServidor(t, up)
	cliente := abrirUDP(t)
	limite := time.Now().Add(3 * time.Second)
	if err := cliente.SetDeadline(limite); err != nil {
		t.Fatal(err)
	}
	pendentes := make(map[uint16][]byte)
	for id := uint16(1); id <= total; id++ {
		pkt := consulta(t, id, fmt.Sprintf("nome-%d.test", id))
		pendentes[id] = pkt
		if _, err := cliente.WriteToUDP(pkt, endereco); err != nil {
			t.Fatal(err)
		}
	}
	timer := time.NewTimer(time.Until(limite))
	defer timer.Stop()
	for range total {
		select {
		case <-entraram:
		case <-timer.C:
			t.Fatal("as consultas não chegaram simultaneamente ao upstream")
		}
	}
	cancelar()
	continuar()

	buf := make([]byte, 512)
	for range total {
		n, _, err := cliente.ReadFromUDP(buf)
		if err != nil {
			t.Fatal(err)
		}
		r, err := dnsmsg.ParseResposta(buf[:n])
		if err != nil {
			t.Fatal(err)
		}
		pkt, ok := pendentes[r.ID]
		if !ok {
			t.Fatalf("ID inesperado ou repetido: %d", r.ID)
		}
		conferir(t, pkt, buf[:n], dnsmsg.RcodeOK)
		delete(pendentes, r.ID)
	}
}

func TestConsultaComFlagsDiferentesIgnoraCache(t *testing.T) {
	chamadas := 0
	up := resolverFunc(func(m *dnsmsg.Mensagem) ([]byte, error) {
		chamadas++
		return dnsmsg.RespostaEndereco(m, 30), nil
	})
	s := Novo(blocklist.Nova(), cache.Novo(), up, stats.Novo())
	pkt := consulta(t, 9, "flags.test")
	conferir(t, pkt, s.processar(pkt), dnsmsg.RcodeOK)
	pkt[2] = 0 // A segunda consulta não pede recursão.
	conferir(t, pkt, s.processar(pkt), dnsmsg.RcodeOK)
	if chamadas != 2 {
		t.Fatalf("upstream recebeu %d consultas, queria 2", chamadas)
	}
}

func TestRespostasSemCache(t *testing.T) {
	for _, caso := range []struct {
		nome     string
		ttl      uint32
		truncada bool
		rcode    int
	}{
		{"TTL zero", 0, false, dnsmsg.RcodeOK},
		{"truncada", 30, true, dnsmsg.RcodeOK},
		{"erro externo", 30, false, dnsmsg.RcodeServFail},
	} {
		t.Run(caso.nome, func(t *testing.T) {
			up := resolverFunc(func(m *dnsmsg.Mensagem) ([]byte, error) {
				resp := dnsmsg.RespostaEndereco(m, caso.ttl)
				if caso.truncada {
					resp[2] |= 0x02
				}
				resp[3] |= byte(caso.rcode)
				return resp, nil
			})
			c := cache.Novo()
			s := Novo(blocklist.Nova(), c, up, stats.Novo())
			pkt := consulta(t, 9, "sem-cache.test")
			conferir(t, pkt, s.processar(pkt), caso.rcode)
			if c.Tamanho() != 0 {
				t.Fatal("resposta guardada no cache")
			}
		})
	}
}
