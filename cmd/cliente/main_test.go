package main

import (
	"bytes"
	"net"
	"strings"
	"testing"
	"time"

	"godns/internal/dnsmsg"
)

func servidorFalso(t *testing.T, responder func(m *dnsmsg.Mensagem) [][]byte) string {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			m, err := dnsmsg.Parse(bytes.Clone(buf[:n]))
			if err != nil {
				continue
			}
			for _, r := range responder(m) {
				conn.WriteToUDP(r, addr)
			}
		}
	}()
	return conn.LocalAddr().String()
}

func rodar(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var saida bytes.Buffer
	err := executar(args, &saida)
	return saida.String(), err
}

func TestClienteRespostaA(t *testing.T) {
	addr := servidorFalso(t, func(m *dnsmsg.Mensagem) [][]byte {
		return [][]byte{dnsmsg.RespostaEndereco(m, 60)}
	})
	saida, err := rodar(t, "-server", addr, "-domain", "ads.site.com", "-type", "a")
	if err != nil {
		t.Fatal(err)
	}
	for _, esperado := range []string{"status: NOERROR", "flags: qr rd ra", "ads.site.com. IN A", "ads.site.com.\t60\tIN\tA\t0.0.0.0", "tamanho: 46 bytes"} {
		if !strings.Contains(saida, esperado) {
			t.Fatalf("saída sem %q:\n%s", esperado, saida)
		}
	}
}

func TestClienteNXDomainEIDErrado(t *testing.T) {
	addr := servidorFalso(t, func(m *dnsmsg.Mensagem) [][]byte {
		errado := dnsmsg.RespostaEndereco(m, 1)
		errado[0] ^= 0xff
		return [][]byte{{1}, errado, dnsmsg.RespostaBloqueada(m)}
	})
	saida, err := rodar(t, "-server", addr, "-type", "AAAA", "bloqueado.com")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(saida, "status: NXDOMAIN") || !strings.Contains(saida, "nenhum registro") {
		t.Fatalf("saída inesperada:\n%s", saida)
	}
}

func TestClientePerguntaDiferente(t *testing.T) {
	addr := servidorFalso(t, func(m *dnsmsg.Mensagem) [][]byte {
		q, _ := dnsmsg.NovaConsulta(m.ID, "outro.com", m.Tipo)
		m2, _ := dnsmsg.Parse(q)
		return [][]byte{dnsmsg.RespostaEndereco(m2, 1)}
	})
	if _, err := rodar(t, "-server", addr, "-domain", "example.com"); err == nil {
		t.Fatal("resposta para outra pergunta aceita")
	}
}

func TestClienteTimeout(t *testing.T) {
	addr := servidorFalso(t, func(*dnsmsg.Mensagem) [][]byte { return nil })
	inicio := time.Now()
	_, err := rodar(t, "-server", addr, "-domain", "example.com", "-timeout", "200ms")
	if err == nil || !strings.Contains(err.Error(), "sem resposta") {
		t.Fatalf("err = %v", err)
	}
	if time.Since(inicio) > 2*time.Second {
		t.Fatal("timeout não respeitado")
	}
}

func TestClienteArgumentosInvalidos(t *testing.T) {
	casos := [][]string{
		{},
		{"-type", "XYZ", "-domain", "a.com"},
		{"-timeout", "0s", "-domain", "a.com"},
		{"-domain", "a..com"},
		{"a.com", "b.com"},
		{"-server", "semporta", "-domain", "a.com"},
	}
	for _, args := range casos {
		if _, err := rodar(t, args...); err == nil {
			t.Fatalf("%v aceito", args)
		}
	}
}
