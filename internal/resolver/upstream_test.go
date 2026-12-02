package resolver

import (
	"bytes"
	"net"
	"testing"
	"time"

	"godns/internal/dnsmsg"
)

func TestResolverConfereResposta(t *testing.T) {
	pkt, err := dnsmsg.NovaConsulta(20, "exemplo.test", dnsmsg.TipoA)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := dnsmsg.Parse(pkt)
	if err != nil {
		t.Fatal(err)
	}
	valida := dnsmsg.RespostaEndereco(msg, 30)
	idErrado := bytes.Clone(valida)
	idErrado[1]++
	perguntaErrada := bytes.Clone(valida)
	perguntaErrada[13] = 'z'

	for _, caso := range []struct {
		nome string
		resp []byte
		ok   bool
	}{
		{"válida", valida, true},
		{"curta", valida[:11], false},
		{"ID trocado", idErrado, false},
		{"sem QR", pkt, false},
		{"outra pergunta", perguntaErrada, false},
	} {
		t.Run(caso.nome, func(t *testing.T) {
			conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			enviou := make(chan error, 1)
			go func() {
				buf := make([]byte, 512)
				_, cliente, err := conn.ReadFromUDP(buf)
				if err == nil {
					_, err = conn.WriteToUDP(caso.resp, cliente)
				}
				enviou <- err
			}()

			u := Upstream{Endereco: conn.LocalAddr().String(), Timeout: time.Second}
			resp, err := u.Resolver(msg)
			if envio := <-enviou; envio != nil {
				t.Fatal(envio)
			}
			if (err == nil) != caso.ok || (caso.ok && !bytes.Equal(resp, valida)) {
				t.Fatalf("resposta %x, erro %v", resp, err)
			}
		})
	}
}
