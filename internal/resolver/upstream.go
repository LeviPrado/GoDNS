package resolver

import (
	"net"
	"time"

	"godns/internal/dnsmsg"
)

type Upstream struct {
	Endereco string
	Timeout  time.Duration
}

func (u Upstream) Resolver(consulta *dnsmsg.Mensagem) ([]byte, error) {
	limite := time.Now().Add(u.Timeout)
	dialer := net.Dialer{Deadline: limite}
	conn, err := dialer.Dial("udp", u.Endereco)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if err := conn.SetDeadline(limite); err != nil {
		return nil, err
	}
	if _, err := conn.Write(consulta.Raw); err != nil {
		return nil, err
	}

	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	resposta := buf[:n]
	if err := dnsmsg.ConfereResposta(consulta, resposta); err != nil {
		return nil, err
	}
	return resposta, nil
}
