package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"strings"
	"time"

	"godns/internal/dnsmsg"
)

func main() {
	if err := executar(os.Args[1:], os.Stdout); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "erro:", err)
		}
		os.Exit(1)
	}
}

func executar(args []string, saida io.Writer) error {
	flags := flag.NewFlagSet("cliente", flag.ContinueOnError)
	servidor := flags.String("server", "127.0.0.1:8053", "servidor DNS no formato host:porta")
	dominio := flags.String("domain", "", "domínio a consultar")
	tipoTxt := flags.String("type", "A", "tipo do registro (A, AAAA, CNAME, MX, NS, TXT, ...)")
	timeout := flags.Duration("timeout", 2*time.Second, "tempo máximo de espera pela resposta")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *dominio == "" && flags.NArg() == 1 {
		*dominio = flags.Arg(0)
	} else if flags.NArg() > 0 {
		return fmt.Errorf("argumentos inesperados: %s", strings.Join(flags.Args(), " "))
	}
	if *dominio == "" {
		return errors.New("informe o domínio com -domain")
	}
	if *timeout <= 0 {
		return fmt.Errorf("timeout inválido: %s", *timeout)
	}
	tipo, err := dnsmsg.TipoPorNome(*tipoTxt)
	if err != nil {
		return err
	}
	r, n, duracao, err := consultar(*servidor, *dominio, tipo, *timeout)
	if err != nil {
		return err
	}
	imprimir(saida, *servidor, r, n, duracao)
	return nil
}

func consultar(servidor, dominio string, tipo uint16, timeout time.Duration) (*dnsmsg.Resposta, int, time.Duration, error) {
	id := uint16(rand.Uint32())
	pkt, err := dnsmsg.NovaConsulta(id, dominio, tipo)
	if err != nil {
		return nil, 0, 0, err
	}
	consulta, err := dnsmsg.Parse(pkt)
	if err != nil {
		return nil, 0, 0, err
	}
	conn, err := net.DialTimeout("udp", servidor, timeout)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("conectar a %s: %w", servidor, err)
	}
	defer conn.Close()

	inicio := time.Now()
	conn.SetDeadline(inicio.Add(timeout))
	if _, err := conn.Write(pkt); err != nil {
		return nil, 0, 0, fmt.Errorf("enviar consulta: %w", err)
	}
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return nil, 0, 0, fmt.Errorf("sem resposta de %s em %s", servidor, timeout)
			}
			return nil, 0, 0, fmt.Errorf("receber resposta: %w", err)
		}
		if n < 2 || uint16(buf[0])<<8|uint16(buf[1]) != id {
			continue
		}
		duracao := time.Since(inicio)
		if err := dnsmsg.ConfereResposta(consulta, buf[:n]); err != nil {
			return nil, 0, 0, err
		}
		r, err := dnsmsg.ParseResposta(buf[:n])
		if err != nil {
			return nil, 0, 0, err
		}
		return r, n, duracao, nil
	}
}

func imprimir(w io.Writer, servidor string, r *dnsmsg.Resposta, n int, duracao time.Duration) {
	fmt.Fprintf(w, ";; servidor: %s  id: %d  status: %s  flags:%s\n",
		servidor, r.ID, dnsmsg.NomeRcode(r.Rcode()), flagsTexto(r.Cabecalho))
	fmt.Fprintf(w, ";; pergunta: %s %s %s\n", dnsmsg.FQDN(r.Dominio), dnsmsg.NomeClasse(r.Classe), dnsmsg.NomeTipo(r.Tipo))
	if r.Truncada() {
		fmt.Fprintln(w, ";; aviso: resposta truncada")
	}
	secao(w, "respostas", r.Respostas)
	secao(w, "autoridade", r.Autoridade)
	secao(w, "adicional", r.Adicional)
	if len(r.Respostas) == 0 {
		fmt.Fprintln(w, "\n;; nenhum registro na resposta")
	}
	fmt.Fprintf(w, "\n;; tempo: %s  tamanho: %d bytes\n", duracao.Round(time.Microsecond), n)
}

func secao(w io.Writer, titulo string, regs []dnsmsg.Registro) {
	var linhas []string
	for _, reg := range regs {
		if reg.Tipo != dnsmsg.TipoOPT {
			linhas = append(linhas, reg.String())
		}
	}
	if len(linhas) == 0 {
		return
	}
	fmt.Fprintf(w, "\n;; %s (%d):\n%s\n", titulo, len(linhas), strings.Join(linhas, "\n"))
}

func flagsTexto(c dnsmsg.Cabecalho) string {
	var b strings.Builder
	for _, f := range []struct {
		ativo bool
		nome  string
	}{{c.Resposta(), "qr"}, {c.Autoridade(), "aa"}, {c.Truncada(), "tc"}, {c.Recursiva(), "rd"}, {c.RecursaoDisponivel(), "ra"}} {
		if f.ativo {
			b.WriteByte(' ')
			b.WriteString(f.nome)
		}
	}
	return b.String()
}
