package config

import (
	"flag"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// Config reúne as opções usadas para inicializar o servidor.
type Config struct {
	Porta            int
	Upstream         string
	Timeout          time.Duration
	ArquivoBlocklist string
}

// Padrao devolve a configuração usada quando nenhuma opção é informada.
func Padrao() Config {
	return Config{
		Porta:    8053,
		Upstream: "1.1.1.1:53",
		Timeout:  2 * time.Second,
	}
}

// Ler interpreta os argumentos sem o nome do executável, como os.Args[1:].
// Usa um conjunto próprio de flags e devolve erros sem encerrar o programa.
func Ler(args []string) (Config, error) {
	cfg := Padrao()
	flags := flag.NewFlagSet("godns", flag.ContinueOnError)
	flags.IntVar(&cfg.Porta, "port", cfg.Porta, "Porta UDP para escutar")
	flags.StringVar(&cfg.Upstream, "upstream", cfg.Upstream, "DNS externo no formato host:porta")
	flags.DurationVar(&cfg.Timeout, "timeout", cfg.Timeout, "Tempo máximo da consulta externa (ex.: 2s)")
	flags.StringVar(&cfg.ArquivoBlocklist, "blocklist", "", "Arquivo de bloqueio; vazio usa a lista padrão")

	if err := flags.Parse(args); err != nil {
		return Config{}, err
	}
	if flags.NArg() > 0 {
		return Config{}, fmt.Errorf("argumentos inesperados: %s", strings.Join(flags.Args(), " "))
	}
	if err := cfg.Validar(); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

// Validar confere os valores sem abrir conexões ou carregar a blocklist.
// A leitura e os erros do arquivo ficam a cargo de blocklist.Carregar.
func (c Config) Validar() error {
	if c.Porta < 1 || c.Porta > 65535 {
		return fmt.Errorf("porta UDP inválida: %d; use um valor entre 1 e 65535", c.Porta)
	}
	if c.Timeout <= 0 {
		return fmt.Errorf("timeout inválido: %s; use uma duração maior que zero", c.Timeout)
	}

	host, porta, err := net.SplitHostPort(c.Upstream)
	if err != nil {
		return fmt.Errorf("upstream inválido %q; use host:porta (ex.: 1.1.1.1:53): %w", c.Upstream, err)
	}
	if host == "" || strings.ContainsAny(host, " \t\r\n/\\?#@") {
		return fmt.Errorf("host do upstream inválido: %q", host)
	}
	if strings.ContainsAny(host, ":[]") && net.ParseIP(host) == nil {
		return fmt.Errorf("endereço IPv6 do upstream inválido: %q", host)
	}

	numeroPorta, err := strconv.ParseUint(porta, 10, 16)
	if err != nil || numeroPorta == 0 {
		return fmt.Errorf("porta do upstream inválida: %q; use um valor entre 1 e 65535", porta)
	}

	return nil
}
