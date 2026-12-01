package dnsmsg

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

const (
	TipoA     uint16 = 1
	TipoNS    uint16 = 2
	TipoCNAME uint16 = 5
	TipoSOA   uint16 = 6
	TipoPTR   uint16 = 12
	TipoMX    uint16 = 15
	TipoTXT   uint16 = 16
	TipoAAAA  uint16 = 28
	TipoOPT   uint16 = 41
	TipoANY   uint16 = 255

	ClasseIN uint16 = 1
)

const (
	RcodeOK       = 0
	RcodeFormErr  = 1
	RcodeServFail = 2
	RcodeNXDomain = 3
	RcodeNotImp   = 4
	RcodeRefused  = 5
)

const (
	tamCabecalho = 12
	maxNome      = 255
	maxLabel     = 63
	maxSaltos    = 16
)

var (
	ErrCurto        = errors.New("dnsmsg: pacote curto demais")
	ErrMalformado   = errors.New("dnsmsg: pacote malformado")
	ErrNaoSuportado = errors.New("dnsmsg: consulta não suportada")
	ErrNome         = errors.New("dnsmsg: nome inválido")
)

var nomesTipo = map[uint16]string{
	TipoA: "A", TipoNS: "NS", TipoCNAME: "CNAME", TipoSOA: "SOA", TipoPTR: "PTR",
	TipoMX: "MX", TipoTXT: "TXT", TipoAAAA: "AAAA", TipoOPT: "OPT", TipoANY: "ANY",
}

var nomesRcode = map[int]string{
	RcodeOK: "NOERROR", RcodeFormErr: "FORMERR", RcodeServFail: "SERVFAIL",
	RcodeNXDomain: "NXDOMAIN", RcodeNotImp: "NOTIMP", RcodeRefused: "REFUSED",
}

func NomeTipo(t uint16) string {
	if n, ok := nomesTipo[t]; ok {
		return n
	}
	return "TYPE" + strconv.Itoa(int(t))
}

func TipoPorNome(s string) (uint16, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	for t, n := range nomesTipo {
		if n == s {
			return t, nil
		}
	}
	n, err := strconv.ParseUint(strings.TrimPrefix(s, "TYPE"), 10, 16)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("tipo de registro desconhecido: %q", s)
	}
	return uint16(n), nil
}

func NomeClasse(c uint16) string {
	if c == ClasseIN {
		return "IN"
	}
	return "CLASS" + strconv.Itoa(int(c))
}

func NomeRcode(r int) string {
	if n, ok := nomesRcode[r]; ok {
		return n
	}
	return "RCODE" + strconv.Itoa(r)
}

type Cabecalho struct {
	ID      uint16
	Flags   uint16
	QDCount uint16
	ANCount uint16
	NSCount uint16
	ARCount uint16
}

func (c Cabecalho) Resposta() bool           { return c.Flags&0x8000 != 0 }
func (c Cabecalho) Opcode() int              { return int(c.Flags>>11) & 0xF }
func (c Cabecalho) Autoridade() bool         { return c.Flags&0x0400 != 0 }
func (c Cabecalho) Truncada() bool           { return c.Flags&0x0200 != 0 }
func (c Cabecalho) Recursiva() bool          { return c.Flags&0x0100 != 0 }
func (c Cabecalho) RecursaoDisponivel() bool { return c.Flags&0x0080 != 0 }
func (c Cabecalho) Rcode() int               { return int(c.Flags & 0xF) }

func lerCabecalho(pkt []byte) (Cabecalho, error) {
	if len(pkt) < tamCabecalho {
		return Cabecalho{}, ErrCurto
	}
	u := func(i int) uint16 { return binary.BigEndian.Uint16(pkt[i:]) }
	return Cabecalho{u(0), u(2), u(4), u(6), u(8), u(10)}, nil
}

type Mensagem struct {
	ID          uint16
	Flags       uint16
	Dominio     string
	Tipo        uint16
	Classe      uint16
	FimPergunta int
	Raw         []byte
}

// Parse valida uma consulta. Com ErrNaoSuportado a Mensagem ainda é devolvida
// quando a pergunta pôde ser lida, para permitir responder NOTIMP/REFUSED.
func Parse(pkt []byte) (*Mensagem, error) {
	c, err := lerCabecalho(pkt)
	if err != nil {
		return nil, err
	}
	if c.Resposta() {
		return nil, fmt.Errorf("%w: pacote é uma resposta", ErrNaoSuportado)
	}
	if c.QDCount != 1 {
		return nil, fmt.Errorf("%w: %d perguntas", ErrNaoSuportado, c.QDCount)
	}
	dominio, off, err := lerNome(pkt, tamCabecalho)
	if err != nil {
		return nil, err
	}
	if off+4 > len(pkt) {
		return nil, fmt.Errorf("%w: pergunta incompleta", ErrMalformado)
	}
	m := &Mensagem{
		ID:          c.ID,
		Flags:       c.Flags,
		Dominio:     strings.ToLower(dominio),
		Tipo:        binary.BigEndian.Uint16(pkt[off:]),
		Classe:      binary.BigEndian.Uint16(pkt[off+2:]),
		FimPergunta: off + 4,
		Raw:         pkt,
	}
	if c.Opcode() != 0 {
		return m, fmt.Errorf("%w: opcode %d", ErrNaoSuportado, c.Opcode())
	}
	if m.Classe != ClasseIN {
		return m, fmt.Errorf("%w: classe %s", ErrNaoSuportado, NomeClasse(m.Classe))
	}
	return m, nil
}

func lerNome(pkt []byte, off int) (string, int, error) {
	var b strings.Builder
	fim, saltos, tam := -1, 0, 0
	for {
		if off >= len(pkt) {
			return "", 0, fmt.Errorf("%w: nome ultrapassa o pacote", ErrMalformado)
		}
		l := int(pkt[off])
		switch l & 0xC0 {
		case 0x00:
			off++
			if l == 0 {
				if fim < 0 {
					fim = off
				}
				return b.String(), fim, nil
			}
			if off+l > len(pkt) {
				return "", 0, fmt.Errorf("%w: label ultrapassa o pacote", ErrMalformado)
			}
			if tam += l + 1; tam >= maxNome {
				return "", 0, fmt.Errorf("%w: nome maior que %d bytes", ErrNome, maxNome)
			}
			if b.Len() > 0 {
				b.WriteByte('.')
			}
			b.Write(pkt[off : off+l])
			off += l
		case 0xC0:
			if off+2 > len(pkt) {
				return "", 0, fmt.Errorf("%w: ponteiro incompleto", ErrMalformado)
			}
			destino := int(binary.BigEndian.Uint16(pkt[off:]) & 0x3FFF)
			if destino >= off || destino < tamCabecalho {
				return "", 0, fmt.Errorf("%w: ponteiro de compressão inválido", ErrMalformado)
			}
			if saltos++; saltos > maxSaltos {
				return "", 0, fmt.Errorf("%w: ponteiros de compressão demais", ErrMalformado)
			}
			if fim < 0 {
				fim = off + 2
			}
			off = destino
		default:
			return "", 0, fmt.Errorf("%w: tipo de label 0x%02x", ErrMalformado, l&0xC0)
		}
	}
}

func NovaConsulta(id uint16, dominio string, tipo uint16) ([]byte, error) {
	dominio = strings.TrimSuffix(strings.TrimSpace(dominio), ".")
	pkt := make([]byte, tamCabecalho, tamCabecalho+len(dominio)+6)
	binary.BigEndian.PutUint16(pkt[0:], id)
	binary.BigEndian.PutUint16(pkt[2:], 0x0100)
	binary.BigEndian.PutUint16(pkt[4:], 1)
	if dominio != "" {
		for _, l := range strings.Split(dominio, ".") {
			if l == "" || len(l) > maxLabel {
				return nil, fmt.Errorf("%w: %q", ErrNome, dominio)
			}
			pkt = append(pkt, byte(len(l)))
			pkt = append(pkt, l...)
		}
	}
	pkt = append(pkt, 0)
	if len(pkt)-tamCabecalho > maxNome {
		return nil, fmt.Errorf("%w: nome maior que %d bytes", ErrNome, maxNome)
	}
	pkt = binary.BigEndian.AppendUint16(pkt, tipo)
	pkt = binary.BigEndian.AppendUint16(pkt, ClasseIN)
	return pkt, nil
}

func (m *Mensagem) montar(rcode int, respostas uint16) []byte {
	resp := make([]byte, m.FimPergunta, m.FimPergunta+28)
	copy(resp, m.Raw[:m.FimPergunta])
	binary.BigEndian.PutUint16(resp[2:], 0x8000|m.Flags&0x7910|0x0080|uint16(rcode&0xF))
	binary.BigEndian.PutUint16(resp[4:], 1)
	binary.BigEndian.PutUint16(resp[6:], respostas)
	clear(resp[8:12])
	return resp
}

func RespostaErro(m *Mensagem, rcode int) []byte { return m.montar(rcode, 0) }

func RespostaBloqueada(m *Mensagem) []byte { return RespostaErro(m, RcodeNXDomain) }

func RespostaServFail(m *Mensagem) []byte { return RespostaErro(m, RcodeServFail) }

// RespostaEndereco responde 0.0.0.0 para A, :: para AAAA e NOERROR vazio para os demais tipos.
func RespostaEndereco(m *Mensagem, ttl uint32) []byte {
	var ip []byte
	switch m.Tipo {
	case TipoA:
		ip = make([]byte, net.IPv4len)
	case TipoAAAA:
		ip = make([]byte, net.IPv6len)
	default:
		return m.montar(RcodeOK, 0)
	}
	resp := m.montar(RcodeOK, 1)
	resp = append(resp, 0xC0, 0x0C)
	resp = binary.BigEndian.AppendUint16(resp, m.Tipo)
	resp = binary.BigEndian.AppendUint16(resp, ClasseIN)
	resp = binary.BigEndian.AppendUint32(resp, ttl)
	resp = binary.BigEndian.AppendUint16(resp, uint16(len(ip)))
	return append(resp, ip...)
}

// ConfereResposta verifica se resp responde à consulta m (ID, QR e pergunta).
func ConfereResposta(m *Mensagem, resp []byte) error {
	c, err := lerCabecalho(resp)
	if err != nil {
		return err
	}
	if !c.Resposta() || c.ID != m.ID {
		return fmt.Errorf("%w: resposta não corresponde à consulta", ErrMalformado)
	}
	if c.QDCount == 0 {
		return nil
	}
	nome, off, err := lerNome(resp, tamCabecalho)
	if err != nil {
		return err
	}
	if off+4 > len(resp) {
		return fmt.Errorf("%w: pergunta incompleta", ErrMalformado)
	}
	if !strings.EqualFold(nome, m.Dominio) ||
		binary.BigEndian.Uint16(resp[off:]) != m.Tipo ||
		binary.BigEndian.Uint16(resp[off+2:]) != m.Classe {
		return fmt.Errorf("%w: pergunta da resposta difere da consulta", ErrMalformado)
	}
	return nil
}

type Registro struct {
	Nome   string
	Tipo   uint16
	Classe uint16
	TTL    uint32
	Dados  string
	offTTL int
}

func (r Registro) String() string {
	return fmt.Sprintf("%s\t%d\t%s\t%s\t%s", FQDN(r.Nome), r.TTL, NomeClasse(r.Classe), NomeTipo(r.Tipo), r.Dados)
}

func FQDN(nome string) string {
	return strings.TrimSuffix(nome, ".") + "."
}

type Resposta struct {
	Cabecalho
	Dominio    string
	Tipo       uint16
	Classe     uint16
	Respostas  []Registro
	Autoridade []Registro
	Adicional  []Registro
}

func ParseResposta(pkt []byte) (*Resposta, error) {
	c, err := lerCabecalho(pkt)
	if err != nil {
		return nil, err
	}
	if !c.Resposta() {
		return nil, fmt.Errorf("%w: pacote não é uma resposta", ErrMalformado)
	}
	r := &Resposta{Cabecalho: c}
	off := tamCabecalho
	for i := 0; i < int(c.QDCount); i++ {
		nome, fim, err := lerNome(pkt, off)
		if err != nil {
			return nil, err
		}
		if fim+4 > len(pkt) {
			return nil, fmt.Errorf("%w: pergunta incompleta", ErrMalformado)
		}
		if i == 0 {
			r.Dominio = nome
			r.Tipo = binary.BigEndian.Uint16(pkt[fim:])
			r.Classe = binary.BigEndian.Uint16(pkt[fim+2:])
		}
		off = fim + 4
	}
	secoes := []*[]Registro{&r.Respostas, &r.Autoridade, &r.Adicional}
	contagens := []uint16{c.ANCount, c.NSCount, c.ARCount}
	for i, s := range secoes {
		for j := 0; j < int(contagens[i]); j++ {
			reg, fim, err := lerRegistro(pkt, off)
			if err != nil {
				if c.Truncada() {
					return r, nil
				}
				return nil, err
			}
			*s = append(*s, reg)
			off = fim
		}
	}
	return r, nil
}

func (r *Resposta) Registros() []Registro {
	todos := make([]Registro, 0, len(r.Respostas)+len(r.Autoridade)+len(r.Adicional))
	todos = append(todos, r.Respostas...)
	todos = append(todos, r.Autoridade...)
	return append(todos, r.Adicional...)
}

func lerRegistro(pkt []byte, off int) (Registro, int, error) {
	nome, off, err := lerNome(pkt, off)
	if err != nil {
		return Registro{}, 0, err
	}
	if off+10 > len(pkt) {
		return Registro{}, 0, fmt.Errorf("%w: registro incompleto", ErrMalformado)
	}
	reg := Registro{
		Nome:   nome,
		Tipo:   binary.BigEndian.Uint16(pkt[off:]),
		Classe: binary.BigEndian.Uint16(pkt[off+2:]),
		TTL:    binary.BigEndian.Uint32(pkt[off+4:]),
		offTTL: off + 4,
	}
	tam := int(binary.BigEndian.Uint16(pkt[off+8:]))
	off += 10
	if off+tam > len(pkt) {
		return Registro{}, 0, fmt.Errorf("%w: dados do registro ultrapassam o pacote", ErrMalformado)
	}
	if reg.Tipo == TipoOPT {
		reg.Dados = fmt.Sprintf("udp=%d", reg.Classe)
	} else if reg.Dados, err = formatarDados(pkt, off, tam, reg.Tipo); err != nil {
		return Registro{}, 0, err
	}
	return reg, off + tam, nil
}

func formatarDados(pkt []byte, off, tam int, tipo uint16) (string, error) {
	dados := pkt[off : off+tam]
	invalido := fmt.Errorf("%w: dados inválidos para %s", ErrMalformado, NomeTipo(tipo))
	nomeEm := func(i int) (string, int, error) {
		n, fim, err := lerNome(pkt[:off+tam], i)
		if err != nil {
			return "", 0, invalido
		}
		if n == "" {
			n = "."
		}
		return n, fim, nil
	}
	switch tipo {
	case TipoA, TipoAAAA:
		if (tipo == TipoA && tam != net.IPv4len) || (tipo == TipoAAAA && tam != net.IPv6len) {
			return "", invalido
		}
		return net.IP(dados).String(), nil
	case TipoNS, TipoCNAME, TipoPTR:
		n, _, err := nomeEm(off)
		return n, err
	case TipoMX:
		if tam < 3 {
			return "", invalido
		}
		n, _, err := nomeEm(off + 2)
		return fmt.Sprintf("%d %s", binary.BigEndian.Uint16(dados), n), err
	case TipoSOA:
		mname, fim, err := nomeEm(off)
		if err != nil {
			return "", err
		}
		rname, fim, err := nomeEm(fim)
		if err != nil {
			return "", err
		}
		if fim+20 != off+tam {
			return "", invalido
		}
		v := func(i int) uint32 { return binary.BigEndian.Uint32(pkt[fim+4*i:]) }
		return fmt.Sprintf("%s %s %d %d %d %d %d", mname, rname, v(0), v(1), v(2), v(3), v(4)), nil
	case TipoTXT:
		var partes []string
		for i := 0; i < tam; {
			l := int(dados[i])
			if i+1+l > tam {
				return "", invalido
			}
			partes = append(partes, strconv.Quote(string(dados[i+1:i+1+l])))
			i += 1 + l
		}
		return strings.Join(partes, " "), nil
	}
	return fmt.Sprintf("\\# %d %s", tam, hex.EncodeToString(dados)), nil
}

// MenorTTL devolve o menor TTL entre os registros (exceto OPT); ok é falso sem registros ou com pacote inválido.
func MenorTTL(pkt []byte) (ttl uint32, ok bool) {
	r, err := ParseResposta(pkt)
	if err != nil {
		return 0, false
	}
	for _, reg := range r.Registros() {
		if reg.Tipo != TipoOPT && (!ok || reg.TTL < ttl) {
			ttl, ok = reg.TTL, true
		}
	}
	return ttl, ok
}

// ReduzirTTL subtrai decorrido de todos os TTLs do pacote, sem ficar abaixo de zero. Altera pkt.
func ReduzirTTL(pkt []byte, decorrido uint32) error {
	r, err := ParseResposta(pkt)
	if err != nil {
		return err
	}
	for _, reg := range r.Registros() {
		if reg.Tipo == TipoOPT {
			continue
		}
		novo := uint32(0)
		if reg.TTL > decorrido {
			novo = reg.TTL - decorrido
		}
		binary.BigEndian.PutUint32(pkt[reg.offTTL:], novo)
	}
	return nil
}
