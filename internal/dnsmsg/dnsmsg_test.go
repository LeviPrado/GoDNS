package dnsmsg

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

const (
	digConsulta = "abcd01200001000000000001" +
		"076578616d706c6503636f6d0000010001" +
		"0000291000000000000000"
	respostaCNAME = "123481800001000200000000" +
		"03777777076578616d706c6503636f6d0000010001" +
		"c00c0005000100000e10000603776562c010" +
		"c02d00010001000001 2c00045db8d822"
	respostaNX = "beef81830001000000010000" +
		"046e616461076578616d706c6503636f6d0000010001" +
		"c01100060001000003840021" +
		"026e73c011" + "0561646d696ec011" +
		"0000000100001c2000000e1000093a8000000258"
)

func bytesHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseConsultaDig(t *testing.T) {
	pkt := bytesHex(t, digConsulta)
	m, err := Parse(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if m.ID != 0xabcd || m.Dominio != "example.com" || m.Tipo != TipoA || m.Classe != ClasseIN {
		t.Fatalf("mensagem inesperada: %+v", m)
	}
	if m.FimPergunta != 29 {
		t.Fatalf("FimPergunta = %d", m.FimPergunta)
	}
}

func TestParseNormalizaCaixa(t *testing.T) {
	pkt, _ := NovaConsulta(1, "WWW.Example.COM.", TipoAAAA)
	m, err := Parse(pkt)
	if err != nil || m.Dominio != "www.example.com" || m.Tipo != TipoAAAA {
		t.Fatalf("m=%+v err=%v", m, err)
	}
}

func TestParseRaiz(t *testing.T) {
	pkt, err := NovaConsulta(7, ".", TipoNS)
	if err != nil {
		t.Fatal(err)
	}
	m, err := Parse(pkt)
	if err != nil || m.Dominio != "" {
		t.Fatalf("m=%+v err=%v", m, err)
	}
}

func TestParseInvalidos(t *testing.T) {
	base := bytesHex(t, digConsulta)
	casos := map[string]struct {
		pkt []byte
		err error
	}{
		"vazio":             {nil, ErrCurto},
		"cabecalho curto":   {base[:11], ErrCurto},
		"sem pergunta":      {base[:12], ErrMalformado},
		"nome cortado":      {base[:20], ErrMalformado},
		"sem tipo":          {base[:26], ErrMalformado},
		"eh resposta":       {mudar(base, 2, 0x81), ErrNaoSuportado},
		"duas perguntas":    {mudar(base, 5, 2), ErrNaoSuportado},
		"ponteiro em laco":  {append(bytesHex(t, "000101000001000000000000"), 0xc0, 0x0c, 0, 1, 0, 1), ErrMalformado},
		"ponteiro p frente": {append(bytesHex(t, "000101000001000000000000"), 0xc0, 0x20, 0, 1, 0, 1), ErrMalformado},
		"label reservado":   {mudar(base, 12, 0x47), ErrMalformado},
	}
	for nome, c := range casos {
		t.Run(nome, func(t *testing.T) {
			if _, err := Parse(c.pkt); !errors.Is(err, c.err) {
				t.Fatalf("err = %v, esperado %v", err, c.err)
			}
		})
	}
}

func TestParseLacoDePonteiros(t *testing.T) {
	pkt := bytesHex(t, "000101000001000000000000"+"0161c00c")
	if _, err := Parse(pkt); !errors.Is(err, ErrMalformado) && !errors.Is(err, ErrNome) {
		t.Fatalf("err = %v", err)
	}
}

func TestParseNaoSuportadoDevolveMensagem(t *testing.T) {
	pkt := bytesHex(t, digConsulta)
	pkt[28] = 3
	m, err := Parse(pkt)
	if !errors.Is(err, ErrNaoSuportado) || m == nil {
		t.Fatalf("m=%v err=%v", m, err)
	}
	r, err := ParseResposta(RespostaErro(m, RcodeNotImp))
	if err != nil || r.Rcode() != RcodeNotImp {
		t.Fatalf("r=%+v err=%v", r, err)
	}
}

func mudar(b []byte, i int, v byte) []byte {
	c := bytes.Clone(b)
	c[i] = v
	return c
}

func TestRespostaBloqueada(t *testing.T) {
	m, _ := Parse(bytesHex(t, digConsulta))
	resp := RespostaBloqueada(m)
	if err := ConfereResposta(m, resp); err != nil {
		t.Fatal(err)
	}
	r, err := ParseResposta(resp)
	if err != nil {
		t.Fatal(err)
	}
	if r.ID != 0xabcd || r.Rcode() != RcodeNXDomain || r.ANCount != 0 || r.ARCount != 0 {
		t.Fatalf("cabeçalho inesperado: %+v", r.Cabecalho)
	}
	if !r.Recursiva() || !r.RecursaoDisponivel() || r.Dominio != "example.com" {
		t.Fatalf("resposta inesperada: %+v", r)
	}
	if len(resp) != m.FimPergunta {
		t.Fatalf("tamanho %d, esperado %d", len(resp), m.FimPergunta)
	}
}

func TestRespostaServFail(t *testing.T) {
	m, _ := Parse(bytesHex(t, digConsulta))
	r, err := ParseResposta(RespostaServFail(m))
	if err != nil || r.Rcode() != RcodeServFail {
		t.Fatalf("r=%+v err=%v", r, err)
	}
}

func TestRespostaEndereco(t *testing.T) {
	casos := []struct {
		tipo   uint16
		dados  string
		nResps int
	}{{TipoA, "0.0.0.0", 1}, {TipoAAAA, "::", 1}, {TipoMX, "", 0}}
	for _, c := range casos {
		pkt, _ := NovaConsulta(9, "ads.site.com", c.tipo)
		m, _ := Parse(pkt)
		r, err := ParseResposta(RespostaEndereco(m, 60))
		if err != nil {
			t.Fatal(err)
		}
		if r.Rcode() != RcodeOK || len(r.Respostas) != c.nResps {
			t.Fatalf("%s: %+v", NomeTipo(c.tipo), r)
		}
		if c.nResps == 1 {
			reg := r.Respostas[0]
			if reg.Tipo != c.tipo || reg.Dados != c.dados || reg.TTL != 60 || reg.Nome != "ads.site.com" {
				t.Fatalf("%s: registro %+v", NomeTipo(c.tipo), reg)
			}
		}
	}
}

func TestParseRespostaComCompressao(t *testing.T) {
	r, err := ParseResposta(bytesHex(t, respostaCNAME))
	if err != nil {
		t.Fatal(err)
	}
	if r.Dominio != "www.example.com" || r.Rcode() != RcodeOK || len(r.Respostas) != 2 {
		t.Fatalf("resposta inesperada: %+v", r)
	}
	cname, a := r.Respostas[0], r.Respostas[1]
	if cname.Tipo != TipoCNAME || cname.Dados != "web.example.com" || cname.TTL != 3600 {
		t.Fatalf("CNAME: %+v", cname)
	}
	if a.Nome != "web.example.com" || a.Tipo != TipoA || a.Dados != "93.184.216.34" || a.TTL != 300 {
		t.Fatalf("A: %+v", a)
	}
	if s := a.String(); s != "web.example.com.\t300\tIN\tA\t93.184.216.34" {
		t.Fatalf("String = %q", s)
	}
}

func TestParseRespostaSOA(t *testing.T) {
	r, err := ParseResposta(bytesHex(t, respostaNX))
	if err != nil {
		t.Fatal(err)
	}
	if r.Rcode() != RcodeNXDomain || len(r.Autoridade) != 1 {
		t.Fatalf("resposta inesperada: %+v", r)
	}
	if soa := r.Autoridade[0].Dados; soa != "ns.example.com admin.example.com 1 7200 3600 604800 600" {
		t.Fatalf("SOA = %q", soa)
	}
	if ttl, ok := MenorTTL(bytesHex(t, respostaNX)); !ok || ttl != 900 {
		t.Fatalf("MenorTTL = %d %v", ttl, ok)
	}
}

func TestParseRespostaOutrosTipos(t *testing.T) {
	pkt := bytesHex(t, "000181800001000300000001"+
		"076578616d706c6503636f6d00000f0001"+
		"c00c000f0001000000640009000a046d61696cc00c"+
		"c00c00100001000000640006056f6c612121"+
		"c00c00630001000000640002abcd"+
		"0000291000000000000000")
	r, err := ParseResposta(pkt)
	if err != nil {
		t.Fatal(err)
	}
	esperado := []string{"10 mail.example.com", `"ola!!"`, `\# 2 abcd`}
	for i, e := range esperado {
		if r.Respostas[i].Dados != e {
			t.Fatalf("registro %d = %q, esperado %q", i, r.Respostas[i].Dados, e)
		}
	}
	if len(r.Adicional) != 1 || r.Adicional[0].Tipo != TipoOPT {
		t.Fatalf("adicional: %+v", r.Adicional)
	}
}

func TestParseRespostaInvalida(t *testing.T) {
	pkt := bytesHex(t, respostaCNAME)
	for _, n := range []int{0, 11, 20, 40, 50, len(pkt) - 1} {
		if _, err := ParseResposta(pkt[:n]); err == nil {
			t.Fatalf("pacote cortado em %d foi aceito", n)
		}
	}
	if _, err := ParseResposta(bytesHex(t, digConsulta)); !errors.Is(err, ErrMalformado) {
		t.Fatalf("consulta aceita como resposta: %v", err)
	}
	ruim := bytes.Clone(pkt)
	ruim[len(ruim)-5] = 3
	if _, err := ParseResposta(ruim); !errors.Is(err, ErrMalformado) {
		t.Fatalf("A com 3 bytes aceito: %v", err)
	}
}

func TestParseRespostaTruncada(t *testing.T) {
	pkt := bytesHex(t, respostaCNAME)
	pkt[2] |= 0x02
	r, err := ParseResposta(pkt[:51])
	if err != nil || !r.Truncada() || len(r.Respostas) != 1 {
		t.Fatalf("r=%+v err=%v", r, err)
	}
}

func TestTTL(t *testing.T) {
	pkt := bytesHex(t, respostaCNAME)
	if ttl, ok := MenorTTL(pkt); !ok || ttl != 300 {
		t.Fatalf("MenorTTL = %d %v", ttl, ok)
	}
	if err := ReduzirTTL(pkt, 100); err != nil {
		t.Fatal(err)
	}
	r, _ := ParseResposta(pkt)
	if r.Respostas[0].TTL != 3500 || r.Respostas[1].TTL != 200 {
		t.Fatalf("TTLs = %d %d", r.Respostas[0].TTL, r.Respostas[1].TTL)
	}
	ReduzirTTL(pkt, 1000)
	if ttl, _ := MenorTTL(pkt); ttl != 0 {
		t.Fatalf("TTL negativo virou %d", ttl)
	}
	m, _ := Parse(bytesHex(t, digConsulta))
	if _, ok := MenorTTL(RespostaBloqueada(m)); ok {
		t.Fatal("resposta sem registros não deveria ter TTL")
	}
}

func TestConfereResposta(t *testing.T) {
	q, _ := NovaConsulta(0x1234, "www.example.com", TipoA)
	m, _ := Parse(q)
	resp := bytesHex(t, respostaCNAME)
	if err := ConfereResposta(m, resp); err != nil {
		t.Fatal(err)
	}
	if err := ConfereResposta(m, mudar(resp, 1, 0)); err == nil {
		t.Fatal("ID diferente aceito")
	}
	if err := ConfereResposta(m, mudar(resp, 30, 28)); err == nil {
		t.Fatal("tipo diferente aceito")
	}
	if err := ConfereResposta(m, q); err == nil {
		t.Fatal("consulta aceita como resposta")
	}
}

func TestNovaConsulta(t *testing.T) {
	pkt, err := NovaConsulta(0xabcd, "example.com", TipoA)
	if err != nil {
		t.Fatal(err)
	}
	esperado := bytesHex(t, "abcd01000001000000000000076578616d706c6503636f6d0000010001")
	if !bytes.Equal(pkt, esperado) {
		t.Fatalf("pacote = %x", pkt)
	}
	for _, d := range []string{"a..b", strings.Repeat("a", 64) + ".com", strings.Repeat("abcdefghi.", 26)} {
		if _, err := NovaConsulta(1, d, TipoA); !errors.Is(err, ErrNome) {
			t.Fatalf("%q: err = %v", d, err)
		}
	}
}

func TestTipoPorNome(t *testing.T) {
	casos := map[string]uint16{"a": TipoA, "AAAA": TipoAAAA, " mx ": TipoMX, "TYPE99": 99, "65": 65}
	for s, esperado := range casos {
		if tipo, err := TipoPorNome(s); err != nil || tipo != esperado {
			t.Fatalf("%q = %d, %v", s, tipo, err)
		}
	}
	for _, s := range []string{"", "XYZ", "0", "70000"} {
		if _, err := TipoPorNome(s); err == nil {
			t.Fatalf("%q aceito", s)
		}
	}
	if NomeTipo(99) != "TYPE99" || NomeRcode(3) != "NXDOMAIN" || NomeRcode(9) != "RCODE9" {
		t.Fatal("nomes inesperados")
	}
}

func FuzzParse(f *testing.F) {
	f.Add(bytesHex(f, digConsulta))
	f.Add(bytesHex(f, "000101000001000000000000c00c00010001"))
	f.Fuzz(func(t *testing.T, pkt []byte) {
		m, err := Parse(pkt)
		if m != nil {
			resp := RespostaBloqueada(m)
			if _, err := ParseResposta(resp); err != nil {
				t.Fatalf("resposta de bloqueio inválida: %v", err)
			}
			RespostaEndereco(m, 1)
		}
		_ = err
	})
}

func FuzzParseResposta(f *testing.F) {
	f.Add(bytesHex(f, respostaCNAME))
	f.Add(bytesHex(f, respostaNX))
	f.Fuzz(func(t *testing.T, pkt []byte) {
		ParseResposta(pkt)
		MenorTTL(pkt)
		ReduzirTTL(bytes.Clone(pkt), 10)
	})
}

func BenchmarkParse(b *testing.B) {
	pkt := bytesHex(b, digConsulta)
	b.ReportAllocs()
	for b.Loop() {
		Parse(pkt)
	}
}

func BenchmarkParseResposta(b *testing.B) {
	pkt := bytesHex(b, respostaCNAME)
	b.ReportAllocs()
	for b.Loop() {
		ParseResposta(pkt)
	}
}
