// Command fakedns is the whole outside world of the ACME test bed: a DNS
// server that Pebble and Caddy resolve through, and the DuckDNS update API
// that writes its TXT records. Standard library only, so it runs without
// network access.
package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	typeA    = 1
	typeSOA  = 6
	typeTXT  = 16
	classIN  = 1
	rcodeOK  = 0
	rcodeErr = 1
	ttl      = 1
)

// zones get an SOA answer; every other name is a plain node inside them.
var zones = map[string]bool{"duckdns.org.": true, "example.com.": true}

type store struct {
	mu  sync.Mutex
	txt map[string][]string
}

func (s *store) set(name, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.txt[name] = append(s.txt[name], value)
}

func (s *store) clear(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.txt, name)
}

func (s *store) get(name string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.txt[name]...)
}

func main() {
	addr, err := netip.ParseAddr(os.Getenv("ANSWER_IPV4"))
	if err != nil || !addr.Is4() {
		log.Fatalf("ANSWER_IPV4: want an IPv4 address, got %q", os.Getenv("ANSWER_IPV4"))
	}
	st := &store{txt: map[string][]string{}}

	pc, err := net.ListenPacket("udp", ":53")
	if err != nil {
		log.Fatal(err)
	}
	go serveUDP(pc, st, addr)
	ln, err := net.Listen("tcp", ":53")
	if err != nil {
		log.Fatal(err)
	}
	go serveTCP(ln, st, addr)

	http.HandleFunc("/update", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		domain := strings.ToLower(strings.TrimSuffix(q.Get("domains"), "."))
		if domain == "" || len(q.Get("token")) != 36 {
			fmt.Fprint(w, "KO")
			return
		}
		name := "_acme-challenge." + domain + "."
		switch {
		case q.Get("clear") == "true":
			st.clear(name)
			log.Printf("clear TXT %s", name)
		case q.Get("txt") != "":
			st.set(name, q.Get("txt"))
			log.Printf("set TXT %s", name)
		default:
			fmt.Fprint(w, "KO")
			return
		}
		fmt.Fprint(w, "OK")
	})
	srv := &http.Server{Addr: ":443", ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(srv.ListenAndServeTLS("/certs/server.pem", "/certs/server.key"))
}

func serveUDP(pc net.PacketConn, st *store, addr netip.Addr) {
	buf := make([]byte, 1500)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			log.Fatal(err)
		}
		resp, err := answer(buf[:n], st, addr)
		if err != nil {
			log.Printf("dns: %v", err)
			continue
		}
		if _, err := pc.WriteTo(resp, from); err != nil {
			log.Printf("dns: %v", err)
		}
	}
}

// serveTCP handles length-prefixed queries; Pebble resolves over TCP.
func serveTCP(ln net.Listener, st *store, addr netip.Addr) {
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			defer c.Close()
			for {
				if err := c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
					return
				}
				var l [2]byte
				if _, err := io.ReadFull(c, l[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(l[:]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				resp, err := answer(q, st, addr)
				if err != nil {
					log.Printf("dns: %v", err)
					return
				}
				out := binary.BigEndian.AppendUint16(nil, uint16(len(resp)))
				if _, err := c.Write(append(out, resp...)); err != nil {
					return
				}
			}
		}()
	}
}

// answer builds the response to a single-question query.
func answer(q []byte, st *store, addr netip.Addr) ([]byte, error) {
	if len(q) < 12 || binary.BigEndian.Uint16(q[4:6]) != 1 {
		return nil, errors.New("not a single-question query")
	}
	name, end, err := readName(q, 12)
	if err != nil {
		return nil, err
	}
	if end+4 > len(q) {
		return nil, errors.New("short question")
	}
	qtype := binary.BigEndian.Uint16(q[end : end+2])
	question := q[12 : end+4]

	var rrs [][]byte
	rcode := rcodeOK
	switch qtype {
	case typeA:
		rrs = append(rrs, rr(typeA, addr.AsSlice()))
	case typeTXT:
		for _, v := range st.get(name) {
			rrs = append(rrs, rr(typeTXT, append([]byte{byte(len(v))}, v...)))
		}
	case typeSOA:
		if zones[name] {
			soa := append(encodeName("ns."+name), encodeName("hostmaster."+name)...)
			soa = binary.BigEndian.AppendUint32(soa, 1)
			for _, v := range []uint32{60, 60, 60, 1} {
				soa = binary.BigEndian.AppendUint32(soa, v)
			}
			rrs = append(rrs, rr(typeSOA, soa))
		}
	}
	if !strings.HasSuffix(name, ".duckdns.org.") && !strings.HasSuffix(name, ".example.com.") && !zones[name] {
		rrs, rcode = nil, rcodeErr
	}

	flags := uint16(0x8000 | 0x0400 | 0x0080) // QR, AA, RA
	flags |= binary.BigEndian.Uint16(q[2:4]) & 0x0100
	flags |= uint16(rcode)
	out := make([]byte, 12, 512)
	copy(out[0:2], q[0:2])
	binary.BigEndian.PutUint16(out[2:4], flags)
	binary.BigEndian.PutUint16(out[4:6], 1)
	binary.BigEndian.PutUint16(out[6:8], uint16(len(rrs)))
	out = append(out, question...)
	for _, r := range rrs {
		out = append(out, r...)
	}
	return out, nil
}

// rr is a resource record whose owner is the question name (pointer to
// offset 12).
func rr(typ uint16, data []byte) []byte {
	b := []byte{0xc0, 0x0c}
	b = binary.BigEndian.AppendUint16(b, typ)
	b = binary.BigEndian.AppendUint16(b, classIN)
	b = binary.BigEndian.AppendUint32(b, ttl)
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
	return append(b, data...)
}

func readName(msg []byte, off int) (string, int, error) {
	var labels []string
	for {
		if off >= len(msg) {
			return "", 0, errors.New("name past end of message")
		}
		l := int(msg[off])
		off++
		if l == 0 {
			break
		}
		if l > 63 || off+l > len(msg) {
			return "", 0, errors.New("bad label")
		}
		labels = append(labels, strings.ToLower(string(msg[off:off+l])))
		off += l
	}
	return strings.Join(labels, ".") + ".", off, nil
}

func encodeName(name string) []byte {
	var b []byte
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}
