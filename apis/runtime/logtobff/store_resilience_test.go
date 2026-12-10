package logtobff

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type respTestServer struct {
	listener net.Listener
	wg       sync.WaitGroup
	handler  func(conn net.Conn, args []string) (handled bool)
}

func startRespTestServer(t *testing.T, handler func(conn net.Conn, args []string) bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &respTestServer{listener: ln, handler: handler}
	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			srv.wg.Add(1)
			go func(c net.Conn) {
				defer srv.wg.Done()
				defer c.Close()
				srv.serveConn(c)
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		srv.wg.Wait()
	})
	return ln.Addr().String()
}

func (s *respTestServer) serveConn(conn net.Conn) {
	reader := bufio.NewReader(conn)
	for {
		args, err := readRespArray(reader)
		if err != nil {
			return
		}
		if len(args) == 0 {
			continue
		}
		cmd := strings.ToUpper(args[0])
		switch cmd {
		case "HELLO":
			_, _ = io.WriteString(conn, "-ERR unknown command 'HELLO'\r\n")
			continue
		case "AUTH", "SELECT", "CLIENT":
			_, _ = io.WriteString(conn, "+OK\r\n")
			continue
		case "PING":
			_, _ = io.WriteString(conn, "+PONG\r\n")
			continue
		}
		if s.handler != nil && s.handler(conn, args) {
			continue
		}
		_, _ = io.WriteString(conn, "$-1\r\n")
	}
}

func readRespArray(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	if !strings.HasPrefix(line, "*") {
		return nil, fmt.Errorf("unexpected RESP header: %q", line)
	}
	n, err := strconv.Atoi(line[1:])
	if err != nil || n < 0 {
		return nil, fmt.Errorf("invalid RESP array count: %q", line)
	}
	args := make([]string, 0, n)
	for range n {
		lenLine, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		lenLine = strings.TrimSuffix(strings.TrimSuffix(lenLine, "\n"), "\r")
		if !strings.HasPrefix(lenLine, "$") {
			return nil, fmt.Errorf("unexpected RESP bulk header: %q", lenLine)
		}
		size, err := strconv.Atoi(lenLine[1:])
		if err != nil || size < 0 {
			return nil, fmt.Errorf("invalid RESP bulk size: %q", lenLine)
		}
		buf := make([]byte, size+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		args = append(args, string(buf[:size]))
	}
	return args, nil
}

func writeRespBulk(w io.Writer, data []byte) {
	_, _ = fmt.Fprintf(w, "$%d\r\n", len(data))
	_, _ = w.Write(data)
	_, _ = io.WriteString(w, "\r\n")
}

func testStoreWithAddress(t *testing.T, addr string) *store {
	t.Helper()
	cfg := Config{
		Namespace:    "test-resilience",
		SessionKey:   testOpaque(t),
		RedisAddress: addr,
		RedisDB:      0,
	}
	client, err := NewRedisClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := client.Close(); err != nil {
			t.Error(err)
		}
	})
	s, err := newStore(cfg, client)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSessionRedisReadSurvivesLatencyAboveOldTimeout(t *testing.T) {
	id := testOpaque(t)
	now := time.Now().UTC().Truncate(time.Second)
	var sealed []byte
	addr := startRespTestServer(t, func(conn net.Conn, args []string) bool {
		if strings.ToUpper(args[0]) != "GET" {
			return false
		}
		// Exceeds the former 1s ReadTimeout while staying under sessionRedisTimeout (3s).
		time.Sleep(1250 * time.Millisecond)
		writeRespBulk(conn, sealed)
		return true
	})
	s := testStoreWithAddress(t, addr)
	s.now = func() time.Time { return now }
	var err error
	sealed, err = s.seal(s.prefix+"s:"+id, renewalPolicySession(now))
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.read(context.Background(), id, false)
	if err != nil {
		t.Fatalf("read failed under 1250ms latency: %v", err)
	}
	if got.Subject != "user-one" || got.CSRF != "csrf-current" {
		t.Fatalf("unexpected decoded session: %#v", got)
	}
}

func TestSessionRedisReadRecoversFromDroppedConnection(t *testing.T) {
	for _, afterAuthority := range []bool{false, true} {
		t.Run(fmt.Sprintf("afterAuthority=%t", afterAuthority), func(t *testing.T) {
			id := testOpaque(t)
			now := time.Now().UTC().Truncate(time.Second)
			var (
				sealed   []byte
				attempts atomic.Int32
			)
			addr := startRespTestServer(t, func(conn net.Conn, args []string) bool {
				cmd := strings.ToUpper(args[0])
				if (!afterAuthority && cmd != "GET") || (afterAuthority && cmd != "EVAL") {
					return false
				}
				if attempts.Add(1) == 1 {
					_ = conn.Close()
					return true
				}
				writeRespBulk(conn, sealed)
				return true
			})
			s := testStoreWithAddress(t, addr)
			s.now = func() time.Time { return now }
			var err error
			sealed, err = s.seal(s.prefix+"s:"+id, renewalPolicySession(now))
			if err != nil {
				t.Fatal(err)
			}
			got, err := s.read(context.Background(), id, afterAuthority)
			if err != nil {
				t.Fatalf("read failed after first-attempt EOF: %v", err)
			}
			if got.Subject != "user-one" || attempts.Load() != 2 {
				t.Fatalf("unexpected recovery result: attempts=%d session=%#v", attempts.Load(), got)
			}
		})
	}
}

func TestSessionRedisAcquireRecoversFromDroppedConnection(t *testing.T) {
	id := testOpaque(t)
	now := time.Now().UTC().Truncate(time.Second)
	var (
		sealed      []byte
		mu          sync.Mutex
		acquireOwns []string
	)
	addr := startRespTestServer(t, func(conn net.Conn, args []string) bool {
		if strings.ToUpper(args[0]) != "EVAL" {
			return false
		}
		// acquireScript passes 2 keys + 2 args (len=7): EVAL script 2 lock key owner ttl.
		if len(args) == 7 {
			mu.Lock()
			acquireOwns = append(acquireOwns, args[5])
			attempt := len(acquireOwns)
			mu.Unlock()
			if attempt == 1 {
				_ = conn.Close()
				return true
			}
			_, _ = fmt.Fprintf(conn, "*2\r\n:1\r\n$%d\r\n", len(sealed))
			_, _ = conn.Write(sealed)
			_, _ = io.WriteString(conn, "\r\n")
			return true
		}
		_, _ = io.WriteString(conn, ":1\r\n")
		return true
	})
	s := testStoreWithAddress(t, addr)
	s.now = func() time.Time { return now }
	var err error
	sealed, err = s.seal(s.prefix+"s:"+id, renewalPolicySession(now))
	if err != nil {
		t.Fatal(err)
	}
	got, owner, err := s.acquire(context.Background(), id)
	if err != nil {
		t.Fatalf("acquire failed after first-attempt EOF: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(acquireOwns) != 2 || acquireOwns[0] == acquireOwns[1] || owner != acquireOwns[1] {
		t.Fatalf("acquire did not retry with a fresh lease owner: owns=%v got=%q", acquireOwns, owner)
	}
	if got.Subject != "user-one" {
		t.Fatalf("unexpected session from acquire recovery: %#v", got)
	}
}

func TestSessionRedisReadDoesNotRetryCanceledContext(t *testing.T) {
	id := testOpaque(t)
	var attempts atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	addr := startRespTestServer(t, func(conn net.Conn, args []string) bool {
		if strings.ToUpper(args[0]) != "GET" {
			return false
		}
		attempts.Add(1)
		cancel()
		_ = conn.Close()
		return true
	})
	s := testStoreWithAddress(t, addr)
	_, err := s.read(ctx, id, false)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if attempts.Load() != 1 {
		t.Fatalf("canceled read retried %d times", attempts.Load())
	}
}

func TestWithSessionLogsSafeRejectionDiagnostics(t *testing.T) {
	path := captureSessionDiagnostics(t)
	id := testOpaque(t)
	now := time.Now().UTC().Truncate(time.Second)
	var sealed []byte
	addr := startRespTestServer(t, func(conn net.Conn, args []string) bool {
		if strings.ToUpper(args[0]) != "EVAL" {
			return false
		}
		if len(args) == 7 {
			_, _ = fmt.Fprintf(conn, "*2\r\n:1\r\n$%d\r\n", len(sealed))
			_, _ = conn.Write(sealed)
			_, _ = io.WriteString(conn, "\r\n")
			return true
		}
		_, _ = io.WriteString(conn, ":1\r\n")
		return true
	})
	s := testStoreWithAddress(t, addr)
	s.now = func() time.Time { return now }
	var err error
	sealed, err = s.seal(s.prefix+"s:"+id, renewalPolicySession(now))
	if err != nil {
		t.Fatal(err)
	}
	runtime := &Runtime{
		config: Config{Origin: "http://localhost:5180", CookieName: "session", APIResource: "https://resource.invalid"},
		store:  s,
	}
	req := httptest.NewRequest(http.MethodPost, "http://localhost:5180/auth/session", nil)
	req.AddCookie(&http.Cookie{Name: "session", Value: id})
	rec := httptest.NewRecorder()
	runtime.withSession(func(_ *http.Request, _ *session) result {
		return result{status: http.StatusForbidden, data: map[string]string{"error": "csrf_rejected"}, cause: errors.New("private-redis-fixture")}
	}).ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	entries := readSessionDiagnostics(t, path)
	if len(entries) != 1 || entries[0]["msg"] != "logtobff.request.rejected" || entries[0]["reason"] != "csrf_rejected" {
		t.Fatalf("unexpected diagnostic entries: %#v", entries)
	}
	if _, ok := entries[0]["failure_kind"]; !ok {
		t.Fatalf("expected failure_kind in diagnostic entry: %#v", entries[0])
	}
}
