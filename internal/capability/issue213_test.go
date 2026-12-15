package capability

import (
	"context"
	"errors"
	"io"
	"net/http"
	"testing"
	"testing/synctest"
	"time"
)

type accepted213 struct{ sent chan struct{} }

func (tr accepted213) RoundTrip(r *http.Request) (*http.Response, error) {
	defer r.Body.Close()
	if n, err := io.Copy(io.Discard, r.Body); err != nil || n == 0 {
		return nil, errors.New("request missing")
	}
	close(tr.sent)
	<-r.Context().Done()
	return nil, r.Context().Err()
}
func TestIssue213PostConnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := accepted213{make(chan struct{})}
		c := NewClient(time.Second, time.Minute)
		c.httpClient.Transport = tr
		done := make(chan error, 1)
		start := time.Now()
		go func() {
			_, e := c.Chat(context.Background(), Endpoint{ID: "test", Dialect: DialectGoogleGenAI, BaseURL: "https://provider.invalid", DefaultModel: "test", TrustZone: "external_cloud"}, ChatRequest{Model: "test", Messages: []Message{{Role: "user", Content: "test"}}})
			done <- e
		}()
		synctest.Wait()
		select {
		case <-tr.sent:
		default:
			t.Fatal("not dispatched")
		}
		if e := <-done; !errors.Is(e, context.DeadlineExceeded) || errors.Is(e, ErrPreSend) || time.Since(start) != time.Minute {
			t.Fatalf("unexpected post-connect result %v", e)
		}
	})
}
