package gateway

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yetone/magpie/internal/provider"
)

// Fixture shaped after Vercel AI Gateway docs for HTTP 403 no_providers_available.
// Not yet calibrated against a captured live Token Pass exhaustion response.
const vercelNoProvidersBody = `{"error":{"message":"No providers available for this request (Token Pass credits exhausted)","type":"no_providers_available","param":{"statusCode":403,"name":"RestrictedModelsError"}}}`

func jsonResponse(status int, header http.Header, body string) *http.Response {
	h := http.Header{"Content-Type": {"application/json"}}
	for k, vs := range header {
		h[k] = vs
	}
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     h,
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestVercelTokenPass403Cooldown(t *testing.T) {
	fresh(t)
	s := New()
	vercel := candidate{
		p:     provider.Provider{ID: "vercel-tp", Name: "Vercel Token Pass", Chat: "https://ai-gateway.vercel.sh/v1", Key: "k1"},
		model: "moonshotai/kimi-k2",
		rest:  "vercel-tp#k1",
	}
	vercelPort := candidate{
		p:     provider.Provider{ID: "vercel-port", Name: "Vercel Port", Chat: "https://AI-GATEWAY.VERCEL.SH:443/v1", Key: "k1"},
		model: "moonshotai/kimi-k2",
		rest:  "vercel-port#k1",
	}
	near := func(d, want time.Duration) bool { return d > want-time.Minute && d <= want+time.Minute }

	for name, c := range map[string]candidate{"default": vercel, "upper+port": vercelPort} {
		fresh(t)
		// Includes "credits" in message: must still be classified as failQuota
		// (6h fixed), not failCredit (30m guessed).
		if got := failureOf(c, http.StatusForbidden, []byte(vercelNoProvidersBody)); got != failQuota {
			t.Fatalf("%s: failureOf = %q, want %q", name, got, failQuota)
		}
		if plainForbidden(c, http.StatusForbidden, []byte(vercelNoProvidersBody)) {
			t.Fatalf("%s: Vercel no_providers_available must not be treated as plain 403", name)
		}
		now := time.Now()
		r := s.restAfter(c, http.StatusForbidden, http.Header{"Retry-After": {"60"}}, []byte(vercelNoProvidersBody))
		if r.Why != failQuota || r.By != "quota" {
			t.Fatalf("%s: rest = %+v", name, r)
		}
		if d := r.Until.Sub(now); !near(d, vercelTokenPassRest) {
			t.Fatalf("%s: rests %v, want %v", name, d, vercelTokenPassRest)
		}
		// Must hold for the full 6h from the very first 403 (not guessed/askAt=now).
		if r.first || !r.asksAt(now).Equal(r.Until) {
			t.Fatalf("%s: rest downgraded to guessed: %+v", name, r)
		}
	}

	// Non-matching cases keep existing behavior.
	other := candidate{
		p:     provider.Provider{ID: "other", Name: "Other", Chat: "https://api.example.com/v1", Key: "k1"},
		model: "m",
		rest:  "other#k1",
	}
	for _, tc := range []struct {
		name   string
		c      candidate
		status int
		body   string
	}{
		{"vercel ordinary 403", vercel, http.StatusForbidden, `{"error":{"type":"authentication_error","message":"Invalid API key"}}`},
		{"vercel plain 403", vercel, http.StatusForbidden, `{"error":{"message":"Forbidden"}}`},
		{"vercel other error type 403", vercel, http.StatusForbidden, `{"error":{"type":"restricted_models","message":"Forbidden"}}`},
		{"vercel invalid json 403", vercel, http.StatusForbidden, `forbidden`},
		{"vercel 401 no_providers_available", vercel, http.StatusUnauthorized, `{"error":{"type":"no_providers_available","message":"No providers available"}}`},
		{"other host 403 no_providers_available", other, http.StatusForbidden, `{"error":{"type":"no_providers_available","message":"No providers available"}}`},
	} {
		fresh(t)
		if !plainForbidden(tc.c, tc.status, []byte(tc.body)) && tc.status == http.StatusForbidden {
			t.Fatalf("%s: plainForbidden = false, want true", tc.name)
		}
		if got := failureOf(tc.c, tc.status, []byte(tc.body)); got != failOther {
			t.Fatalf("%s: failureOf = %q, want %q", tc.name, got, failOther)
		}
		r := s.restAfter(tc.c, tc.status, http.Header{}, []byte(tc.body))
		if d := time.Until(r.Until); d > longestRetry {
			t.Fatalf("%s: rests %v, want <= %v", tc.name, d, longestRetry)
		}
	}
}

func TestVercelTokenPassGroupFailoverAndNoUnforbid(t *testing.T) {
	for _, tc := range []struct {
		name      string
		errBody   string
		wantRest  bool
		wantMin   time.Duration
		wantTries []string
	}{
		{
			name:      "no_providers_available fails over and keeps both keys cooled 6h",
			errBody:   vercelNoProvidersBody,
			wantRest:  true,
			wantMin:   vercelTokenPassRest - time.Minute,
			wantTries: []string{"vercel:k1", "vercel:k2", "backup:bk"},
		},
		{
			name:      "ordinary 403 still fails over and lets forbiddenAlike clear rests",
			errBody:   `{"error":{"message":"Forbidden"}}`,
			wantRest:  false,
			wantTries: []string{"vercel:k1", "vercel:k2", "backup:bk"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fresh(t)
			if err := provider.Save(provider.Provider{
				ID:      "vercel-tp",
				Name:    "Vercel Token Pass",
				Chat:    "https://ai-gateway.vercel.sh/v1",
				Key:     "k1",
				Keys:    []provider.KeyAccount{{Key: "k2"}},
				Models:  []string{"m1"},
				Routing: provider.Ordered,
			}); err != nil {
				t.Fatal(err)
			}
			if err := provider.Save(provider.Provider{
				ID:     "backup",
				Name:   "Backup",
				Chat:   "https://backup.example.test/v1",
				Key:    "bk",
				Models: []string{"m1"},
			}); err != nil {
				t.Fatal(err)
			}
			if err := provider.SaveGroup(provider.Group{
				ID:      "tp-grp",
				Name:    "TP Group",
				Members: []string{"vercel-tp/m1", "backup/m1"},
				Routing: provider.Ordered,
			}); err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			var calls []string
			s := New()
			s.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
				mu.Lock()
				switch r.URL.Host {
				case "ai-gateway.vercel.sh":
					calls = append(calls, "vercel:"+tok)
					mu.Unlock()
					return jsonResponse(http.StatusForbidden, nil, tc.errBody), nil
				case "backup.example.test":
					calls = append(calls, "backup:"+tok)
					mu.Unlock()
					return jsonResponse(http.StatusOK, nil, `{"id":"c1","object":"chat.completion","model":"m1","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`), nil
				default:
					mu.Unlock()
					t.Fatalf("unexpected host %q", r.URL.Host)
					return nil, nil
				}
			})

			send := func() *httptest.ResponseRecorder {
				req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"group/tp-grp","messages":[{"role":"user","content":"hi"}]}`))
				req.Header.Set("Content-Type", "application/json")
				w := httptest.NewRecorder()
				s.Handler().ServeHTTP(w, req)
				return w
			}

			w := send()
			if w.Code != http.StatusOK {
				t.Fatalf("first request status %d: %s", w.Code, w.Body.String())
			}
			if got := w.Header().Get(vercelNoProvidersHeader); got != "" {
				t.Fatalf("internal header %s leaked to client: %q", vercelNoProvidersHeader, got)
			}
			mu.Lock()
			got := strings.Join(calls, ",")
			calls = nil
			mu.Unlock()
			if got != strings.Join(tc.wantTries, ",") {
				t.Fatalf("first request tried %q, want %q", got, strings.Join(tc.wantTries, ","))
			}

			for _, key := range []string{"k1", "k2"} {
				r, ok := restOf("vercel-tp#" + provider.KeyID(key))
				if ok != tc.wantRest {
					t.Fatalf("key %s resting=%v (rest=%+v), want %v", key, ok, r, tc.wantRest)
				}
				if tc.wantRest {
					if d := time.Until(r.Until); d < tc.wantMin || d > vercelTokenPassRest+time.Minute {
						t.Fatalf("key %s rest duration %v, want ~%v", key, d, vercelTokenPassRest)
					}
				}
			}

			// Second request skips cooled Vercel keys and goes straight to backup.
			w2 := send()
			if w2.Code != http.StatusOK {
				t.Fatalf("second request status %d: %s", w2.Code, w2.Body.String())
			}
			mu.Lock()
			got2 := strings.Join(calls, ",")
			mu.Unlock()
			if tc.wantRest && got2 != "backup:bk" {
				t.Fatalf("second request tried %q, want backup:bk (Vercel keys should be cooling)", got2)
			}
		})
	}
}

func TestVercel429RetryAfterCap(t *testing.T) {
	fresh(t)
	s := New()
	vercel := candidate{
		p:     provider.Provider{ID: "vercel-tp", Name: "Vercel Token Pass", Chat: "https://ai-gateway.vercel.sh/v1", Key: "k1"},
		model: "moonshotai/kimi-k2",
		rest:  "vercel-tp#k1",
	}
	other := candidate{
		p:     provider.Provider{ID: "other", Name: "Other", Chat: "https://api.example.com/v1", Key: "k1"},
		model: "m",
		rest:  "other#k1",
	}
	near := func(d, want time.Duration) bool { return d > want-time.Minute && d <= want+time.Minute }

	cases := []struct {
		name       string
		c          candidate
		retryAfter string
		body       string
		want       time.Duration
		wantWhy    string
	}{
		{"vercel rate 5h", vercel, "18000", `{"error":{"type":"rate_limit_exceeded","message":"Too many requests"}}`, 5 * time.Hour, failRate},
		{"vercel rate 7h capped to 5h", vercel, "25200", `{"error":{"type":"rate_limit_exceeded","message":"Too many requests"}}`, 5 * time.Hour, failRate},
		{"vercel rate 5m", vercel, "300", `{"error":{"type":"rate_limit_exceeded","message":"Too many requests"}}`, 5 * time.Minute, failRate},
		{"vercel quota 5h", vercel, "18000", `{"error":{"message":"You have reached your 5-hour usage limit"}}`, 5 * time.Hour, failQuota},
		{"vercel quota 7h capped to 5h", vercel, "25200", `{"error":{"message":"You have reached your 5-hour usage limit"}}`, 5 * time.Hour, failQuota},
		{"other rate 5h capped to 1h", other, "18000", `{"error":{"type":"rate_limit_exceeded","message":"Too many requests"}}`, longestWait, failRate},
		{"other quota 5h capped to 1h", other, "18000", `{"error":{"message":"You have reached your 5-hour usage limit"}}`, longestWait, failQuota},
	}
	for _, tc := range cases {
		fresh(t)
		now := time.Now()
		r := s.restAfter(tc.c, http.StatusTooManyRequests, http.Header{"Retry-After": {tc.retryAfter}}, []byte(tc.body))
		if r.Why != tc.wantWhy || r.By != "retry-after" {
			t.Fatalf("%s: got %+v, want why=%s by=retry-after", tc.name, r, tc.wantWhy)
		}
		if d := r.Until.Sub(now); !near(d, tc.want) {
			t.Fatalf("%s: rests %v, want %v", tc.name, d, tc.want)
		}
	}
}
