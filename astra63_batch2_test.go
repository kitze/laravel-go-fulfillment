package fulfillment_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	fulfillment "github.com/kitze/laravel-go-fulfillment"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/web"
)

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDiscordFulfillFailureStates(t *testing.T) {
	t.Parallel()

	t.Run("linked user with provider outage returns retryable failure", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("discord down"))
		}))
		defer srv.Close()

		eng := fulfillment.NewEngine()
		eng.Discord = &fulfillment.DiscordClient{BotToken: "bot", APIBaseURL: srv.URL, HTTPClient: srv.Client()}
		res := eng.FulfillBenefit(context.Background(), fulfillment.GrantRecord{
			ID:             "g_d1",
			BenefitType:    fulfillment.BenefitTypeDiscord,
			BenefitConfig:  json.RawMessage(`{"type":"discord","serverId":"s1","inviteChannelId":"c1","roles":["r1"]}`),
			BuyerDiscordID: "u_linked",
		}, fulfillment.FulfillmentContext{})
		if res.Success || !res.Retryable {
			t.Fatalf("expected retryable failure on outage, got %+v", res)
		}
	})

	t.Run("linked user in server with failed role assignment returns retryable failure", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/members/") {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"user":{"id":"u_linked"}}`))
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		eng := fulfillment.NewEngine()
		eng.Discord = &fulfillment.DiscordClient{BotToken: "bot", APIBaseURL: srv.URL, HTTPClient: srv.Client()}
		res := eng.FulfillBenefit(context.Background(), fulfillment.GrantRecord{
			ID:             "g_d2",
			BenefitType:    fulfillment.BenefitTypeDiscord,
			BenefitConfig:  json.RawMessage(`{"type":"discord","serverId":"s1","roles":["r1"]}`),
			BuyerDiscordID: "u_linked",
		}, fulfillment.FulfillmentContext{})
		if res.Success || !res.Retryable {
			t.Fatalf("expected retryable failure when role assignment fails, got %+v", res)
		}
	})

	t.Run("linked user not in server and invite creation fails returns retryable failure", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		eng := fulfillment.NewEngine()
		eng.Discord = &fulfillment.DiscordClient{BotToken: "bot", APIBaseURL: srv.URL, HTTPClient: srv.Client()}
		res := eng.FulfillBenefit(context.Background(), fulfillment.GrantRecord{
			ID:             "g_d3",
			BenefitType:    fulfillment.BenefitTypeDiscord,
			BenefitConfig:  json.RawMessage(`{"type":"discord","serverId":"s1","inviteChannelId":"c1"}`),
			BuyerDiscordID: "u_linked",
		}, fulfillment.FulfillmentContext{})
		if res.Success || !res.Retryable {
			t.Fatalf("expected retryable failure when not in server and invite fails, got %+v", res)
		}
	})
}

func TestMemoryClaimStorePutOrderSerializesAndDeepClones(t *testing.T) {
	t.Parallel()

	store := fulfillment.NewMemoryClaimStore()
	origMeta := json.RawMessage(`{"k":"v1"}`)
	origLinked := &fulfillment.LinkedRepoContext{Type: "Repo", Owner: "orig-owner"}
	origErr := "initial-error"
	store.PutOrder(fulfillment.ClaimOrderSnapshot{
		OrderID:    "ord_lock",
		Status:     "completed",
		Metadata:   origMeta,
		LinkedRepo: origLinked,
	}, []fulfillment.GrantRecord{
		{ID: "g1", BenefitType: fulfillment.BenefitTypeRepo, Status: fulfillment.GrantStatusPending, LastError: &origErr},
	})

	// Mutating caller inputs must not affect stored state.
	origMeta[2] = 'X'
	origLinked.Owner = "mutated"
	origErr = "mutated-err"

	snapOrd, snapGrants, ok := store.Snapshot("ord_lock")
	if !ok {
		t.Fatal("order missing")
	}
	if string(snapOrd.Metadata) != `{"k":"v1"}` || snapOrd.LinkedRepo.Owner != "orig-owner" || *snapGrants[0].LastError != "initial-error" {
		t.Fatalf("ingress mutation leaked into store: ord=%+v grant=%+v", snapOrd, snapGrants[0])
	}
	// Mutating returned snapshot must not affect stored state.
	snapOrd.Metadata[2] = 'Y'
	snapOrd.LinkedRepo.Owner = "mutated2"
	*snapGrants[0].LastError = "mutated2"

	snapOrd2, snapGrants2, _ := store.Snapshot("ord_lock")
	if string(snapOrd2.Metadata) != `{"k":"v1"}` || snapOrd2.LinkedRepo.Owner != "orig-owner" || *snapGrants2[0].LastError != "initial-error" {
		t.Fatalf("egress snapshot mutation leaked into store: ord=%+v grant=%+v", snapOrd2, snapGrants2[0])
	}

	// PutOrder must serialize with active Phase 1 lock.
	tx1, err := store.BeginPhase1Lock(context.Background(), "ord_lock")
	if err != nil {
		t.Fatalf("BeginPhase1Lock: %v", err)
	}
	putDone := make(chan struct{})
	go func() {
		store.PutOrder(fulfillment.ClaimOrderSnapshot{
			OrderID:  "ord_lock",
			Status:   "refunded",
			Metadata: json.RawMessage(`{"replaced":true}`),
		}, nil)
		close(putDone)
	}()

	select {
	case <-putDone:
		t.Fatal("PutOrder completed while Phase 1 transaction held the lock")
	case <-time.After(30 * time.Millisecond):
	}

	if err := tx1.Commit(context.Background()); err != nil {
		t.Fatalf("tx1 commit: %v", err)
	}
	select {
	case <-putDone:
	case <-time.After(time.Second):
		t.Fatal("PutOrder did not finish after tx1 commit")
	}
}

func TestMemoryClaimStoreContextCancellationAndErrGrantNotFound(t *testing.T) {
	t.Parallel()

	store := fulfillment.NewMemoryClaimStore()
	store.PutOrder(fulfillment.ClaimOrderSnapshot{OrderID: "ord_ctx", Status: "completed"}, []fulfillment.GrantRecord{
		{ID: "g_known", BenefitType: fulfillment.BenefitTypeText, Status: fulfillment.GrantStatusPending},
	})

	tx1, err := store.BeginPhase1Lock(context.Background(), "ord_ctx")
	if err != nil {
		t.Fatalf("BeginPhase1Lock: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	if _, err := store.BeginPhase2Lock(ctx, "ord_ctx"); !errors.Is(err, context.DeadlineExceeded) {
		_ = tx1.Rollback(context.Background())
		t.Fatalf("expected context.DeadlineExceeded waiting for lock, got %v", err)
	}
	_ = tx1.Commit(context.Background())

	tx2, err := store.BeginPhase2Lock(context.Background(), "ord_ctx")
	if err != nil {
		t.Fatalf("BeginPhase2Lock: %v", err)
	}
	defer func() { _ = tx2.Rollback(context.Background()) }()
	if err := tx2.UpdateGrantFulfilled(context.Background(), "g_missing", json.RawMessage(`{}`)); !errors.Is(err, fulfillment.ErrGrantNotFound) {
		t.Fatalf("UpdateGrantFulfilled missing grant = %v, want ErrGrantNotFound", err)
	}
	if err := tx2.UpdateGrantFailed(context.Background(), "g_missing", fulfillment.GrantStatusFailed, "err", nil); !errors.Is(err, fulfillment.ErrGrantNotFound) {
		t.Fatalf("UpdateGrantFailed missing grant = %v, want ErrGrantNotFound", err)
	}
}

type failingListReposStore struct {
	*fulfillment.MemoryClaimStore
	listErr      error
	getMetaErr   error
	phase2Rolled atomic.Bool
}

type failingListReposTx2 struct {
	fulfillment.ClaimPhase2Tx
	listErr error
	rolled  *atomic.Bool
}

func (t *failingListReposTx2) ListFulfilledRepoGrants(ctx context.Context) ([]fulfillment.GrantRecord, error) {
	if t.listErr != nil {
		return nil, t.listErr
	}
	return t.ClaimPhase2Tx.ListFulfilledRepoGrants(ctx)
}

func (t *failingListReposTx2) Rollback(ctx context.Context) error {
	t.rolled.Store(true)
	return t.ClaimPhase2Tx.Rollback(ctx)
}

func (s *failingListReposStore) GetOrderMetadata(ctx context.Context, orderID string) (json.RawMessage, error) {
	if s.getMetaErr != nil {
		return nil, s.getMetaErr
	}
	return s.MemoryClaimStore.GetOrderMetadata(ctx, orderID)
}

func (s *failingListReposStore) BeginPhase2Lock(ctx context.Context, orderID string) (fulfillment.ClaimPhase2Tx, error) {
	tx, err := s.MemoryClaimStore.BeginPhase2Lock(ctx, orderID)
	if err != nil {
		return nil, err
	}
	return &failingListReposTx2{ClaimPhase2Tx: tx, listErr: s.listErr, rolled: &s.phase2Rolled}, nil
}

func TestPhase2ListFulfilledErrorAndStorageOutageHTTP500(t *testing.T) {
	t.Parallel()

	base := fulfillment.NewMemoryClaimStore()
	base.PutOrder(fulfillment.ClaimOrderSnapshot{OrderID: "ord_err", Status: "completed"}, nil)

	st := &failingListReposStore{MemoryClaimStore: base, listErr: errors.New("db timeout")}
	h := &fulfillment.ClaimHandler{
		Engine: fulfillment.NewEngine(),
		Store:  st,
		Identity: staticIdentityResolver{
			ident: &fulfillment.BuyerIdentity{UserID: "u1", GithubUsername: "alice"},
		},
		Config: fulfillment.ClaimConfig{Secret: "test-secret"},
	}

	out := h.ExecuteClaim(context.Background(), fulfillment.ClaimRequest{
		OrderID:        "ord_err",
		UserID:         "u1",
		GithubUsername: "alice",
	})
	if out.Status != http.StatusInternalServerError || !st.phase2Rolled.Load() {
		t.Fatalf("expected 500 and rollback on ListFulfilledRepoGrants error, got %+v rolled=%v", out, st.phase2Rolled.Load())
	}

	st.listErr = nil
	st.getMetaErr = errors.New("connection refused")
	req := httptest.NewRequest(http.MethodPost, "/api/purchases/ord_err/claim", bytes.NewReader([]byte(`{}`)))
	rec := httptest.NewRecorder()
	h.ClaimHTTPHandler(func(*http.Request) string { return "ord_err" }).ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("storage outage on GetOrderMetadata should return 500, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestReclaimDoesNotFabricateAgreementAcceptedAtAndIgnoresRevokedRepoGrant(t *testing.T) {
	t.Parallel()

	store := fulfillment.NewMemoryClaimStore()
	store.PutOrder(fulfillment.ClaimOrderSnapshot{
		OrderID:       "ord_legacy",
		Status:        "completed",
		AgreementText: "New terms v2",
		Metadata:      json.RawMessage(`{"purchaseClaim":{"userId":"u1","githubUsername":"alice"}}`),
	}, []fulfillment.GrantRecord{
		{ID: "g_ok", BenefitType: fulfillment.BenefitTypeRepo, Status: fulfillment.GrantStatusFulfilled},
		{ID: "g_rev", BenefitType: fulfillment.BenefitTypeRepo, Status: fulfillment.GrantStatusRevoked},
	})

	h := &fulfillment.ClaimHandler{
		Engine: fulfillment.NewEngine(),
		Store:  store,
		Config: fulfillment.ClaimConfig{Secret: "sec"},
	}
	out := h.ExecuteClaim(context.Background(), fulfillment.ClaimRequest{
		OrderID:           "ord_legacy",
		UserID:            "u1",
		GithubUsername:    "alice",
		AcceptedAgreement: false,
	})
	if out.Status != http.StatusOK {
		t.Fatalf("expected 200 (revoked repo grant must not cause 502), got %+v", out)
	}
	snap, _, _ := store.Snapshot("ord_legacy")
	claim := fulfillment.ReadPurchaseClaim(snap.Metadata)
	if claim == nil || claim.AgreementAcceptedAt != nil {
		t.Fatalf("reclaim without AcceptedAgreement fabricated AgreementAcceptedAt: %+v", claim)
	}

	// Re-claim WITH explicit AcceptedAgreement=true records timestamp.
	out2 := h.ExecuteClaim(context.Background(), fulfillment.ClaimRequest{
		OrderID:           "ord_legacy",
		UserID:            "u1",
		GithubUsername:    "alice",
		AcceptedAgreement: true,
	})
	if out2.Status != http.StatusOK {
		t.Fatalf("expected 200 on accepted reclaim, got %+v", out2)
	}
	snap2, _, _ := store.Snapshot("ord_legacy")
	claim2 := fulfillment.ReadPurchaseClaim(snap2.Metadata)
	if claim2 == nil || claim2.AgreementAcceptedAt == nil || *claim2.AgreementAcceptedAt == "" {
		t.Fatalf("expected AgreementAcceptedAt to be recorded when explicitly accepted, got %+v", claim2)
	}
}

func TestGitHubPreflightTransientRetryableAndInvitationPagination(t *testing.T) {
	t.Parallel()

	// 1. Temporary 503 during preflight marks repo fulfillment retryable=true
	srv503 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"message":"service unavailable"}`))
	}))
	defer srv503.Close()

	eng := fulfillment.NewEngine()
	eng.GitHub = &fulfillment.GitHubClient{APIBaseURL: srv503.URL, HTTPClient: srv503.Client()}
	res := eng.FulfillBenefit(context.Background(), fulfillment.GrantRecord{
		ID:                  "g_repo",
		BenefitType:         fulfillment.BenefitTypeRepo,
		BenefitConfig:       json.RawMessage(`{"type":"repo","repos":[{"owner":"acme","repo":"app"}]}`),
		BuyerGithubUsername: "alice",
	}, fulfillment.FulfillmentContext{GitHubAccessToken: "tok"})
	if res.Success || !res.Retryable {
		t.Fatalf("expected transient GitHub 503 preflight to be Retryable=true, got %+v", res)
	}

	// 2. CredentialProvider error is retryable when no other candidate succeeds
	eng2 := fulfillment.NewEngine()
	eng2.Credentials = fulfillment.CredentialProviderFunc(func(ctx context.Context, sellerUserID string) ([]fulfillment.CredentialCandidate, error) {
		return nil, errors.New("credential db down")
	})
	res2 := eng2.FulfillBenefit(context.Background(), fulfillment.GrantRecord{
		ID:                  "g_repo2",
		BenefitType:         fulfillment.BenefitTypeRepo,
		BenefitConfig:       json.RawMessage(`{"type":"repo","repos":[{"owner":"acme","repo":"app"}]}`),
		BuyerGithubUsername: "alice",
	}, fulfillment.FulfillmentContext{SellerUserID: "seller_1"})
	if res2.Success || !res2.Retryable {
		t.Fatalf("expected credential provider error to be Retryable=true, got %+v", res2)
	}

	// 3. RemoveRepoCollaborator paginates across pages and fails on 500/bad JSON
	var mu sync.Mutex
	var deleted []string
	var mode atomic.Int32 // 0=paginate, 1=500, 2=badjson
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/collaborators/") {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/invitations") {
			switch mode.Load() {
			case 1:
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"message":"boom"}`))
				return
			case 2:
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`not-json`))
				return
			}
			page := r.URL.Query().Get("page")
			if page == "1" {
				w.Header().Set("Link", `<https://api.github.com/repos/acme/app/invitations?per_page=100&page=2>; rel="next"`)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`[{"id":101,"invitee":{"login":"other"}}]`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`[{"id":202,"invitee":{"login":"Alice"}}]`))
			return
		}
		if r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/invitations/") {
			mu.Lock()
			deleted = append(deleted, r.URL.Path)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ghSrv.Close()

	gh := &fulfillment.GitHubClient{APIBaseURL: ghSrv.URL, HTTPClient: ghSrv.Client()}
	if err := gh.RemoveRepoCollaborator(context.Background(), "tok", "acme", "app", "alice"); err != nil {
		t.Fatalf("paginated RemoveRepoCollaborator failed: %v", err)
	}
	mu.Lock()
	gotDeleted := append([]string(nil), deleted...)
	mu.Unlock()
	if len(gotDeleted) != 1 || !strings.HasSuffix(gotDeleted[0], "/invitations/202") {
		t.Fatalf("expected page-2 invitation 202 deleted, got %v", gotDeleted)
	}

	mode.Store(1)
	if err := gh.RemoveRepoCollaborator(context.Background(), "tok", "acme", "app", "alice"); err == nil {
		t.Fatal("expected error when invitation listing returns 500")
	}
	mode.Store(2)
	if err := gh.RemoveRepoCollaborator(context.Background(), "tok", "acme", "app", "alice"); err == nil {
		t.Fatal("expected error when invitation listing returns malformed JSON")
	}
}

type failingReadBody struct {
	data []byte
	done bool
}

func (b *failingReadBody) Read(p []byte) (int, error) {
	if !b.done {
		b.done = true
		n := copy(p, b.data)
		return n, nil
	}
	return 0, io.ErrUnexpectedEOF
}
func (b *failingReadBody) Close() error { return nil }

func TestLicenseWebhookEdgeCasesPoolIdempotencyAndDefaultCharset(t *testing.T) {
	t.Parallel()

	// 1. Webhook status classification (400, 408, 429, 500)
	for _, tc := range []struct {
		code      int
		retryable bool
	}{
		{http.StatusBadRequest, false},
		{http.StatusRequestTimeout, true},
		{http.StatusTooManyRequests, true},
		{http.StatusInternalServerError, true},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.code)
		}))
		eng := fulfillment.NewEngine()
		eng.HTTPClient = srv.Client()
		res := eng.FulfillBenefit(context.Background(), fulfillment.GrantRecord{
			ID:            "g_wh",
			BenefitID:     "b_wh",
			OrderID:       fmt.Sprintf("ord_%d", tc.code),
			BenefitType:   fulfillment.BenefitTypeLicenseKey,
			BenefitConfig: json.RawMessage(fmt.Sprintf(`{"type":"license_key","keySource":"webhook","webhook":{"url":%q}}`, srv.URL)),
		}, fulfillment.FulfillmentContext{})
		srv.Close()
		if res.Success || res.Retryable != tc.retryable {
			t.Fatalf("HTTP %d: got retryable=%v want %v (res=%+v)", tc.code, res.Retryable, tc.retryable, res)
		}
	}

	// 2. Large integer key > 2^53 preserved losslessly; fractional float rejected
	srvNum := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/big":
			_, _ = w.Write([]byte(`{"key":9007199254740993}`))
		case "/frac":
			_, _ = w.Write([]byte(`{"key":123.45}`))
		}
	}))
	defer srvNum.Close()

	eng := fulfillment.NewEngine()
	eng.HTTPClient = srvNum.Client()
	resBig := eng.FulfillBenefit(context.Background(), fulfillment.GrantRecord{
		ID:            "g_big",
		BenefitID:     "b_num",
		OrderID:       "ord_big",
		BenefitType:   fulfillment.BenefitTypeLicenseKey,
		BenefitConfig: json.RawMessage(fmt.Sprintf(`{"type":"license_key","keySource":"webhook","webhook":{"url":%q}}`, srvNum.URL+"/big")),
	}, fulfillment.FulfillmentContext{})
	if !resBig.Success || resBig.Data.(fulfillment.LicenseKeyFulfillmentData).Key != "9007199254740993" {
		t.Fatalf("large integer webhook key corrupted: %+v", resBig)
	}
	resFrac := eng.FulfillBenefit(context.Background(), fulfillment.GrantRecord{
		ID:            "g_frac",
		BenefitID:     "b_num",
		OrderID:       "ord_frac",
		BenefitType:   fulfillment.BenefitTypeLicenseKey,
		BenefitConfig: json.RawMessage(fmt.Sprintf(`{"type":"license_key","keySource":"webhook","webhook":{"url":%q}}`, srvNum.URL+"/frac")),
	}, fulfillment.FulfillmentContext{})
	if resFrac.Success {
		t.Fatalf("fractional numeric webhook key should be rejected, got %+v", resFrac)
	}

	// 3. Body read error returns retryable=true
	engReadErr := fulfillment.NewEngine()
	engReadErr.HTTPClient = &http.Client{
		Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       &failingReadBody{data: []byte(`{"key":"partial`)},
				Header:     make(http.Header),
			}, nil
		}),
	}
	resEOF := engReadErr.FulfillBenefit(context.Background(), fulfillment.GrantRecord{
		ID:            "g_eof",
		BenefitID:     "b_eof",
		OrderID:       "ord_eof",
		BenefitType:   fulfillment.BenefitTypeLicenseKey,
		BenefitConfig: json.RawMessage(`{"type":"license_key","keySource":"webhook","webhook":{"url":"https://wh.example.com"}}`),
	}, fulfillment.FulfillmentContext{})
	if resEOF.Success || !resEOF.Retryable {
		t.Fatalf("expected retryable failure on truncated webhook body read, got %+v", resEOF)
	}

	// 4. Pool ClaimAvailableKey idempotent for same (benefitID, orderID)
	store := fulfillment.NewMemoryLicenseKeyStore()
	_, _ = store.AddPoolKeys(context.Background(), "b_pool", []string{"POOL-1", "POOL-2"}, 1)
	k1, err := store.ClaimAvailableKey(context.Background(), "b_pool", "ord_same", 1, nil)
	if err != nil {
		t.Fatalf("first claim: %v", err)
	}
	k2, err := store.ClaimAvailableKey(context.Background(), "b_pool", "ord_same", 1, nil)
	if err != nil {
		t.Fatalf("second claim: %v", err)
	}
	if k1.ID != k2.ID || k1.Key != k2.Key {
		t.Fatalf("expected idempotent pool key for same order, got %q vs %q", k1.Key, k2.Key)
	}

	// 5. Generated key with omitted charset succeeds using default charset
	resGen := eng.FulfillBenefit(context.Background(), fulfillment.GrantRecord{
		ID:            "g_gen",
		BenefitID:     "b_gen",
		OrderID:       "ord_gen",
		BenefitType:   fulfillment.BenefitTypeLicenseKey,
		BenefitConfig: json.RawMessage(`{"type":"license_key","keySource":"generated","generation":{"pattern":"XXXX-XXXX","prefix":"PRO-"}}`),
	}, fulfillment.FulfillmentContext{})
	if !resGen.Success {
		t.Fatalf("generated license with default charset failed: %+v", resGen)
	}
}

func TestPackageClaimRouteValidationAndWebHandlerMethodParity(t *testing.T) {
	t.Parallel()

	baseEnv := config.NewEnv(map[string]string{
		"APP_ENV":        "testing",
		"APP_KEY":        "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"SESSION_DRIVER": "memory",
		"CACHE_STORE":    "memory",
	})

	// MountClaimRoutes without ClaimStore/ClaimIdentity must fail Register.
	if _, err := laravel.New(laravel.Options{
		Env:    baseEnv,
		Config: config.FromEnv(baseEnv),
		Packages: []laravel.Package{
			fulfillment.New(func(c *fulfillment.Config) {
				c.MountClaimRoutes = true
			}),
		},
	}); err == nil {
		t.Fatal("expected error when MountClaimRoutes=true without ClaimStore/ClaimIdentity")
	}

	if _, err := laravel.New(laravel.Options{
		Env:    baseEnv,
		Config: config.FromEnv(baseEnv),
		Packages: []laravel.Package{
			fulfillment.New(func(c *fulfillment.Config) {
				c.MountClaimRoutes = true
				c.ClaimStore = fulfillment.NewMemoryClaimStore()
			}),
		},
	}); err == nil {
		t.Fatal("expected error when MountClaimRoutes=true without ClaimIdentity")
	}

	// Web handler parity for unsupported methods (PUT/DELETE -> 405).
	eng := fulfillment.NewEngine()
	webH := fulfillment.NewLicenseValidateWebHandler(eng)
	for _, method := range []string{http.MethodPut, http.MethodDelete} {
		req := httptest.NewRequest(method, "/api/licenses/validate", nil)
		resp := webH(&web.Request{Request: req})
		if resp.Status != http.StatusMethodNotAllowed {
			t.Fatalf("web handler %s status = %d, want 405", method, resp.Status)
		}
	}
}
