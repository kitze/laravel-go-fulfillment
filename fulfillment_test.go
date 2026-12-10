package fulfillment_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"

	"github.com/kitze/laravel-go-fulfillment"
)

type staticEntitlements struct {
	otherGrants   []fulfillment.RepoFulfillmentData
	directTargets []fulfillment.NormalizedGitHubTarget
}

func (s staticEntitlements) ActiveRepoGrantsForUsername(_ context.Context, _, _, _ string) ([]fulfillment.RepoFulfillmentData, error) {
	return s.otherGrants, nil
}

func (s staticEntitlements) ActiveDirectTargetsForUsername(_ context.Context, _ string) ([]fulfillment.NormalizedGitHubTarget, error) {
	return s.directTargets, nil
}

type staticIdentityResolver struct {
	ident *fulfillment.BuyerIdentity
}

func (s staticIdentityResolver) ResolveBuyerIdentity(_ context.Context, _ *http.Request) (*fulfillment.BuyerIdentity, error) {
	return s.ident, nil
}

func TestGitHubPreflightRepoOrgInvitesAndSharedSeatProtection(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var calls []string

	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path+" ["+tok+"]")
		mu.Unlock()

		// Token "oauth_no_org" has repo admin, but lacks admin:org scope for orgs!
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/kitze/pro-repo":
			w.Header().Set("X-OAuth-Scopes", "repo")
			_ = json.NewEncoder(w).Encode(map[string]any{"permissions": map[string]bool{"admin": true}})
		case r.Method == http.MethodGet && r.URL.Path == "/user/memberships/orgs/kitze-org":
			if tok == "oauth_no_org" {
				w.Header().Set("X-OAuth-Scopes", "repo")
				_ = json.NewEncoder(w).Encode(map[string]any{"role": "admin", "state": "active"})
				return
			}
			w.Header().Set("X-OAuth-Scopes", "repo, admin:org")
			_ = json.NewEncoder(w).Encode(map[string]any{"role": "admin", "state": "active"})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/kitze/pro-repo/collaborators/buyerdev":
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPut && r.URL.Path == "/repos/kitze/pro-repo/collaborators/buyerdev":
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && r.URL.Path == "/repos/kitze/existing-repo":
			w.Header().Set("X-OAuth-Scopes", "repo, admin:org")
			_ = json.NewEncoder(w).Encode(map[string]any{"permissions": map[string]bool{"admin": true}})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/kitze/existing-repo/collaborators/buyerdev":
			w.WriteHeader(http.StatusNoContent) // buyer ALREADY had access before buying!
		case r.Method == http.MethodGet && r.URL.Path == "/orgs/kitze-org/members/buyerdev":
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodGet && r.URL.Path == "/users/buyerdev":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 98765})
		case r.Method == http.MethodPost && r.URL.Path == "/orgs/kitze-org/invitations":
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/orgs/kitze-org/memberships/"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/orgs/kitze-org/invitations":
			_ = json.NewEncoder(w).Encode([]any{})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/repos/"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/invitations"):
			_ = json.NewEncoder(w).Encode([]any{})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ghSrv.Close()

	eng := fulfillment.NewEngine()
	eng.GitHub = &fulfillment.GitHubClient{APIBaseURL: ghSrv.URL, HTTPClient: ghSrv.Client()}
	eng.FulfillmentToken = "pat_with_org_admin"
	eng.AllowedServerTokenOwners = []string{"kitze", "kitze-org"}
	eng.Credentials = fulfillment.CredentialProviderFunc(func(_ context.Context, _ string) ([]fulfillment.CredentialCandidate, error) {
		return []fulfillment.CredentialCandidate{
			{Source: "seller-oauth", Token: "oauth_no_org"},
		}, nil
	})
	// Shared-seat entitlement: buyerdev ALSO holds kitze/pro-repo via another active purchase!
	eng.Entitlements = staticEntitlements{
		otherGrants: []fulfillment.RepoFulfillmentData{
			{
				Type:           "repo",
				GithubUsername: "buyerdev",
				Invites: []fulfillment.RepoInviteRecord{
					{Owner: "kitze", Repo: "pro-repo", Status: "accepted"},
				},
			},
		},
	}

	benefitCfg := json.RawMessage(`{
		"type":"repo",
		"repos":[
			{"owner":"kitze","repo":"pro-repo","permission":"pull"},
			{"owner":"kitze","repo":"existing-repo","permission":"pull"},
			{"owner":"kitze-org","repo":"*","role":"direct_member"}
		],
		"requireUsername":true
	}`)

	if val := fulfillment.ValidateRepoBenefitConfig(benefitCfg); !val.Valid {
		t.Fatalf("expected valid repo config, got errors=%v", val.Errors)
	}

	grant := fulfillment.GrantRecord{
		ID:                  "g_1",
		OrderID:             "ord_1",
		BenefitType:         fulfillment.BenefitTypeRepo,
		BenefitConfig:       benefitCfg,
		BuyerGithubUsername: "buyerdev",
	}

	// 1. Fulfill: oauth_no_org fails org preflight -> automatically falls back to pat_with_org_admin!
	res := eng.FulfillBenefit(context.Background(), grant, fulfillment.FulfillmentContext{SellerUserID: "seller_1"})
	if !res.Success {
		t.Fatalf("FulfillBenefit failed: %+v", res)
	}
	fulData, ok := res.Data.(fulfillment.RepoFulfillmentData)
	if !ok || len(fulData.Invites) != 3 {
		t.Fatalf("unexpected fulfillment data: %+v", res.Data)
	}
	if !fulData.Invites[1].AlreadyHadAccess {
		t.Fatal("expected existing-repo invite to be marked AlreadyHadAccess=true")
	}
	if !fulfillment.IsOrgInvite(fulData.Invites[2]) {
		t.Fatal("expected 3rd invite to be recognized as Organization wildcard '*'")
	}

	encodedFul, _ := json.Marshal(fulData)
	grant.FulfillmentData = encodedFul

	// 2. Revoke:
	//    - kitze/pro-repo MUST NOT be removed (shared-seat protection via ReposHeldElsewhere!)
	//    - kitze/existing-repo MUST NOT be removed (AlreadyHadAccess=true!)
	//    - kitze-org (*) MUST be removed!
	okRev, errMsg := eng.RevokeBenefit(context.Background(), grant, fulfillment.FulfillmentContext{SellerUserID: "seller_1"})
	if !okRev {
		t.Fatalf("RevokeBenefit failed: %s", errMsg)
	}

	var removedOrg, removedPro, removedExisting bool
	mu.Lock()
	for _, c := range calls {
		if strings.HasPrefix(c, "DELETE /orgs/kitze-org/memberships/buyerdev") {
			removedOrg = true
		}
		if strings.HasPrefix(c, "DELETE /repos/kitze/pro-repo/collaborators/buyerdev") {
			removedPro = true
		}
		if strings.HasPrefix(c, "DELETE /repos/kitze/existing-repo/collaborators/buyerdev") {
			removedExisting = true
		}
	}
	mu.Unlock()

	if !removedOrg {
		t.Fatalf("expected kitze-org membership removed; calls=%v", calls)
	}
	if removedPro {
		t.Fatal("shared-seat protection failed: kitze/pro-repo was revoked despite active seat elsewhere")
	}
	if removedExisting {
		t.Fatal("AlreadyHadAccess protection failed: kitze/existing-repo was revoked despite predating purchase")
	}
}

func TestDiscordFulfillAndRevoke(t *testing.T) {
	t.Parallel()

	var rolesAdded, rolesRemoved, dmsSent, invitesCreated, kicks int
	discSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bot disc_bot_tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/guilds/srv_1/members/u_99":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"user":{"id":"u_99"}}`))
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/roles/"):
			rolesAdded++
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/roles/"):
			rolesRemoved++
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/users/@me/channels":
			_ = json.NewEncoder(w).Encode(map[string]string{"id": "dm_ch_1"})
		case r.Method == http.MethodPost && r.URL.Path == "/channels/dm_ch_1/messages":
			dmsSent++
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && r.URL.Path == "/channels/ch_invite/invites":
			invitesCreated++
			_ = json.NewEncoder(w).Encode(map[string]string{"code": "abcXYZ"})
		case r.Method == http.MethodDelete && r.URL.Path == "/guilds/srv_1/members/u_99":
			kicks++
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer discSrv.Close()

	eng := fulfillment.NewEngine()
	eng.Discord = &fulfillment.DiscordClient{BotToken: "disc_bot_tok", APIBaseURL: discSrv.URL, HTTPClient: discSrv.Client()}

	cfg := json.RawMessage(`{
		"type":"discord",
		"serverId":"srv_1",
		"inviteChannelId":"ch_invite",
		"roles":["role_vip","role_supporter"],
		"welcomeMessage":"Welcome aboard!",
		"kickOnRevoke":true
	}`)
	grant := fulfillment.GrantRecord{
		ID:             "g_disc",
		BenefitType:    fulfillment.BenefitTypeDiscord,
		BenefitConfig:  cfg,
		BuyerDiscordID: "u_99",
	}

	res := eng.FulfillBenefit(context.Background(), grant, fulfillment.FulfillmentContext{})
	if !res.Success {
		t.Fatalf("fulfillDiscord failed: %+v", res)
	}
	fulData := res.Data.(fulfillment.DiscordFulfillmentData)
	if fulData.InviteURL != "https://discord.gg/abcXYZ" || len(fulData.RolesAssigned) != 2 || !fulData.WelcomeMessageSent {
		t.Fatalf("unexpected discord fulfillment data: %+v", fulData)
	}
	if rolesAdded != 2 || dmsSent != 1 || invitesCreated != 1 {
		t.Fatalf("unexpected discord call counts: roles=%d dm=%d inv=%d", rolesAdded, dmsSent, invitesCreated)
	}

	grant.FulfillmentData, _ = json.Marshal(fulData)
	ok, errMsg := eng.RevokeBenefit(context.Background(), grant, fulfillment.FulfillmentContext{})
	if !ok || errMsg != "" {
		t.Fatalf("revokeDiscord failed: %s", errMsg)
	}
	if rolesRemoved != 2 || kicks != 1 {
		t.Fatalf("expected 2 role removals + 1 kick, got roles=%d kicks=%d", rolesRemoved, kicks)
	}
}

func TestLicenseKeyPoolGeneratorWebhookActivationAndValidationHandler(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := fulfillment.NewMemoryLicenseKeyStore()
	eng := fulfillment.NewEngine()
	eng.LicenseStore = store

	// 1. Batch generator & pool upload
	batch, err := fulfillment.GenerateBatchKeys(5, "XXXX-XXXX", "ABCDEF2345", "PRO-")
	if err != nil || len(batch) != 5 {
		t.Fatalf("GenerateBatchKeys: len=%d err=%v", len(batch), err)
	}
	added, err := store.AddPoolKeys(ctx, "ben_pool", batch[:2], 2)
	if err != nil || added != 2 {
		t.Fatalf("AddPoolKeys: added=%d err=%v", added, err)
	}
	// Duplicate upload rejected
	if _, err := store.AddPoolKeys(ctx, "ben_pool", []string{batch[0]}, 2); !errors.Is(err, fulfillment.ErrKeyAlreadyExists) {
		t.Fatalf("expected ErrKeyAlreadyExists on duplicate upload, got %v", err)
	}

	// Claim from pool
	poolGrant := fulfillment.GrantRecord{
		ID:            "g_pool",
		BenefitID:     "ben_pool",
		OrderID:       "ord_pool_1",
		BenefitType:   fulfillment.BenefitTypeLicenseKey,
		BenefitConfig: json.RawMessage(`{"type":"license_key","keySource":"pool","activationLimit":2}`),
	}
	pRes := eng.FulfillBenefit(ctx, poolGrant, fulfillment.FulfillmentContext{})
	if !pRes.Success {
		t.Fatalf("pool fulfill failed: %+v", pRes)
	}
	issuedKey := pRes.Data.(fulfillment.LicenseKeyFulfillmentData).Key
	if issuedKey != batch[0] {
		t.Fatalf("expected FIFO pool key %q, got %q", batch[0], issuedKey)
	}

	// Activate up to limit 2, block 3rd, deactivate 1st, then allow 3rd
	ok1, rem1, _, err := eng.ActivateLicenseKeyOnDevice(ctx, issuedKey, "mac-1", "MacBook", fulfillment.HashClientIP("1.2.3.4", "sec"), "App/1")
	if err != nil || !ok1 || rem1 != 1 {
		t.Fatalf("activate 1: ok=%v rem=%d err=%v", ok1, rem1, err)
	}
	ok2, rem2, _, _ := eng.ActivateLicenseKeyOnDevice(ctx, issuedKey, "mac-2", "Studio", "", "")
	if !ok2 || rem2 != 0 {
		t.Fatalf("activate 2: ok=%v rem=%d", ok2, rem2)
	}
	ok3, _, msg3, _ := eng.ActivateLicenseKeyOnDevice(ctx, issuedKey, "mac-3", "Extra", "", "")
	if ok3 || !strings.Contains(msg3, "limit") {
		t.Fatalf("expected 3rd device blocked, got ok=%v msg=%q", ok3, msg3)
	}
	if deact, _, _ := eng.DeactivateLicenseKeyFromDevice(ctx, issuedKey, "mac-1"); !deact {
		t.Fatal("deactivate mac-1 failed")
	}
	if ok3Retry, _, _, _ := eng.ActivateLicenseKeyOnDevice(ctx, issuedKey, "mac-3", "Extra", "", ""); !ok3Retry {
		t.Fatal("expected mac-3 to succeed after mac-1 deactivated")
	}

	// Public CORS validate HTTP handler (GET + POST + OPTIONS)
	h := fulfillment.NewLicenseValidateHTTPHandler(eng)
	reqGet := httptest.NewRequest(http.MethodGet, "/api/license/validate?key="+issuedKey+"&instance_id=mac-3", nil)
	recGet := httptest.NewRecorder()
	h.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusOK || recGet.Header().Get("Access-Control-Allow-Origin") != "*" || !strings.Contains(recGet.Body.String(), `"activated":true`) {
		t.Fatalf("GET validate = (%d, %s)", recGet.Code, recGet.Body.String())
	}

	// 2. Generated key fulfillment
	genGrant := fulfillment.GrantRecord{
		ID:            "g_gen",
		BenefitID:     "ben_gen",
		OrderID:       "ord_gen_1",
		BenefitType:   fulfillment.BenefitTypeLicenseKey,
		BenefitConfig: json.RawMessage(`{"type":"license_key","keySource":"generated","generation":{"pattern":"XXXX-XXXX","charset":"ABCDEF1234","prefix":"GEN-"},"activationLimit":1}`),
	}
	gRes := eng.FulfillBenefit(ctx, genGrant, fulfillment.FulfillmentContext{})
	if !gRes.Success || !strings.HasPrefix(gRes.Data.(fulfillment.LicenseKeyFulfillmentData).Key, "GEN-") {
		t.Fatalf("generated fulfill = %+v", gRes)
	}

	// 3. Webhook key fulfillment
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "secret_wh" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"key": "WH-KEY-9999"})
	}))
	defer whSrv.Close()
	eng.HTTPClient = whSrv.Client()
	whGrant := fulfillment.GrantRecord{
		ID:            "g_wh",
		BenefitID:     "ben_wh",
		OrderID:       "ord_wh_1",
		BenefitType:   fulfillment.BenefitTypeLicenseKey,
		BenefitConfig: json.RawMessage(`{"type":"license_key","keySource":"webhook","webhook":{"url":"` + whSrv.URL + `","headers":{"X-API-Key":"secret_wh"}},"activationLimit":3}`),
	}
	wRes := eng.FulfillBenefit(ctx, whGrant, fulfillment.FulfillmentContext{})
	if !wRes.Success || wRes.Data.(fulfillment.LicenseKeyFulfillmentData).Key != "WH-KEY-9999" {
		t.Fatalf("webhook fulfill = %+v", wRes)
	}

	// Revoke key -> ValidateLicenseKey returns invalid
	poolGrant.FulfillmentData, _ = json.Marshal(pRes.Data)
	if ok, _ := eng.RevokeBenefit(ctx, poolGrant, fulfillment.FulfillmentContext{}); !ok {
		t.Fatal("revoke license key failed")
	}
	valAfterRevoke, err := eng.ValidateLicenseKey(ctx, issuedKey, "")
	if err != nil || valAfterRevoke.Valid || !strings.Contains(valAfterRevoke.Error, "revoked") {
		t.Fatalf("expected revoked validation failure, got %+v err=%v", valAfterRevoke, err)
	}
}

func TestDownloadLimitAndExpiryEnforcement(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	limit := 2
	signer := fulfillment.DownloadSignerFunc(func(_ context.Context, s3Key string, expiresIn int, filename string) (string, error) {
		return "https://cdn.example.com/" + s3Key + "?filename=" + filename, nil
	})
	file := fulfillment.DownloadBenefitFile{ID: "f1", Filename: "ebook.pdf", S3Key: "benefits/b1/ebook.pdf"}

	grant := fulfillment.DownloadGrantState{
		GrantID: "g_dl",
		Status:  fulfillment.GrantStatusFulfilled,
		Config:  fulfillment.DownloadBenefitConfig{Type: "download", DownloadLimit: &limit},
	}

	// Download #1 -> allowed (remaining=1)
	r1, err := fulfillment.AuthorizeDownload(ctx, grant, file, signer, 3600, now)
	if err != nil || r1.DownloadCount != 1 || r1.Remaining == nil || *r1.Remaining != 1 {
		t.Fatalf("download #1 = (%+v, %v)", r1, err)
	}
	grant.FulfillmentData, _ = json.Marshal(r1.UpdatedFulfillmentData)

	// Download #2 -> allowed (remaining=0)
	r2, err := fulfillment.AuthorizeDownload(ctx, grant, file, signer, 3600, now.Add(time.Minute))
	if err != nil || r2.DownloadCount != 2 || r2.Remaining == nil || *r2.Remaining != 0 {
		t.Fatalf("download #2 = (%+v, %v)", r2, err)
	}
	grant.FulfillmentData, _ = json.Marshal(r2.UpdatedFulfillmentData)

	// Download #3 -> blocked by ErrDownloadLimitReached!
	if _, err := fulfillment.AuthorizeDownload(ctx, grant, file, signer, 3600, now.Add(2*time.Minute)); !errors.Is(err, fulfillment.ErrDownloadLimitReached) {
		t.Fatalf("download #3 err = %v, want ErrDownloadLimitReached", err)
	}

	// Expired download -> blocked by ErrDownloadExpired!
	past := now.Add(-time.Hour)
	expiredGrant := fulfillment.DownloadGrantState{
		GrantID:   "g_exp",
		Status:    fulfillment.GrantStatusFulfilled,
		ExpiresAt: &past,
	}
	if _, err := fulfillment.AuthorizeDownload(ctx, expiredGrant, file, signer, 3600, now); !errors.Is(err, fulfillment.ErrDownloadExpired) {
		t.Fatalf("expired download err = %v, want ErrDownloadExpired", err)
	}
}

func TestClaimTokensTwoPhaseForUpdateConcurrencyAndLaravelPackage(t *testing.T) {
	t.Parallel()

	secret := "super-secret-claim-signing-key-32bytes"
	tok, err := fulfillment.CreateClaimToken("ord_claim_1", secret)
	if err != nil || len(tok) != 43 {
		t.Fatalf("CreateClaimToken: len=%d err=%v", len(tok), err)
	}
	if !fulfillment.VerifyClaimToken("ord_claim_1", tok, secret) {
		t.Fatal("VerifyClaimToken failed for valid token")
	}
	if fulfillment.VerifyClaimToken("ord_other", tok, secret) {
		t.Fatal("VerifyClaimToken accepted token for wrong order")
	}

	// Mock GitHub API for 2-phase claim fulfillment
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/kitze/awesome":
			w.Header().Set("X-OAuth-Scopes", "repo")
			_ = json.NewEncoder(w).Encode(map[string]any{"permissions": map[string]bool{"admin": true}})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/collaborators/"):
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/collaborators/"):
			w.WriteHeader(http.StatusCreated)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ghSrv.Close()

	claimStore := fulfillment.NewMemoryClaimStore()
	claimStore.PutOrder(
		fulfillment.ClaimOrderSnapshot{
			OrderID:       "ord_claim_1",
			Status:        "completed",
			AgreementText: "You agree not to redistribute source code.",
			SellerUserID:  "seller_1",
		},
		[]fulfillment.GrantRecord{
			{
				ID:            "g_repo_1",
				OrderID:       "ord_claim_1",
				Status:        fulfillment.GrantStatusPending,
				BenefitType:   fulfillment.BenefitTypeRepo,
				BenefitConfig: json.RawMessage(`{"type":"repo","repos":[{"owner":"kitze","repo":"awesome","permission":"pull"}],"requireUsername":true}`),
			},
		},
	)

	env := config.NewEnv(map[string]string{
		"APP_ENV":                           "testing",
		"APP_KEY":                           "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"APP_URL":                           "https://perkz.to",
		"SESSION_DRIVER":                    "memory",
		"CACHE_STORE":                       "memory",
		"GITHUB_FULFILLMENT_TOKEN":          "ghp_server_token",
		"GITHUB_FULFILLMENT_ALLOWED_OWNERS": "kitze",
		"FULFILLMENT_CLAIM_SECRET":          secret,
	})

	pkg := fulfillment.New(func(c *fulfillment.Config) {
		c.GitHubAPIBaseURL = ghSrv.URL
		c.HTTPClient = ghSrv.Client()
		c.ClaimStore = claimStore
		c.ClaimIdentity = staticIdentityResolver{ident: &fulfillment.BuyerIdentity{UserID: "user_A", GithubUsername: "alice"}}
		c.MountLicenseValidateRoute = true
		c.MountClaimRoutes = true
	})

	app, err := laravel.New(laravel.Options{
		Env:      env,
		Config:   config.FromEnv(env),
		Packages: []laravel.Package{pkg},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	defer app.Close()

	// 1. Exchange bearer token -> sets HttpOnly Lax cookie and redirects to /claim/ord_claim_1
	accReq := httptest.NewRequest(http.MethodGet, "https://perkz.to/api/purchases/ord_claim_1/access?token="+tok, nil)
	accRec := httptest.NewRecorder()
	app.ServeHTTP(accRec, accReq)
	if accRec.Code != http.StatusFound || accRec.Header().Get("Location") != "https://perkz.to/claim/ord_claim_1" {
		t.Fatalf("access redirect = (%d, loc=%q)", accRec.Code, accRec.Header().Get("Location"))
	}
	var claimCookie *http.Cookie
	for _, c := range accRec.Result().Cookies() {
		if c.Name == fulfillment.ClaimCookieName("ord_claim_1") {
			claimCookie = c
		}
	}
	if claimCookie == nil || !claimCookie.HttpOnly || claimCookie.Value != tok {
		t.Fatalf("expected HttpOnly claim cookie, got %+v", claimCookie)
	}

	// 2. Claim without accepting agreement -> 400 Bad Request
	badAgreeReq := httptest.NewRequest(http.MethodPost, "https://perkz.to/api/purchases/ord_claim_1/claim", bytes.NewBufferString(`{"acceptedAgreement":false}`))
	badAgreeReq.Header.Set("Origin", "https://perkz.to")
	badAgreeReq.AddCookie(claimCookie)
	badAgreeRec := httptest.NewRecorder()
	app.ServeHTTP(badAgreeRec, badAgreeReq)
	if badAgreeRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 without agreement acceptance, got %d %s", badAgreeRec.Code, badAgreeRec.Body.String())
	}

	// 3. Claim with invalid Origin -> 403 Forbidden
	badOriginReq := httptest.NewRequest(http.MethodPost, "https://perkz.to/api/purchases/ord_claim_1/claim", bytes.NewBufferString(`{"acceptedAgreement":true}`))
	badOriginReq.Header.Set("Origin", "https://evil.example")
	badOriginReq.AddCookie(claimCookie)
	badOriginRec := httptest.NewRecorder()
	app.ServeHTTP(badOriginRec, badOriginReq)
	if badOriginRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for bad Origin, got %d", badOriginRec.Code)
	}

	// 4. Valid 2-phase claim -> 200 OK & repo grant fulfilled!
	okReq := httptest.NewRequest(http.MethodPost, "https://perkz.to/api/purchases/ord_claim_1/claim", bytes.NewBufferString(`{"acceptedAgreement":true}`))
	okReq.Header.Set("Origin", "https://perkz.to")
	okReq.AddCookie(claimCookie)
	okRec := httptest.NewRecorder()
	app.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 claim, got %d %s", okRec.Code, okRec.Body.String())
	}
	_, grants, _ := claimStore.Snapshot("ord_claim_1")
	if len(grants) != 1 || grants[0].Status != fulfillment.GrantStatusFulfilled {
		t.Fatalf("expected repo grant fulfilled after 2-phase claim, got %+v", grants)
	}

	// 5. Concurrent race test: two different buyers race to claim ord_race -> EXACTLY ONE succeeds, the other gets 403!
	claimStore.PutOrder(
		fulfillment.ClaimOrderSnapshot{OrderID: "ord_race", Status: "completed", SellerUserID: "seller_1"},
		[]fulfillment.GrantRecord{{
			ID: "g_race", OrderID: "ord_race", Status: fulfillment.GrantStatusPending,
			BenefitType:   fulfillment.BenefitTypeRepo,
			BenefitConfig: json.RawMessage(`{"type":"repo","repos":[{"owner":"kitze","repo":"awesome","permission":"pull"}],"requireUsername":true}`),
		}},
	)
	var wg sync.WaitGroup
	outcomes := make([]fulfillment.ClaimOutcome, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		outcomes[0] = pkg.ClaimHandler().ExecuteClaim(context.Background(), fulfillment.ClaimRequest{OrderID: "ord_race", UserID: "u1", GithubUsername: "dev1"})
	}()
	go func() {
		defer wg.Done()
		outcomes[1] = pkg.ClaimHandler().ExecuteClaim(context.Background(), fulfillment.ClaimRequest{OrderID: "ord_race", UserID: "u2", GithubUsername: "dev2"})
	}()
	wg.Wait()

	okCount, forbidCount := 0, 0
	for _, o := range outcomes {
		if o.Status == http.StatusOK {
			okCount++
		} else if o.Status == http.StatusForbidden {
			forbidCount++
		}
	}
	if okCount != 1 || forbidCount != 1 {
		t.Fatalf("concurrent race expected exactly 1x200 and 1x403, got %+v", outcomes)
	}
}

func TestStaleInviteRefreshRetryBackoffAndPoolLifecycle(t *testing.T) {
	t.Parallel()

	// Retry backoff curve: 5, 10, 20, 40, 80, 160m
	wantMins := []int{5, 10, 20, 40, 80, 160}
	for i, m := range wantMins {
		if got := fulfillment.RetryDelay(i + 1); got != time.Duration(m)*time.Minute {
			t.Fatalf("RetryDelay(%d) = %v, want %dm", i+1, got, m)
		}
	}
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	errStr := "transient 502"
	if !fulfillment.IsDueForRetry(fulfillment.GrantStatusPending, &errStr, 1, now.Add(-6*time.Minute), now) {
		t.Fatal("expected grant past 5m delay to be due for retry")
	}
	if fulfillment.IsDueForRetry(fulfillment.GrantStatusPending, &errStr, 1, now.Add(-2*time.Minute), now) {
		t.Fatal("expected grant before 5m delay NOT to be due for retry")
	}
	if fulfillment.IsDueForRetry(fulfillment.GrantStatusPending, &errStr, fulfillment.MaxAutoRetries+1, now.Add(-24*time.Hour), now) {
		t.Fatal("expected grant exceeding MaxAutoRetries NOT to be due")
	}

	// Stale (>7d) pending invite needs refresh; fresh (<7d) does not
	staleData, _ := json.Marshal(fulfillment.RepoFulfillmentData{
		Type:           "repo",
		GithubUsername: "alice",
		Invites: []fulfillment.RepoInviteRecord{
			{Owner: "kitze", Repo: "stale", Status: "pending", InvitedAt: now.Add(-8 * 24 * time.Hour).Format(time.RFC3339)},
		},
	})
	if !fulfillment.RepoGrantNeedsRefresh(staleData, now) {
		t.Fatal("expected >7d pending invite to need refresh")
	}
	freshData, _ := json.Marshal(fulfillment.RepoFulfillmentData{
		Type:           "repo",
		GithubUsername: "alice",
		Invites: []fulfillment.RepoInviteRecord{
			{Owner: "kitze", Repo: "fresh", Status: "pending", InvitedAt: now.Add(-2 * 24 * time.Hour).Format(time.RFC3339)},
		},
	})
	if fulfillment.RepoGrantNeedsRefresh(freshData, now) {
		t.Fatal("expected <7d pending invite NOT to need refresh")
	}

	// ParseLicenseKeyList supports both JSON array and newline/comma string
	arr := fulfillment.ParseLicenseKeyList(json.RawMessage(`["K1", " K2 ", ""]`))
	if len(arr) != 2 || arr[0] != "K1" || arr[1] != "K2" {
		t.Fatalf("array parse = %v", arr)
	}
	csv := fulfillment.ParseLicenseKeyList(json.RawMessage(`"A-1, A-2\nA-3"`))
	if len(csv) != 3 || csv[2] != "A-3" {
		t.Fatalf("csv/newline parse = %v", csv)
	}

	// PoolStats + ResetKey lifecycle
	ctx := context.Background()
	store := fulfillment.NewMemoryLicenseKeyStore()
	_, _ = store.AddPoolKeys(ctx, "b1", []string{"KEY-1", "KEY-2"}, 1)
	rec, err := store.ClaimAvailableKey(ctx, "b1", "ord_1", 1, nil)
	if err != nil {
		t.Fatalf("ClaimAvailableKey: %v", err)
	}
	st1, _ := store.PoolStats(ctx, "b1")
	if st1.Available != 1 || st1.Assigned != 1 || st1.Total != 2 {
		t.Fatalf("stats after claim = %+v", st1)
	}
	if err := store.ResetKey(ctx, rec.ID); err != nil {
		t.Fatalf("ResetKey: %v", err)
	}
	st2, _ := store.PoolStats(ctx, "b1")
	if st2.Available != 2 || st2.Assigned != 0 {
		t.Fatalf("stats after reset = %+v", st2)
	}
}

func TestHashClientIPFailClosedAndServerTokenOwnerAllowlist(t *testing.T) {
	t.Parallel()

	// H5a: HashClientIP fails closed ("") when secret or IP is empty.
	if got := fulfillment.HashClientIP("203.0.113.5", ""); got != "" {
		t.Fatalf("expected empty hash for empty secret, got %q", got)
	}
	if got := fulfillment.HashClientIP("203.0.113.5", "   "); got != "" {
		t.Fatalf("expected empty hash for whitespace secret, got %q", got)
	}
	if got := fulfillment.HashClientIP("", "real-secret"); got != "" {
		t.Fatalf("expected empty hash for empty IP, got %q", got)
	}
	h := fulfillment.HashClientIP("203.0.113.5", "real-secret")
	if !strings.HasPrefix(h, "hmac:") || len(h) != len("hmac:")+32 {
		t.Fatalf("unexpected valid HashClientIP output: %q", h)
	}

	// H5b: Server-wide GITHUB_FULFILLMENT_TOKEN must ONLY be used for allowlisted owners/orgs.
	var mu sync.Mutex
	var usedTokens []string
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		mu.Lock()
		usedTokens = append(usedTokens, tok+":"+r.URL.Path)
		mu.Unlock()
		w.Header().Set("X-OAuth-Scopes", "repo, admin:org")
		_ = json.NewEncoder(w).Encode(map[string]any{"permissions": map[string]bool{"admin": true}})
	}))
	defer ghSrv.Close()

	eng := fulfillment.NewEngine()
	eng.GitHub = &fulfillment.GitHubClient{APIBaseURL: ghSrv.URL, HTTPClient: ghSrv.Client()}
	eng.FulfillmentToken = "ghp_privileged_server_pat"

	ctx := context.Background()
	targetKitze := []fulfillment.NormalizedGitHubTarget{{Kind: "repo", Owner: "kitze", Repo: "secret-app"}}
	targetOther := []fulfillment.NormalizedGitHubTarget{{Kind: "repo", Owner: "victim-org", Repo: "crown-jewels"}}
	targetMixed := []fulfillment.NormalizedGitHubTarget{
		{Kind: "repo", Owner: "kitze", Repo: "ok-app"},
		{Kind: "repo", Owner: "victim-org", Repo: "crown-jewels"},
	}

	// 1. Empty AllowedServerTokenOwners -> fails closed for ALL repos (never calls GitHub with server token!).
	if tok, _, errMsg := eng.ResolveRepoAdminCredential(ctx, fulfillment.FulfillmentContext{}, targetKitze); tok != "" || errMsg == "" {
		t.Fatalf("expected fail-closed with empty allowlist, got tok=%q err=%q", tok, errMsg)
	}
	if tok, _, errMsg := eng.ResolveRepoAdminCredential(ctx, fulfillment.FulfillmentContext{FulfillmentToken: "ghp_ctx_server"}, targetKitze); tok != "" || errMsg == "" {
		t.Fatalf("expected fail-closed for fctx.FulfillmentToken with empty allowlist, got tok=%q err=%q", tok, errMsg)
	}
	mu.Lock()
	if len(usedTokens) != 0 {
		t.Fatalf("server token must never be sent when allowlist is empty, saw %v", usedTokens)
	}
	mu.Unlock()

	// 2. Allowlist ["kitze"] -> allows "kitze" (case-insensitive), blocks "victim-org" and mixed targets!
	eng.AllowedServerTokenOwners = []string{"Kitze"}
	if tok, src, errMsg := eng.ResolveRepoAdminCredential(ctx, fulfillment.FulfillmentContext{}, targetKitze); tok != "ghp_privileged_server_pat" || src != "fulfillment-token" || errMsg != "" {
		t.Fatalf("expected allowlisted owner to use server token, got tok=%q src=%q err=%q", tok, src, errMsg)
	}
	if tok, _, errMsg := eng.ResolveRepoAdminCredential(ctx, fulfillment.FulfillmentContext{}, targetOther); tok != "" || errMsg == "" {
		t.Fatalf("expected non-allowlisted owner to be blocked, got tok=%q err=%q", tok, errMsg)
	}
	if tok, _, errMsg := eng.ResolveRepoAdminCredential(ctx, fulfillment.FulfillmentContext{}, targetMixed); tok != "" || errMsg == "" {
		t.Fatalf("expected mixed target with unallowlisted owner to be blocked, got tok=%q err=%q", tok, errMsg)
	}

	// 3. Explicit seller token (fctx.GitHubAccessToken) still works for non-allowlisted owners.
	if tok, src, errMsg := eng.ResolveRepoAdminCredential(ctx, fulfillment.FulfillmentContext{GitHubAccessToken: "seller_oauth_tok"}, targetOther); tok != "seller_oauth_tok" || src != "context" || errMsg != "" {
		t.Fatalf("expected seller context token to work for non-allowlisted owner, got tok=%q src=%q err=%q", tok, src, errMsg)
	}
}

func TestGitHubPathEscapingAndRefulfillmentPreservesDownloadCount(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var escapedPaths []string
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		escapedPaths = append(escapedPaths, r.URL.EscapedPath())
		mu.Unlock()
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ghSrv.Close()

	gh := &fulfillment.GitHubClient{APIBaseURL: ghSrv.URL, HTTPClient: ghSrv.Client()}
	ctx := context.Background()

	// M6: Path traversal / slash / query injection segments rejected without hitting GitHub API!
	for _, bad := range []string{"..", ".", "a/b", `a\b`, "a?b=1", "a#frag", ""} {
		if _, err := gh.CheckRepoAdmin(ctx, "tok", bad, "repo"); err == nil {
			t.Fatalf("expected CheckRepoAdmin to reject bad owner %q", bad)
		}
		if _, err := gh.CheckRepoAdmin(ctx, "tok", "owner", bad); err == nil {
			t.Fatalf("expected CheckRepoAdmin to reject bad repo %q", bad)
		}
		if _, err := gh.CheckOrgAdmin(ctx, "tok", bad); err == nil {
			t.Fatalf("expected CheckOrgAdmin to reject bad org %q", bad)
		}
	}
	mu.Lock()
	if len(escapedPaths) != 0 {
		t.Fatalf("forbidden segments must not send HTTP requests, saw %v", escapedPaths)
	}
	mu.Unlock()

	// Allowed segment with special char (space / %) is properly url.PathEscape-d!
	_, _ = gh.CheckRepoAdmin(ctx, "tok", "kitze org", "repo%name")
	mu.Lock()
	if len(escapedPaths) != 1 || escapedPaths[0] != "/repos/kitze%20org/repo%25name" {
		t.Fatalf("expected escaped GitHub path, got %v", escapedPaths)
	}
	mu.Unlock()

	// L3: Refulfillment of BenefitTypeDownload preserves DownloadCount, FulfilledAt, and LastDownloadAt!
	t0 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	t1 := t0.Add(2 * time.Hour)
	eng := fulfillment.NewEngine()
	eng.Now = func() time.Time { return t1 }

	priorFulfilled := t0.Format(time.RFC3339Nano)
	priorLastDL := t0.Add(time.Hour).Format(time.RFC3339Nano)
	priorJSON, _ := json.Marshal(fulfillment.DownloadFulfillmentData{
		Type:           fulfillment.BenefitTypeDownload,
		FulfilledAt:    priorFulfilled,
		DownloadCount:  4,
		LastDownloadAt: priorLastDL,
	})
	grant := fulfillment.GrantRecord{
		ID:              "g_dl_refulfill",
		BenefitType:     fulfillment.BenefitTypeDownload,
		FulfillmentData: priorJSON,
	}
	res := eng.FulfillBenefit(ctx, grant, fulfillment.FulfillmentContext{})
	if !res.Success {
		t.Fatalf("refulfill download failed: %+v", res)
	}
	dlData, ok := res.Data.(fulfillment.DownloadFulfillmentData)
	if !ok {
		t.Fatalf("unexpected data type: %T", res.Data)
	}
	if dlData.DownloadCount != 4 || dlData.FulfilledAt != priorFulfilled || dlData.LastDownloadAt != priorLastDL {
		t.Fatalf("refulfillment did not preserve download count/timestamps: %+v", dlData)
	}
}
