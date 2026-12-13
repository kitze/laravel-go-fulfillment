package fulfillment

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"go.laravel.com/web"
)

const (
	// DefaultClaimTokenPrefix is the default HMAC domain separator for purchase claim tokens.
	DefaultClaimTokenPrefix = "fulfillment:purchase-access:v1:"
	// PerkzClaimTokenPrefix is compatible with Perkz's purchase access links.
	PerkzClaimTokenPrefix = "perkz:purchase-access:v1:"
	// DefaultClaimCookiePrefix prefixes per-order HttpOnly claim cookies.
	DefaultClaimCookiePrefix = "fulfillment-purchase-"
	// DefaultClaimMetadataKey is the JSON key storing PurchaseClaim in order metadata.
	DefaultClaimMetadataKey = "purchaseClaim"
	// DefaultClaimCookieMaxAge is the 7-day HttpOnly claim cookie lifetime.
	DefaultClaimCookieMaxAge = 7 * 24 * 60 * 60
)

var (
	claimTokenRe   = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	validOrderIDRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,100}$`)

	// ErrOrderNotFound indicates an order does not exist in ClaimStore.
	ErrOrderNotFound = errors.New("fulfillment: order not found")
	// ErrGrantNotFound indicates a grant does not exist within the locked order.
	ErrGrantNotFound = errors.New("fulfillment: grant not found")
)

// ClaimConfig configures HMAC bearer purchase claim tokens, cookie issuance,
// origin checks, and 2-phase claim handling.
type ClaimConfig struct {
	Secret           string
	AppURL           string
	TokenPrefix      string // default DefaultClaimTokenPrefix
	CookiePrefix     string // default DefaultClaimCookiePrefix
	MetadataKey      string // default DefaultClaimMetadataKey
	ClaimPathPrefix  string // default "/claim/"
	CookieMaxAge     int    // default DefaultClaimCookieMaxAge (7d)
	AllowDevHostCSRF bool   // allows matching r.Host origin in local dev
}

func (c ClaimConfig) tokenPrefix() string {
	if c.TokenPrefix != "" {
		return c.TokenPrefix
	}
	return DefaultClaimTokenPrefix
}

func (c ClaimConfig) cookiePrefix() string {
	if c.CookiePrefix != "" {
		return c.CookiePrefix
	}
	return DefaultClaimCookiePrefix
}

func (c ClaimConfig) metadataKey() string {
	if c.MetadataKey != "" {
		return c.MetadataKey
	}
	return DefaultClaimMetadataKey
}

func (c ClaimConfig) claimPathPrefix() string {
	if c.ClaimPathPrefix != "" {
		return c.ClaimPathPrefix
	}
	return "/claim/"
}

func (c ClaimConfig) cookieMaxAge() int {
	if c.CookieMaxAge > 0 {
		return c.CookieMaxAge
	}
	return DefaultClaimCookieMaxAge
}

// CreateClaimToken signs an HMAC-SHA256 bearer claim token for orderID using DefaultClaimTokenPrefix.
func CreateClaimToken(orderID, secret string) (string, error) {
	return CreateClaimTokenWithPrefix(orderID, secret, DefaultClaimTokenPrefix)
}

// CreateClaimTokenWithPrefix signs a 43-character raw-base64url HMAC-SHA256 bearer claim token.
func CreateClaimTokenWithPrefix(orderID, secret, prefix string) (string, error) {
	if strings.TrimSpace(secret) == "" {
		return "", errors.New("fulfillment: purchase access signing secret is not configured")
	}
	if prefix == "" {
		prefix = DefaultClaimTokenPrefix
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(prefix + orderID))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

// VerifyClaimToken validates a bearer claim token in constant time using DefaultClaimTokenPrefix.
func VerifyClaimToken(orderID, token, secret string) bool {
	return VerifyClaimTokenWithPrefix(orderID, token, secret, DefaultClaimTokenPrefix)
}

// VerifyClaimTokenWithPrefix validates a bearer claim token in constant time.
func VerifyClaimTokenWithPrefix(orderID, token, secret, prefix string) bool {
	if strings.TrimSpace(secret) == "" || !claimTokenRe.MatchString(token) {
		return false
	}
	expected, err := CreateClaimTokenWithPrefix(orderID, secret, prefix)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(expected), []byte(token)) == 1
}

// ClaimCookieName returns the default HttpOnly cookie name for orderID.
func ClaimCookieName(orderID string) string {
	return ClaimCookieNameWithPrefix(orderID, DefaultClaimCookiePrefix)
}

// ClaimCookieNameWithPrefix returns cookiePrefix + orderID.
func ClaimCookieNameWithPrefix(orderID, cookiePrefix string) string {
	if cookiePrefix == "" {
		cookiePrefix = DefaultClaimCookiePrefix
	}
	return cookiePrefix + orderID
}

// PurchaseClaim binds an order to the claiming buyer's user ID and GitHub username.
type PurchaseClaim struct {
	UserID              string  `json:"userId"`
	GithubUsername      string  `json:"githubUsername"`
	AgreementAcceptedAt *string `json:"agreementAcceptedAt,omitempty"`
}

// ReadPurchaseClaim extracts PurchaseClaim from metadata under DefaultClaimMetadataKey
// (falling back to legacy "perkzClaim" when present).
func ReadPurchaseClaim(metadata json.RawMessage) *PurchaseClaim {
	if c := ReadPurchaseClaimByKey(metadata, DefaultClaimMetadataKey); c != nil {
		return c
	}
	return ReadPurchaseClaimByKey(metadata, "perkzClaim")
}

// ReadPurchaseClaimByKey extracts PurchaseClaim stored at metadata[key].
func ReadPurchaseClaimByKey(metadata json.RawMessage, key string) *PurchaseClaim {
	if len(metadata) == 0 {
		return nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(metadata, &m); err != nil {
		return nil
	}
	raw, ok := m[key]
	if !ok || len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var c PurchaseClaim
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil
	}
	if c.UserID == "" || c.GithubUsername == "" {
		return nil
	}
	return &c
}

// CanClaimPurchase reports whether userID is permitted to claim or re-claim an order.
func CanClaimPurchase(status string, claim *PurchaseClaim, userID string) bool {
	return status == "completed" && (claim == nil || claim.UserID == userID)
}

// HasPurchaseAccess checks whether the request has access to orderID via either
// an existing PurchaseClaim matching userID or a valid signed HttpOnly claim cookie.
func HasPurchaseAccess(r *http.Request, orderID string, metadata json.RawMessage, userID, secret string) bool {
	return HasPurchaseAccessWithConfig(r, orderID, metadata, userID, ClaimConfig{Secret: secret})
}

// HasPurchaseAccessWithConfig checks purchase access with custom prefix/cookie/key config.
func HasPurchaseAccessWithConfig(r *http.Request, orderID string, metadata json.RawMessage, userID string, cfg ClaimConfig) bool {
	claim := ReadPurchaseClaimByKey(metadata, cfg.metadataKey())
	if claim == nil && cfg.metadataKey() != "perkzClaim" {
		claim = ReadPurchaseClaimByKey(metadata, "perkzClaim")
	}
	if claim != nil {
		return userID != "" && claim.UserID == userID
	}
	if r == nil {
		return false
	}
	c, err := r.Cookie(ClaimCookieNameWithPrefix(orderID, cfg.cookiePrefix()))
	if err != nil || c == nil {
		return false
	}
	return VerifyClaimTokenWithPrefix(orderID, c.Value, cfg.Secret, cfg.tokenPrefix())
}

// --- 2-Phase FOR UPDATE Claim Store Interfaces & Handler ---

// BuyerIdentity identifies the authenticated buyer claiming a purchase.
type BuyerIdentity struct {
	UserID         string
	GithubUsername string
	Impersonated   bool
}

// ClaimIdentityResolver authenticates an incoming HTTP claim request and resolves
// the buyer's verified GitHub username.
type ClaimIdentityResolver interface {
	ResolveBuyerIdentity(ctx context.Context, r *http.Request) (*BuyerIdentity, error)
}

// ClaimOrderSnapshot is the locked order row state visible inside Phase 1 and Phase 2 transactions.
type ClaimOrderSnapshot struct {
	OrderID       string
	Status        string
	Metadata      json.RawMessage
	AgreementText string
	SellerUserID  string
	LinkedRepo    *LinkedRepoContext
}

// ClaimPhase1Tx represents Phase 1 of the 2-phase FOR UPDATE claim flow:
// acquire row lock on the order, verify claim eligibility & agreement acceptance,
// persist ownership binding BEFORE touching external APIs, and commit.
type ClaimPhase1Tx interface {
	Order() ClaimOrderSnapshot
	SaveClaimMetadata(ctx context.Context, metadata json.RawMessage) error
	Commit(ctx context.Context) error
	Rollback(ctx context.Context) error
}

// ClaimPhase2Tx represents Phase 2 of the 2-phase FOR UPDATE claim flow:
// re-acquire row lock on the order, verify order is still claimable, reset any
// stale (>7d pending) or failed repo grants back to pending, fulfill pending/failed
// grants, and check if any repo grants remain unfulfilled.
type ClaimPhase2Tx interface {
	Order() ClaimOrderSnapshot
	ListFulfilledRepoGrants(ctx context.Context) ([]GrantRecord, error)
	ResetGrantsToPending(ctx context.Context, grantIDs []string) error
	ListPendingOrFailedGrants(ctx context.Context) ([]GrantRecord, error)
	UpdateGrantFulfilled(ctx context.Context, grantID string, data json.RawMessage) error
	UpdateGrantFailed(ctx context.Context, grantID, status, errMsg string, data json.RawMessage) error
	CountUnfulfilledRepoGrants(ctx context.Context) (int, error)
	Commit(ctx context.Context) error
	Rollback(ctx context.Context) error
}

// ClaimStore abstracts transactional 2-phase FOR UPDATE purchase claiming.
type ClaimStore interface {
	GetOrderMetadata(ctx context.Context, orderID string) (json.RawMessage, error)
	BeginPhase1Lock(ctx context.Context, orderID string) (ClaimPhase1Tx, error)
	BeginPhase2Lock(ctx context.Context, orderID string) (ClaimPhase2Tx, error)
}

// ClaimRequest carries verified inputs to ClaimHandler.ExecuteClaim.
type ClaimRequest struct {
	OrderID           string
	UserID            string
	GithubUsername    string
	AcceptedAgreement bool
}

// ClaimOutcome reports the HTTP status and optional error from a 2-phase claim.
type ClaimOutcome struct {
	Status             int    `json:"status"`
	Error              string `json:"error,omitempty"`
	RemainingRepoCount int    `json:"remainingRepoCount,omitempty"`
}

// ClaimHandler orchestrates purchase access cookie exchange and 2-phase FOR UPDATE claiming.
type ClaimHandler struct {
	Engine   *Engine
	Store    ClaimStore
	Identity ClaimIdentityResolver
	Config   ClaimConfig
	Now      func() time.Time
}

func (h *ClaimHandler) nowTime() time.Time {
	if h != nil && h.Now != nil {
		return h.Now().UTC()
	}
	return time.Now().UTC()
}

// ExecuteClaim runs the exact 2-phase FOR UPDATE purchase claim flow:
//   - Phase 1: lock order FOR UPDATE, validate agreement/status/ownership/GitHub account match,
//     persist PurchaseClaim binding into metadata, commit (so ownership is durable before calling GitHub).
//   - Phase 2: re-lock order FOR UPDATE, confirm still claimable (guards against mid-flight refund),
//     refresh stale (>7d) / failed repo grants back to pending, fulfill pending/failed grants,
//     count remaining unfulfilled repo grants, commit, and return 502 if any repo grants remain unfulfilled.
func (h *ClaimHandler) ExecuteClaim(ctx context.Context, req ClaimRequest) ClaimOutcome {
	if h == nil || h.Store == nil || h.Engine == nil {
		return ClaimOutcome{Status: http.StatusInternalServerError, Error: "Claim handler is not configured."}
	}
	now := h.nowTime()

	// Phase 1: persist ownership binding under FOR UPDATE before external API calls.
	tx1, err := h.Store.BeginPhase1Lock(ctx, req.OrderID)
	if err != nil {
		if errors.Is(err, ErrOrderNotFound) {
			return ClaimOutcome{Status: http.StatusForbidden, Error: "This purchase is inactive or not found."}
		}
		return ClaimOutcome{Status: http.StatusInternalServerError, Error: "Could not complete your invitation. Please try again."}
	}
	committed1 := false
	defer func() {
		if !committed1 {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = tx1.Rollback(cleanupCtx)
		}
	}()
	ord1 := tx1.Order()
	var metaMap map[string]json.RawMessage
	if len(ord1.Metadata) > 0 {
		if err := json.Unmarshal(ord1.Metadata, &metaMap); err != nil {
			return ClaimOutcome{Status: http.StatusInternalServerError, Error: "Could not complete your invitation. Please try again."}
		}
	}
	if metaMap == nil {
		metaMap = make(map[string]json.RawMessage)
	}
	claimKey := h.Config.metadataKey()
	claim := ReadPurchaseClaimByKey(ord1.Metadata, claimKey)
	if claim == nil && claimKey != "perkzClaim" {
		claim = ReadPurchaseClaimByKey(ord1.Metadata, "perkzClaim")
	}

	if strings.TrimSpace(ord1.AgreementText) != "" && claim == nil && !req.AcceptedAgreement {
		return ClaimOutcome{Status: http.StatusBadRequest, Error: "Accept the license terms before claiming access."}
	}
	if !CanClaimPurchase(ord1.Status, claim, req.UserID) {
		return ClaimOutcome{Status: http.StatusForbidden, Error: "This purchase is inactive or has already been claimed by another account."}
	}
	if claim != nil && !strings.EqualFold(claim.GithubUsername, req.GithubUsername) {
		return ClaimOutcome{Status: http.StatusForbidden, Error: "Use the GitHub account originally linked to this purchase."}
	}

	var acceptedAt *string
	if claim != nil && claim.AgreementAcceptedAt != nil {
		acceptedAt = claim.AgreementAcceptedAt
	} else if strings.TrimSpace(ord1.AgreementText) != "" && req.AcceptedAgreement {
		s := now.Format(time.RFC3339Nano)
		acceptedAt = &s
	}
	claimJSON, err := json.Marshal(PurchaseClaim{
		UserID:              req.UserID,
		GithubUsername:      req.GithubUsername,
		AgreementAcceptedAt: acceptedAt,
	})
	if err != nil {
		return ClaimOutcome{Status: http.StatusInternalServerError, Error: "Could not complete your invitation. Please try again."}
	}
	metaMap[claimKey] = claimJSON
	encodedMeta, err := json.Marshal(metaMap)
	if err != nil {
		return ClaimOutcome{Status: http.StatusInternalServerError, Error: "Could not complete your invitation. Please try again."}
	}
	if err := tx1.SaveClaimMetadata(ctx, encodedMeta); err != nil {
		return ClaimOutcome{Status: http.StatusInternalServerError, Error: "Could not complete your invitation. Please try again."}
	}
	if err := tx1.Commit(ctx); err != nil {
		return ClaimOutcome{Status: http.StatusInternalServerError, Error: "Could not complete your invitation. Please try again."}
	}
	committed1 = true

	// Phase 2: re-lock FOR UPDATE, refresh stale (>7d) / failed repo invites, and fulfill.
	tx2, err := h.Store.BeginPhase2Lock(ctx, req.OrderID)
	if err != nil {
		return ClaimOutcome{Status: http.StatusInternalServerError, Error: "Could not complete your invitation. Please try again."}
	}
	committed := false
	defer func() {
		if !committed {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = tx2.Rollback(cleanupCtx)
		}
	}()

	ord2 := tx2.Order()
	claim2 := ReadPurchaseClaimByKey(ord2.Metadata, claimKey)
	if claim2 == nil && claimKey != "perkzClaim" {
		claim2 = ReadPurchaseClaimByKey(ord2.Metadata, "perkzClaim")
	}
	if !CanClaimPurchase(ord2.Status, claim2, req.UserID) {
		return ClaimOutcome{Status: http.StatusForbidden, Error: "This purchase is no longer active."}
	}

	fulfilledRepos, err := tx2.ListFulfilledRepoGrants(ctx)
	if err != nil {
		return ClaimOutcome{Status: http.StatusInternalServerError, Error: "Could not complete your invitation. Please try again."}
	}
	if len(fulfilledRepos) > 0 {
		var staleIDs []string
		for _, g := range fulfilledRepos {
			if RepoGrantNeedsRefresh(g.FulfillmentData, now) {
				staleIDs = append(staleIDs, g.ID)
			}
		}
		if len(staleIDs) > 0 {
			if err := tx2.ResetGrantsToPending(ctx, staleIDs); err != nil {
				return ClaimOutcome{Status: http.StatusInternalServerError, Error: "Could not complete your invitation. Please try again."}
			}
		}
	}

	pending, err := tx2.ListPendingOrFailedGrants(ctx)
	if err != nil {
		return ClaimOutcome{Status: http.StatusInternalServerError, Error: "Could not complete your invitation. Please try again."}
	}
	hook := h.Engine.OnDeliveryFailure
	var failureEvents []DeliveryFailureEvent
	for _, g := range pending {
		if g.OrderStatus != "" && g.OrderStatus != "completed" {
			continue
		}
		grantUsername := req.GithubUsername
		if grantUsername == "" && claim2 != nil {
			grantUsername = claim2.GithubUsername
		}
		if g.BenefitType == BenefitTypeRepo && grantUsername == "" {
			continue
		}
		g.BuyerGithubUsername = grantUsername
		linked := g.LinkedRepo
		if linked == nil {
			linked = ord2.LinkedRepo
		}
		res := h.Engine.FulfillBenefit(ctx, g, FulfillmentContext{
			SellerUserID: ord2.SellerUserID,
			LinkedRepo:   linked,
		})
		if res.Success {
			encoded, _ := json.Marshal(res.Data)
			if err := tx2.UpdateGrantFulfilled(ctx, g.ID, encoded); err != nil {
				return ClaimOutcome{Status: http.StatusInternalServerError, Error: "Could not complete your invitation. Please try again."}
			}
		} else {
			newStatus := GrantStatusFailed
			if res.Retryable {
				newStatus = GrantStatusPending
			}
			var encoded json.RawMessage
			if res.Data != nil {
				encoded, _ = json.Marshal(res.Data)
			}
			if err := tx2.UpdateGrantFailed(ctx, g.ID, newStatus, res.Error, encoded); err != nil {
				return ClaimOutcome{Status: http.StatusInternalServerError, Error: "Could not complete your invitation. Please try again."}
			}
			if hook != nil {
				failureEvents = append(failureEvents, DeliveryFailureEvent{
					GrantID:   g.ID,
					OrderID:   req.OrderID,
					BenefitID: g.BenefitID,
					Provider:  g.BenefitType,
					Error:     res.Error,
					Retryable: res.Retryable,
				})
			}
		}
	}

	remaining, err := tx2.CountUnfulfilledRepoGrants(ctx)
	if err != nil {
		return ClaimOutcome{Status: http.StatusInternalServerError, Error: "Could not complete your invitation. Please try again."}
	}
	if err := tx2.Commit(ctx); err != nil {
		return ClaimOutcome{Status: http.StatusInternalServerError, Error: "Could not complete your invitation. Please try again."}
	}
	committed = true
	for _, ev := range failureEvents {
		hook(ctx, ev)
	}

	if remaining > 0 {
		return ClaimOutcome{
			Status:             http.StatusBadGateway,
			Error:              "GitHub could not complete your invitation yet. Please try again; your purchase is saved.",
			RemainingRepoCount: remaining,
		}
	}
	return ClaimOutcome{Status: http.StatusOK}
}

func (h *ClaimHandler) verifyOrigin(r *http.Request) bool {
	expectedOrigin := ""
	if u, err := url.Parse(strings.TrimSpace(h.Config.AppURL)); err == nil && u.Scheme != "" && u.Host != "" {
		expectedOrigin = u.Scheme + "://" + u.Host
	}
	if expectedOrigin == "" {
		return true
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == expectedOrigin {
		return true
	}
	if h.Config.AllowDevHostCSRF {
		scheme := "http"
		if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			scheme = "https"
		}
		if origin == scheme+"://"+r.Host {
			return true
		}
	}
	return false
}

// AccessHTTPHandler exchanges GET .../{orderId}/access?token=... for an HttpOnly
// SameSite=Lax claim cookie and redirects to <AppURL>/claim/<orderId>.
func (h *ClaimHandler) AccessHTTPHandler(orderIDFromReq func(*http.Request) string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		orderID := orderIDFromReq(r)
		token := r.URL.Query().Get("token")
		if !validOrderIDRe.MatchString(orderID) || !VerifyClaimTokenWithPrefix(orderID, token, h.Config.Secret, h.Config.tokenPrefix()) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error": "This access link is invalid. Use the link in your purchase email.",
			})
			return
		}
		appBase := strings.TrimRight(strings.TrimSpace(h.Config.AppURL), "/")
		target := h.Config.claimPathPrefix() + orderID
		if appBase != "" {
			target = appBase + target
		}
		isSecure := strings.HasPrefix(strings.ToLower(appBase), "https://") || r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
		http.SetCookie(w, &http.Cookie{
			Name:     ClaimCookieNameWithPrefix(orderID, h.Config.cookiePrefix()),
			Value:    token,
			Path:     "/",
			MaxAge:   h.Config.cookieMaxAge(),
			HttpOnly: true,
			Secure:   isSecure,
			SameSite: http.SameSiteLaxMode,
		})
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		http.Redirect(w, r, target, http.StatusFound)
	})
}

// AccessWebHandler returns a Laravel web.Handler for GET /api/purchases/{orderId}/access.
func (h *ClaimHandler) AccessWebHandler() web.Handler {
	return func(r *web.Request) *web.Response {
		orderID := r.PathValue("orderId")
		token := r.URL.Query().Get("token")
		if !validOrderIDRe.MatchString(orderID) || !VerifyClaimTokenWithPrefix(orderID, token, h.Config.Secret, h.Config.tokenPrefix()) {
			return web.JSON(map[string]string{
				"error": "This access link is invalid. Use the link in your purchase email.",
			}).WithStatus(http.StatusForbidden)
		}
		appBase := strings.TrimRight(strings.TrimSpace(h.Config.AppURL), "/")
		target := h.Config.claimPathPrefix() + orderID
		if appBase != "" {
			target = appBase + target
		}
		isSecure := strings.HasPrefix(strings.ToLower(appBase), "https://") || r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
		resp := web.Redirect(target)
		resp.WithCookie(&http.Cookie{
			Name:     ClaimCookieNameWithPrefix(orderID, h.Config.cookiePrefix()),
			Value:    token,
			Path:     "/",
			MaxAge:   h.Config.cookieMaxAge(),
			HttpOnly: true,
			Secure:   isSecure,
			SameSite: http.SameSiteLaxMode,
		})
		resp.Header.Set("Cache-Control", "no-store")
		resp.Header.Set("Referrer-Policy", "no-referrer")
		return resp
	}
}

func (h *ClaimHandler) handleClaimRequest(r *http.Request, orderID string) ClaimOutcome {
	if !h.verifyOrigin(r) {
		return ClaimOutcome{Status: http.StatusForbidden, Error: "Invalid request origin"}
	}
	if h.Identity == nil {
		return ClaimOutcome{Status: http.StatusInternalServerError, Error: "Identity resolver is not configured"}
	}
	ident, err := h.Identity.ResolveBuyerIdentity(r.Context(), r)
	if err != nil || ident == nil || ident.UserID == "" || ident.Impersonated {
		return ClaimOutcome{Status: http.StatusUnauthorized, Error: "Sign in with GitHub first."}
	}

	var input struct {
		AcceptedAgreement any `json:"acceptedAgreement"`
	}
	if raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20)); err == nil && len(raw) > 0 {
		_ = json.Unmarshal(raw, &input)
	}
	acceptedAgreement, _ := input.AcceptedAgreement.(bool)

	meta, err := h.Store.GetOrderMetadata(r.Context(), orderID)
	if err != nil {
		if errors.Is(err, ErrOrderNotFound) {
			return ClaimOutcome{Status: http.StatusForbidden, Error: "Use your purchase email's access link."}
		}
		return ClaimOutcome{Status: http.StatusInternalServerError, Error: "Could not complete your invitation. Please try again."}
	}
	if !HasPurchaseAccessWithConfig(r, orderID, meta, ident.UserID, h.Config) {
		return ClaimOutcome{Status: http.StatusForbidden, Error: "Use your purchase email's access link."}
	}
	if strings.TrimSpace(ident.GithubUsername) == "" {
		return ClaimOutcome{Status: http.StatusUnauthorized, Error: "Reconnect GitHub and try again."}
	}

	return h.ExecuteClaim(r.Context(), ClaimRequest{
		OrderID:           orderID,
		UserID:            ident.UserID,
		GithubUsername:    strings.TrimSpace(ident.GithubUsername),
		AcceptedAgreement: acceptedAgreement,
	})
}

// ClaimHTTPHandler serves POST .../{orderId}/claim via net/http.
func (h *ClaimHandler) ClaimHTTPHandler(orderIDFromReq func(*http.Request) string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out := h.handleClaimRequest(r, orderIDFromReq(r))
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(out.Status)
		payload := map[string]any{"status": out.Status}
		if out.Error != "" {
			payload["error"] = out.Error
		}
		_ = json.NewEncoder(w).Encode(payload)
	})
}

// ClaimWebHandler serves POST /api/purchases/{orderId}/claim via Laravel web.Handler.
func (h *ClaimHandler) ClaimWebHandler() web.Handler {
	return func(r *web.Request) *web.Response {
		out := h.handleClaimRequest(r.Request, r.PathValue("orderId"))
		payload := map[string]any{"status": out.Status}
		if out.Error != "" {
			payload["error"] = out.Error
		}
		resp := web.JSON(payload).WithStatus(out.Status)
		resp.Header.Set("Cache-Control", "no-store")
		return resp
	}
}

// --- Thread-Safe In-Memory ClaimStore (Simulates Per-Order FOR UPDATE Row Locks) ---

func cloneRawJSON(in json.RawMessage) json.RawMessage {
	if in == nil {
		return nil
	}
	cp := make(json.RawMessage, len(in))
	copy(cp, in)
	return cp
}

func cloneLinkedRepo(in *LinkedRepoContext) *LinkedRepoContext {
	if in == nil {
		return nil
	}
	cp := *in
	return &cp
}

func cloneStringPtr(in *string) *string {
	if in == nil {
		return nil
	}
	cp := *in
	return &cp
}

func cloneTimePtr(in *time.Time) *time.Time {
	if in == nil {
		return nil
	}
	cp := *in
	return &cp
}

func cloneOrderSnapshot(in ClaimOrderSnapshot) ClaimOrderSnapshot {
	cp := in
	cp.Metadata = cloneRawJSON(in.Metadata)
	cp.LinkedRepo = cloneLinkedRepo(in.LinkedRepo)
	return cp
}

func cloneGrantRecord(in GrantRecord) GrantRecord {
	cp := in
	cp.FulfillmentData = cloneRawJSON(in.FulfillmentData)
	cp.LastError = cloneStringPtr(in.LastError)
	cp.ExpiresAt = cloneTimePtr(in.ExpiresAt)
	cp.RevokedAt = cloneTimePtr(in.RevokedAt)
	cp.BenefitConfig = cloneRawJSON(in.BenefitConfig)
	cp.OrderMetadata = cloneRawJSON(in.OrderMetadata)
	cp.LinkedRepo = cloneLinkedRepo(in.LinkedRepo)
	return cp
}

type memoryOrderRecord struct {
	lockCh chan struct{}
	order  ClaimOrderSnapshot
	grants []*GrantRecord
}

func newMemoryOrderRecord(order ClaimOrderSnapshot, grants []*GrantRecord) *memoryOrderRecord {
	return &memoryOrderRecord{
		lockCh: make(chan struct{}, 1),
		order:  order,
		grants: grants,
	}
}

func (r *memoryOrderRecord) lock(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case r.lockCh <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (r *memoryOrderRecord) unlock() {
	<-r.lockCh
}

// MemoryClaimStore is a thread-safe in-memory ClaimStore with per-order locking
// that faithfully reproduces SELECT ... FOR UPDATE concurrency semantics for tests
// and single-node deployments.
type MemoryClaimStore struct {
	mu     sync.RWMutex
	orders map[string]*memoryOrderRecord
	Now    func() time.Time
}

func (s *MemoryClaimStore) nowTime() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now().UTC()
}

// NewMemoryClaimStore initializes an empty MemoryClaimStore.
func NewMemoryClaimStore() *MemoryClaimStore {
	return &MemoryClaimStore{orders: make(map[string]*memoryOrderRecord)}
}

// PutOrder seeds or replaces an order and its grants.
func (s *MemoryClaimStore) PutOrder(order ClaimOrderSnapshot, grants []GrantRecord) {
	clonedOrder := cloneOrderSnapshot(order)
	copiedGrants := make([]*GrantRecord, len(grants))
	for i := range grants {
		g := cloneGrantRecord(grants[i])
		copiedGrants[i] = &g
	}
	s.mu.Lock()
	existing, ok := s.orders[order.OrderID]
	if !ok {
		s.orders[order.OrderID] = newMemoryOrderRecord(clonedOrder, copiedGrants)
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()

	_ = existing.lock(context.Background())
	existing.order = clonedOrder
	existing.grants = copiedGrants
	existing.unlock()
}

// SetOrderStatus updates an order's status under its row lock (useful for simulating
// concurrent refunds between Phase 1 and Phase 2).
func (s *MemoryClaimStore) SetOrderStatus(orderID, status string) bool {
	s.mu.RLock()
	rec, ok := s.orders[orderID]
	s.mu.RUnlock()
	if !ok {
		return false
	}
	_ = rec.lock(context.Background())
	rec.order.Status = status
	rec.unlock()
	return true
}

// Snapshot returns a copy of an order and its current grants for assertions.
func (s *MemoryClaimStore) Snapshot(orderID string) (ClaimOrderSnapshot, []GrantRecord, bool) {
	s.mu.RLock()
	rec, ok := s.orders[orderID]
	s.mu.RUnlock()
	if !ok {
		return ClaimOrderSnapshot{}, nil, false
	}
	_ = rec.lock(context.Background())
	defer rec.unlock()
	grants := make([]GrantRecord, len(rec.grants))
	for i, g := range rec.grants {
		grants[i] = cloneGrantRecord(*g)
	}
	return cloneOrderSnapshot(rec.order), grants, true
}

func (s *MemoryClaimStore) GetOrderMetadata(ctx context.Context, orderID string) (json.RawMessage, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	s.mu.RLock()
	rec, ok := s.orders[orderID]
	s.mu.RUnlock()
	if !ok {
		return nil, ErrOrderNotFound
	}
	if err := rec.lock(ctx); err != nil {
		return nil, err
	}
	defer rec.unlock()
	return cloneRawJSON(rec.order.Metadata), nil
}

func (s *MemoryClaimStore) BeginPhase1Lock(ctx context.Context, orderID string) (ClaimPhase1Tx, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	s.mu.RLock()
	rec, ok := s.orders[orderID]
	s.mu.RUnlock()
	if !ok {
		return nil, ErrOrderNotFound
	}
	if err := rec.lock(ctx); err != nil {
		return nil, err
	}
	return &memoryPhase1Tx{rec: rec, origMeta: cloneRawJSON(rec.order.Metadata)}, nil
}

func (s *MemoryClaimStore) BeginPhase2Lock(ctx context.Context, orderID string) (ClaimPhase2Tx, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	s.mu.RLock()
	rec, ok := s.orders[orderID]
	s.mu.RUnlock()
	if !ok {
		return nil, ErrOrderNotFound
	}
	if err := rec.lock(ctx); err != nil {
		return nil, err
	}
	origGrants := make([]GrantRecord, len(rec.grants))
	for i, g := range rec.grants {
		origGrants[i] = cloneGrantRecord(*g)
	}
	return &memoryPhase2Tx{rec: rec, origGrants: origGrants, nowTime: s.nowTime}, nil
}

type memoryPhase1Tx struct {
	rec      *memoryOrderRecord
	origMeta json.RawMessage
	nextMeta json.RawMessage
	done     bool
}

func (tx *memoryPhase1Tx) Order() ClaimOrderSnapshot { return cloneOrderSnapshot(tx.rec.order) }
func (tx *memoryPhase1Tx) SaveClaimMetadata(ctx context.Context, metadata json.RawMessage) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	tx.nextMeta = cloneRawJSON(metadata)
	return nil
}
func (tx *memoryPhase1Tx) Commit(ctx context.Context) error {
	if tx.done {
		return nil
	}
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if tx.nextMeta != nil {
		tx.rec.order.Metadata = cloneRawJSON(tx.nextMeta)
	}
	tx.done = true
	tx.rec.unlock()
	return nil
}
func (tx *memoryPhase1Tx) Rollback(_ context.Context) error {
	if tx.done {
		return nil
	}
	tx.rec.order.Metadata = cloneRawJSON(tx.origMeta)
	tx.done = true
	tx.rec.unlock()
	return nil
}

type memoryPhase2Tx struct {
	rec        *memoryOrderRecord
	origGrants []GrantRecord
	nowTime    func() time.Time
	done       bool
}

func (tx *memoryPhase2Tx) Order() ClaimOrderSnapshot { return cloneOrderSnapshot(tx.rec.order) }

func (tx *memoryPhase2Tx) ListFulfilledRepoGrants(ctx context.Context) ([]GrantRecord, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	var out []GrantRecord
	for _, g := range tx.rec.grants {
		if g.Status == GrantStatusFulfilled && g.BenefitType == BenefitTypeRepo {
			out = append(out, cloneGrantRecord(*g))
		}
	}
	return out, nil
}

func (tx *memoryPhase2Tx) ResetGrantsToPending(ctx context.Context, grantIDs []string) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	set := make(map[string]bool, len(grantIDs))
	for _, id := range grantIDs {
		set[id] = true
	}
	now := tx.nowTime()
	for _, g := range tx.rec.grants {
		if set[g.ID] && g.Status == GrantStatusFulfilled {
			g.Status = GrantStatusPending
			g.UpdatedAt = now
		}
	}
	return nil
}

func (tx *memoryPhase2Tx) ListPendingOrFailedGrants(ctx context.Context) ([]GrantRecord, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	var out []GrantRecord
	for _, g := range tx.rec.grants {
		if g.Status == GrantStatusPending || g.Status == GrantStatusFailed {
			cp := cloneGrantRecord(*g)
			cp.OrderStatus = tx.rec.order.Status
			cp.OrderMetadata = cloneRawJSON(tx.rec.order.Metadata)
			out = append(out, cp)
		}
	}
	return out, nil
}

func (tx *memoryPhase2Tx) UpdateGrantFulfilled(ctx context.Context, grantID string, data json.RawMessage) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	for _, g := range tx.rec.grants {
		if g.ID == grantID {
			g.Status = GrantStatusFulfilled
			g.LastError = nil
			g.FulfillmentData = cloneRawJSON(data)
			g.UpdatedAt = tx.nowTime()
			return nil
		}
	}
	return ErrGrantNotFound
}

func (tx *memoryPhase2Tx) UpdateGrantFailed(ctx context.Context, grantID, status, errMsg string, data json.RawMessage) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	for _, g := range tx.rec.grants {
		if g.ID == grantID {
			g.Status = status
			msg := errMsg
			g.LastError = &msg
			g.RetryCount++
			g.UpdatedAt = tx.nowTime()
			if len(data) > 0 {
				g.FulfillmentData = cloneRawJSON(data)
			}
			return nil
		}
	}
	return ErrGrantNotFound
}

func (tx *memoryPhase2Tx) CountUnfulfilledRepoGrants(ctx context.Context) (int, error) {
	if ctx != nil && ctx.Err() != nil {
		return 0, ctx.Err()
	}
	count := 0
	for _, g := range tx.rec.grants {
		if g.BenefitType == BenefitTypeRepo && (g.Status == GrantStatusPending || g.Status == GrantStatusFailed) {
			count++
		}
	}
	return count, nil
}

func (tx *memoryPhase2Tx) Commit(ctx context.Context) error {
	if tx.done {
		return nil
	}
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	tx.done = true
	tx.rec.unlock()
	return nil
}

func (tx *memoryPhase2Tx) Rollback(_ context.Context) error {
	if tx.done {
		return nil
	}
	restored := make([]*GrantRecord, len(tx.origGrants))
	for i := range tx.origGrants {
		cp := cloneGrantRecord(tx.origGrants[i])
		restored[i] = &cp
	}
	tx.rec.grants = restored
	tx.done = true
	tx.rec.unlock()
	return nil
}
