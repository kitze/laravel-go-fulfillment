package fulfillment

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
)

const (
	// DefaultLicenseValidatePath is the API route path when MountLicenseValidateRoute is true.
	DefaultLicenseValidatePath = "/license/validate"
	// DefaultPurchaseAccessPath is the API route path for purchase access cookie exchange.
	DefaultPurchaseAccessPath = "/purchases/{orderId}/access"
	// DefaultPurchaseClaimPath is the API route path for 2-phase FOR UPDATE purchase claiming.
	DefaultPurchaseClaimPath = "/purchases/{orderId}/claim"
)

// Config configures the Laravel for Go fulfillment package.
type Config struct {
	// GitHubFulfillmentToken is the fallback server PAT (env: GITHUB_FULFILLMENT_TOKEN).
	// Only used for targets whose owner/org is listed in AllowedServerTokenOwners.
	GitHubFulfillmentToken string
	// AllowedServerTokenOwners restricts GitHubFulfillmentToken to explicitly allowlisted
	// GitHub owner/org names (env: GITHUB_FULFILLMENT_ALLOWED_OWNERS, comma-separated).
	// Empty list fails closed so seller-configured repos cannot escalate to the server token.
	AllowedServerTokenOwners []string
	// GitHubAPIBaseURL optionally overrides https://api.github.com.
	GitHubAPIBaseURL string
	// DiscordBotToken configures the Discord REST API v10 client (env: DISCORD_BOT_TOKEN).
	DiscordBotToken string
	// DiscordAPIBaseURL optionally overrides https://discord.com/api/v10.
	DiscordAPIBaseURL string
	// HTTPClient overrides the shared HTTP client for GitHub, Discord, and license webhooks.
	HTTPClient *http.Client

	// Store & provider hooks (defaulting to in-memory stores when nil).
	LicenseStore      LicenseKeyStore
	Credentials       CredentialProvider
	Entitlements      EntitlementSource
	OnDeliveryFailure func(ctx context.Context, ev DeliveryFailureEvent)

	// Claim configures bearer claim tokens and optional 2-phase purchase claim routes.
	Claim         ClaimConfig
	ClaimStore    ClaimStore
	ClaimIdentity ClaimIdentityResolver

	// MountLicenseValidateRoute mounts GET/POST/OPTIONS /api<LicenseValidatePath>.
	MountLicenseValidateRoute bool
	LicenseValidatePath       string

	// MountClaimRoutes mounts GET /api<PurchaseAccessPath> and POST /api<PurchaseClaimPath>
	// when ClaimStore and ClaimIdentity are provided.
	MountClaimRoutes   bool
	PurchaseAccessPath string
	PurchaseClaimPath  string
}

// Package integrates the fulfillment Engine, GitHubClient, DiscordClient, and
// optional claim/license HTTP routes into a Laravel for Go application.
type Package struct {
	configure    []func(*Config)
	cfg          Config
	engine       *Engine
	claimHandler *ClaimHandler
}

// New creates a new fulfillment Laravel package.
func New(configure ...func(*Config)) *Package {
	return &Package{configure: configure}
}

// Register initializes the fulfillment Engine and registers *Package, *Engine,
// *GitHubClient, and *DiscordClient into Laravel's service container.
func (p *Package) Register(app *laravel.Registrar) error {
	env := app.Env()
	cfg := Config{
		GitHubFulfillmentToken:   env.String("GITHUB_FULFILLMENT_TOKEN", ""),
		AllowedServerTokenOwners: parseCommaList(env.String("GITHUB_FULFILLMENT_ALLOWED_OWNERS", "")),
		GitHubAPIBaseURL:         env.String("GITHUB_API_BASE_URL", ""),
		DiscordBotToken:          env.String("DISCORD_BOT_TOKEN", ""),
		DiscordAPIBaseURL:        env.String("DISCORD_API_BASE_URL", ""),
		Claim: ClaimConfig{
			Secret: firstNonEmpty(
				env.String("FULFILLMENT_CLAIM_SECRET", ""),
				env.String("BETTER_AUTH_SECRET", ""),
				env.String("APP_KEY", ""),
			),
			AppURL:       env.String("APP_URL", ""),
			TokenPrefix:  DefaultClaimTokenPrefix,
			CookiePrefix: DefaultClaimCookiePrefix,
			MetadataKey:  DefaultClaimMetadataKey,
			CookieMaxAge: DefaultClaimCookieMaxAge,
		},
		LicenseValidatePath: DefaultLicenseValidatePath,
		PurchaseAccessPath:  DefaultPurchaseAccessPath,
		PurchaseClaimPath:   DefaultPurchaseClaimPath,
	}

	for _, fn := range p.configure {
		if fn != nil {
			fn(&cfg)
		}
	}

	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	licStore := cfg.LicenseStore
	if licStore == nil {
		licStore = NewMemoryLicenseKeyStore()
	}

	gh := &GitHubClient{
		APIBaseURL: cfg.GitHubAPIBaseURL,
		HTTPClient: hc,
	}
	disc := &DiscordClient{
		BotToken:   cfg.DiscordBotToken,
		APIBaseURL: cfg.DiscordAPIBaseURL,
		HTTPClient: hc,
	}
	eng := &Engine{
		GitHub:                   gh,
		Discord:                  disc,
		LicenseStore:             licStore,
		Credentials:              cfg.Credentials,
		Entitlements:             cfg.Entitlements,
		FulfillmentToken:         cfg.GitHubFulfillmentToken,
		AllowedServerTokenOwners: cfg.AllowedServerTokenOwners,
		HTTPClient:               hc,
		OnDeliveryFailure:        cfg.OnDeliveryFailure,
	}

	if cfg.MountClaimRoutes && (cfg.ClaimStore == nil || cfg.ClaimIdentity == nil) {
		return errors.New("fulfillment: MountClaimRoutes requires both ClaimStore and ClaimIdentity")
	}

	p.cfg = cfg
	p.engine = eng
	if cfg.ClaimStore != nil {
		p.claimHandler = &ClaimHandler{
			Engine:   eng,
			Store:    cfg.ClaimStore,
			Identity: cfg.ClaimIdentity,
			Config:   cfg.Claim,
		}
	}

	app.Services(p)
	app.Services(eng)
	app.Services(gh)
	app.Services(disc)
	if p.claimHandler != nil {
		app.Services(p.claimHandler)
	}

	if cfg.MountLicenseValidateRoute {
		path := normalizeRoutePath(cfg.LicenseValidatePath, DefaultLicenseValidatePath)
		h := NewLicenseValidateWebHandler(eng)
		app.API(func(route *routing.Router, _ *config.Config) {
			route.Get(path, h).Name("fulfillment.license.validate.get")
			route.Post(path, h).Name("fulfillment.license.validate.post")
			route.Options(path, h).Name("fulfillment.license.validate.options")
		})
	}

	if cfg.MountClaimRoutes && p.claimHandler != nil {
		accessPath := normalizeRoutePath(cfg.PurchaseAccessPath, DefaultPurchaseAccessPath)
		claimPath := normalizeRoutePath(cfg.PurchaseClaimPath, DefaultPurchaseClaimPath)
		ch := p.claimHandler
		app.API(func(route *routing.Router, _ *config.Config) {
			route.Get(accessPath, ch.AccessWebHandler()).Name("fulfillment.purchase.access")
			route.Post(claimPath, ch.ClaimWebHandler()).Name("fulfillment.purchase.claim")
		})
	}

	return nil
}

// Engine returns the registered *Engine.
func (p *Package) Engine() *Engine { return p.engine }

// ClaimHandler returns the configured *ClaimHandler (or nil if ClaimStore was not supplied).
func (p *Package) ClaimHandler() *ClaimHandler { return p.claimHandler }

// Config returns the active package configuration.
func (p *Package) Config() Config { return p.cfg }

// From returns the registered *Package from ctx.
func From(ctx context.Context) *Package {
	return laravel.ServicesOf[*Package](ctx)
}

// EngineFrom returns the registered *Engine from ctx.
func EngineFrom(ctx context.Context) *Engine {
	return laravel.ServicesOf[*Engine](ctx)
}

// GitHubFrom returns the registered *GitHubClient from ctx.
func GitHubFrom(ctx context.Context) *GitHubClient {
	return laravel.ServicesOf[*GitHubClient](ctx)
}

// DiscordFrom returns the registered *DiscordClient from ctx.
func DiscordFrom(ctx context.Context) *DiscordClient {
	return laravel.ServicesOf[*DiscordClient](ctx)
}

func normalizeRoutePath(p, fallback string) string {
	t := strings.TrimSpace(p)
	if t == "" {
		t = fallback
	}
	if !strings.HasPrefix(t, "/") {
		t = "/" + t
	}
	return t
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func parseCommaList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}
