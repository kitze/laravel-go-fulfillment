# laravel-go-fulfillment

[![Go Reference](https://pkg.go.dev/badge/github.com/kitze/laravel-go-fulfillment.svg)](https://pkg.go.dev/github.com/kitze/laravel-go-fulfillment)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Digital benefit delivery and revocation engine for Laravel for Go: GitHub repository & organization (`*`) invitations with live credential preflight and shared-seat protection (`ReposHeldElsewhere`), Discord invites/roles/DM/kick, license key pools/generation/activation, download limit enforcement, and HMAC-SHA256 bearer purchase claim tokens + 2-phase `FOR UPDATE` claim handlers.

Built for [Laravel for Go (`go.laravel.com`)](https://go.laravel.com).

## Installation

```bash
go get github.com/kitze/laravel-go-fulfillment
```

## Key Features

- **GitHub repo & organization (`*`) fulfillment:** Normalizes single-repo and wildcard organization (`"*"`) targets, runs live admin/scope credential preflight (`CheckRepoAdmin` / `CheckOrgAdmin`) across seller OAuth tokens and fallback PATs, tracks `AlreadyHadAccess` so pre-existing collaborators are never kicked, and protects shared seats on refund via `ReposHeldElsewhere`.
- **Discord REST API v10 client:** Creates single-use 1-hour channel invites, checks guild membership, assigns/removes roles, sends welcome DMs, and optionally kicks members on revocation.
- **License key pools, generator & device activations:** Supports `pool`, `generated` (crypto/rand with collision retry), and `webhook` issuance, plus atomic device activate/validate/deactivate and public CORS-enabled validation handlers (`GET`/`POST`/`OPTIONS`).
- **Download limit & expiry enforcement:** `CheckDownloadAllowance` and `AuthorizeDownload` enforce grant status, expiry timestamps, and `downloadLimit` before minting presigned download URLs.
- **HMAC-SHA256 bearer purchase claim tokens & 2-phase `FOR UPDATE` claim engine:** Exchanges signed email access links for HttpOnly `SameSite=Lax` claim cookies, validates CSRF `Origin`, binds buyer ownership under a Phase 1 `FOR UPDATE` lock before calling GitHub, and refreshes stale (`>7d`) or failed invites under Phase 2 `FOR UPDATE`.
- **Laravel for Go integration:** Drop-in `fulfillment.New(...)` package registering `*Engine`, `*GitHubClient`, `*DiscordClient`, and optional public license validation and purchase claim routes.

## Quick Start

### Digital Benefit Delivery & Shared-Seat Protected Revocation

```go
eng := fulfillment.NewEngine()
eng.FulfillmentToken = os.Getenv("GITHUB_FULFILLMENT_TOKEN")
eng.Discord.BotToken = os.Getenv("DISCORD_BOT_TOKEN")

// Deliver a GitHub repo + organization benefit
res := eng.FulfillBenefit(ctx, grant, fulfillment.FulfillmentContext{
	SellerUserID: sellerID,
})

// Revoke on refund — skips any repo/org held via another active entitlement
keepRepos, _ := fulfillment.ReposHeldElsewhere(ctx, entitlementStore, grant)
ok, errMsg := eng.RevokeBenefit(ctx, grant, fulfillment.FulfillmentContext{
	SellerUserID: sellerID,
	KeepRepos:    keepRepos,
})
```

### Download Limit Enforcement

```go
authRes, err := fulfillment.AuthorizeDownload(ctx, grantState, file, s3Signer, 3600, time.Now())
if errors.Is(err, fulfillment.ErrDownloadLimitReached) {
	// Return 403 Forbidden
}
```

### Laravel for Go Integration

```go
package bootstrap

import (
	"github.com/kitze/laravel-go-fulfillment"
	laravel "go.laravel.com"
)

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			fulfillment.New(func(cfg *fulfillment.Config) {
				cfg.MountLicenseValidateRoute = true
				cfg.MountClaimRoutes = true
				cfg.ClaimStore = myPostgresClaimStore
				cfg.ClaimIdentity = mySessionIdentityResolver
			}),
		},
	}
}

// Retrieve inside any handler:
// eng := fulfillment.EngineFrom(r.Context())
```

## API Overview

| Area | Exports |
| --- | --- |
| Delivery & Revocation | `Engine`, `NewEngine`, `FulfillBenefit`, `RevokeBenefit`, `ResolveRepoAdminCredential`, `GrantRecord`, `FulfillmentContext`, `FulfillmentResult`, `RetryDelay`, `IsDueForRetry` |
| GitHub & Shared Seats | `GitHubClient`, `GitHubAPIError`, `CredentialProvider`, `NormalizeGitHubTarget`, `ValidateRepoBenefitConfig`, `RepoGrantNeedsRefresh`, `EntitlementSource`, `ReposHeldElsewhere`, `ComputeReposHeldElsewhere` |
| Discord | `DiscordClient` (`CreateInvite`, `CheckUserInServer`, `AssignRole`, `RemoveRole`, `KickMember`, `SendWelcomeDM`) |
| License Keys | `LicenseKeyStore`, `MemoryLicenseKeyStore`, `GenerateRandomKey`, `GenerateBatchKeys`, `ParseLicenseKeyList`, `HashClientIP`, `NewLicenseValidateHTTPHandler`, `NewLicenseValidateWebHandler` |
| Download Limits | `DownloadSigner`, `CheckDownloadAllowance`, `RecordDownload`, `AuthorizeDownload`, `ErrDownloadUnavailable`, `ErrDownloadExpired`, `ErrDownloadLimitReached` |
| Bearer Claims & 2-Phase Lock | `CreateClaimToken`, `VerifyClaimToken`, `ClaimCookieName`, `ReadPurchaseClaim`, `CanClaimPurchase`, `HasPurchaseAccess`, `ClaimStore`, `ClaimPhase1Tx`, `ClaimPhase2Tx`, `MemoryClaimStore`, `ClaimHandler` |
| Laravel Package | `New`, `Package`, `Config`, `From`, `EngineFrom`, `GitHubFrom`, `DiscordFrom` |

## Verification

```bash
go vet ./...
go test -race -count=1 ./...
```

## License

MIT — see [LICENSE](LICENSE).
