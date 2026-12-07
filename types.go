// Package fulfillment provides a digital benefit delivery and revocation engine
// covering GitHub repository & organization ("*") invitations with live admin
// credential preflight and shared-seat protection (ReposHeldElsewhere), Discord
// invites/roles/DM/kick, license key pools/generation/activation, download limit
// enforcement, HMAC-SHA256 bearer purchase claim tokens & 2-phase FOR UPDATE
// claim handlers, and Laravel for Go package integration.
package fulfillment

import (
	"encoding/json"
	"math"
	"time"
)

// Canonical benefit types supported by Engine.
const (
	BenefitTypeRepo       = "repo"
	BenefitTypeDiscord    = "discord"
	BenefitTypeLicenseKey = "license_key"
	BenefitTypeDownload   = "download"
	BenefitTypeText       = "text"
	BenefitTypeURL        = "url"
)

// Canonical benefit grant lifecycle statuses.
const (
	GrantStatusPending   = "pending"
	GrantStatusFulfilled = "fulfilled"
	GrantStatusFailed    = "failed"
	GrantStatusRevoked   = "revoked"
)

// MaxAutoRetries bounds automatic retry attempts for transient fulfillment errors.
const MaxAutoRetries = 6

// RetryDelay returns exponential backoff before retry n (1-based):
// 5, 10, 20, 40, 80, 160 minutes.
func RetryDelay(retryCount int) time.Duration {
	exp := math.Pow(2, float64(max(0, retryCount-1)))
	return time.Duration(5*exp) * time.Minute
}

// IsDueForRetry reports whether a pending grant with a prior transient error is
// due for its next automatic retry at now.
func IsDueForRetry(status string, lastError *string, retryCount int, updatedAt, now time.Time) bool {
	return status == GrantStatusPending &&
		lastError != nil &&
		retryCount > 0 &&
		retryCount <= MaxAutoRetries &&
		now.Sub(updatedAt) >= RetryDelay(retryCount)
}

// --- Benefit Configuration Types ---

// RepoBenefitTarget configures a single GitHub repository or organization ("*") target.
type RepoBenefitTarget struct {
	Owner      string  `json:"owner"`
	Repo       string  `json:"repo,omitempty"`
	Type       string  `json:"type,omitempty"` // "Repo" | "Organization"
	Kind       string  `json:"kind,omitempty"` // legacy alias
	Permission string  `json:"permission,omitempty"`
	Role       string  `json:"role,omitempty"`
	TeamIDs    []int64 `json:"teamIds,omitempty"`
}

// RepoBenefitConfig configures a GitHub repository/organization access benefit.
type RepoBenefitConfig struct {
	Type            string              `json:"type"`
	Repos           []RepoBenefitTarget `json:"repos"`
	RequireUsername bool                `json:"requireUsername"`
}

// DiscordBenefitConfig configures a Discord server invite, role, DM, and kick benefit.
type DiscordBenefitConfig struct {
	Type            string   `json:"type"`
	ServerID        string   `json:"serverId"`
	InviteChannelID string   `json:"inviteChannelId,omitempty"`
	Roles           []string `json:"roles,omitempty"`
	WelcomeMessage  string   `json:"welcomeMessage,omitempty"`
	KickOnRevoke    bool     `json:"kickOnRevoke,omitempty"`
}

// LicenseKeyGenerationConfig configures on-demand random license key generation.
type LicenseKeyGenerationConfig struct {
	Pattern string `json:"pattern"`
	Charset string `json:"charset"`
	Prefix  string `json:"prefix,omitempty"`
}

// LicenseKeyWebhookConfig configures external webhook license key issuance.
type LicenseKeyWebhookConfig struct {
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
}

// LicenseKeyBenefitConfig configures a pool, generated, or webhook license key benefit.
type LicenseKeyBenefitConfig struct {
	Type              string                      `json:"type"`
	KeySource         string                      `json:"keySource"` // "pool" | "generated" | "webhook"
	PoolID            string                      `json:"poolId,omitempty"`
	Generation        *LicenseKeyGenerationConfig `json:"generation,omitempty"`
	Webhook           *LicenseKeyWebhookConfig    `json:"webhook,omitempty"`
	ActivationLimit   int                         `json:"activationLimit"`
	ExpiryDays        *int                        `json:"expiryDays,omitempty"`
	ActivationWebhook string                      `json:"activationWebhook,omitempty"`
}

// TextBenefitConfig configures an immediate text/secret delivery benefit.
type TextBenefitConfig struct {
	Type        string `json:"type"`
	Title       string `json:"title"`
	Content     string `json:"content"`
	Collapsible bool   `json:"collapsible,omitempty"`
}

// URLBenefitLink is a single link inside a URLBenefitConfig.
type URLBenefitLink struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	URL         string `json:"url"`
	Description string `json:"description,omitempty"`
	Password    string `json:"password,omitempty"`
}

// URLBenefitConfig configures an immediate link-bundle benefit.
type URLBenefitConfig struct {
	Type  string           `json:"type"`
	Links []URLBenefitLink `json:"links"`
}

// DownloadBenefitFile describes a downloadable file attached to a download benefit.
type DownloadBenefitFile struct {
	ID        string `json:"id"`
	Filename  string `json:"filename"`
	S3Key     string `json:"s3Key"`
	SizeBytes int64  `json:"sizeBytes"`
	MimeType  string `json:"mimeType"`
	Version   string `json:"version,omitempty"`
}

// DownloadBenefitConfig configures a digital file download benefit with optional limits/expiry.
type DownloadBenefitConfig struct {
	Type          string                `json:"type"`
	Files         []DownloadBenefitFile `json:"files"`
	DownloadLimit *int                  `json:"downloadLimit,omitempty"`
	ExpiryDays    *int                  `json:"expiryDays,omitempty"`
}

// --- Fulfillment Data Payloads ---

// RepoInviteRecord tracks one GitHub repository or organization invitation.
type RepoInviteRecord struct {
	Owner            string `json:"owner"`
	Repo             string `json:"repo"`
	TargetType       string `json:"targetType,omitempty"`
	Status           string `json:"status"` // "pending" | "accepted" | "failed"
	InvitedAt        string `json:"invitedAt"`
	AcceptedAt       string `json:"acceptedAt,omitempty"`
	AlreadyHadAccess bool   `json:"alreadyHadAccess,omitempty"`
	Error            string `json:"error,omitempty"`
}

// RepoFulfillmentData records the persisted fulfillment result for a repo benefit.
type RepoFulfillmentData struct {
	Type           string             `json:"type"`
	GithubUsername string             `json:"githubUsername"`
	Invites        []RepoInviteRecord `json:"invites"`
}

// DiscordFulfillmentData records the persisted fulfillment result for a Discord benefit.
type DiscordFulfillmentData struct {
	Type               string   `json:"type"`
	DiscordUserID      string   `json:"discordUserId,omitempty"`
	InviteURL          string   `json:"inviteUrl,omitempty"`
	InviteCode         string   `json:"inviteCode,omitempty"`
	InviteCreatedAt    string   `json:"inviteCreatedAt,omitempty"`
	JoinedAt           string   `json:"joinedAt,omitempty"`
	RolesAssigned      []string `json:"rolesAssigned"`
	WelcomeMessageSent bool     `json:"welcomeMessageSent"`
}

// LicenseKeyFulfillmentData records an assigned license key on a grant.
type LicenseKeyFulfillmentData struct {
	Type            string `json:"type"`
	LicenseKeyID    string `json:"licenseKeyId"`
	Key             string `json:"key"`
	AssignedAt      string `json:"assignedAt"`
	ExpiresAt       string `json:"expiresAt,omitempty"`
	ActivationLimit int    `json:"activationLimit"`
}

// TextFulfillmentData records fulfillment of a text benefit.
type TextFulfillmentData struct {
	Type        string `json:"type"`
	FulfilledAt string `json:"fulfilledAt"`
}

// URLFulfillmentData records fulfillment of a URL benefit.
type URLFulfillmentData struct {
	Type        string `json:"type"`
	FulfilledAt string `json:"fulfilledAt"`
}

// DownloadFulfillmentData records download counts and timestamps on a download grant.
type DownloadFulfillmentData struct {
	Type           string `json:"type"`
	FulfilledAt    string `json:"fulfilledAt"`
	DownloadCount  int    `json:"downloadCount"`
	LastDownloadAt string `json:"lastDownloadAt,omitempty"`
}

// GrantRecord represents a benefit grant joined with its benefit config, buyer
// identities, and optional linked repository/org context.
type GrantRecord struct {
	ID              string
	BenefitID       string
	OrderID         string
	BuyerID         string
	Status          string
	FulfillmentData json.RawMessage
	LastError       *string
	RetryCount      int
	ExpiresAt       *time.Time
	RevokedAt       *time.Time
	CreatedAt       time.Time
	UpdatedAt       time.Time

	BenefitType   string
	BenefitName   string
	BenefitConfig json.RawMessage

	BuyerEmail          string
	BuyerGithubUsername string
	BuyerDiscordID      string

	OrderStatus   string
	OrderMetadata json.RawMessage

	LinkedRepo *LinkedRepoContext
}

// FulfillmentContext carries per-call credential overrides, linked-repo context,
// and shared-seat protection sets (KeepRepos).
type FulfillmentContext struct {
	SellerUserID      string
	GitHubAccessToken string
	FulfillmentToken  string
	LinkedRepo        *LinkedRepoContext
	// KeepRepos maps lowercased "owner/repo" or "org/*" keys that MUST NOT be
	// revoked because the user still holds access through another entitlement.
	// When nil and Engine.Entitlements is set, Engine automatically populates it
	// via ReposHeldElsewhere.
	KeepRepos map[string]bool
}

// FulfillmentResult captures the outcome of FulfillBenefit.
type FulfillmentResult struct {
	Success   bool
	Data      any
	Error     string
	Retryable bool
}

// DeliveryFailureEvent is passed to Engine.OnDeliveryFailure when a grant fails.
type DeliveryFailureEvent struct {
	GrantID   string
	OrderID   string
	BenefitID string
	Provider  string
	Error     string
	Retryable bool
}

// LicenseActivationRecord tracks a single device activation on a license key.
type LicenseActivationRecord struct {
	ID            string `json:"id"`
	InstanceID    string `json:"instanceId"`
	InstanceName  string `json:"instanceName,omitempty"`
	IPAddress     string `json:"ipAddress,omitempty"`
	UserAgent     string `json:"userAgent,omitempty"`
	ActivatedAt   string `json:"activatedAt"`
	DeactivatedAt string `json:"deactivatedAt,omitempty"`
}

// LicenseValidationResult is returned by Engine.ValidateLicenseKey.
type LicenseValidationResult struct {
	Valid            bool    `json:"valid"`
	Activated        *bool   `json:"activated,omitempty"`
	ExpiresAt        *string `json:"expiresAt,omitempty"`
	ActivationsUsed  *int    `json:"activationsUsed,omitempty"`
	ActivationsLimit *int    `json:"activationsLimit,omitempty"`
	Error            string  `json:"error,omitempty"`
}
