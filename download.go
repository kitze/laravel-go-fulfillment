package fulfillment

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

var (
	// ErrDownloadUnavailable indicates a download grant is not currently fulfilled.
	ErrDownloadUnavailable = errors.New("fulfillment: this download is not currently available")
	// ErrDownloadExpired indicates a download grant has passed its expiration timestamp.
	ErrDownloadExpired = errors.New("fulfillment: this download has expired")
	// ErrDownloadLimitReached indicates a download grant has exhausted its configured downloadLimit.
	ErrDownloadLimitReached = errors.New("fulfillment: download limit reached")
	// ErrDownloadSignerMissing indicates no DownloadSigner was supplied.
	ErrDownloadSignerMissing = errors.New("fulfillment: download URL signer is not configured")
)

// DefaultDownloadURLExpirySeconds is the default presigned URL TTL (1 hour).
const DefaultDownloadURLExpirySeconds = 3600

// DownloadSigner generates short-lived presigned download URLs (e.g. S3/R2).
type DownloadSigner interface {
	SignDownloadURL(ctx context.Context, s3Key string, expiresInSeconds int, filename string) (string, error)
}

// DownloadSignerFunc adapts a function to DownloadSigner.
type DownloadSignerFunc func(ctx context.Context, s3Key string, expiresInSeconds int, filename string) (string, error)

func (f DownloadSignerFunc) SignDownloadURL(ctx context.Context, s3Key string, expiresInSeconds int, filename string) (string, error) {
	return f(ctx, s3Key, expiresInSeconds, filename)
}

// ReadDownloadFulfillment decodes DownloadFulfillmentData from raw grant JSON.
func ReadDownloadFulfillment(raw json.RawMessage) *DownloadFulfillmentData {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var data DownloadFulfillmentData
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil
	}
	return &data
}

// CheckDownloadAllowance enforces grant status, expiration, and downloadLimit.
// Returns the current download count on success, or ErrDownloadUnavailable /
// ErrDownloadExpired / ErrDownloadLimitReached if blocked.
func CheckDownloadAllowance(status string, expiresAt *time.Time, cfg DownloadBenefitConfig, data *DownloadFulfillmentData, now time.Time) (currentCount int, err error) {
	if status != GrantStatusFulfilled {
		return 0, ErrDownloadUnavailable
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if expiresAt != nil && now.UTC().After(*expiresAt) {
		return 0, ErrDownloadExpired
	}
	if data != nil && data.DownloadCount > 0 {
		currentCount = data.DownloadCount
	}
	if cfg.DownloadLimit != nil && *cfg.DownloadLimit > 0 && currentCount >= *cfg.DownloadLimit {
		return currentCount, ErrDownloadLimitReached
	}
	return currentCount, nil
}

// RecordDownload increments DownloadCount and updates LastDownloadAt cleanly
// while preserving the original FulfilledAt timestamp.
func RecordDownload(prev *DownloadFulfillmentData, now time.Time) DownloadFulfillmentData {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := now.UTC().Format(time.RFC3339Nano)
	out := DownloadFulfillmentData{
		Type:           BenefitTypeDownload,
		FulfilledAt:    nowStr,
		DownloadCount:  1,
		LastDownloadAt: nowStr,
	}
	if prev != nil {
		if strings.TrimSpace(prev.FulfilledAt) != "" {
			out.FulfilledAt = prev.FulfilledAt
		}
		if prev.DownloadCount > 0 {
			out.DownloadCount = prev.DownloadCount + 1
		}
	}
	return out
}

// DownloadGrantState holds the state needed to authorize a download attempt.
type DownloadGrantState struct {
	GrantID         string
	Status          string
	ExpiresAt       *time.Time
	Config          DownloadBenefitConfig
	FulfillmentData json.RawMessage
}

// DownloadAuthorizationResult is returned by AuthorizeDownload.
type DownloadAuthorizationResult struct {
	URL                    string                  `json:"url"`
	Filename               string                  `json:"filename"`
	ExpiresIn              int                     `json:"expiresIn"`
	DownloadCount          int                     `json:"downloadCount"`
	Remaining              *int                    `json:"remaining,omitempty"`
	UpdatedFulfillmentData DownloadFulfillmentData `json:"updatedFulfillmentData"`
}

// AuthorizeDownload validates status, expiry, and downloadLimit, mints a signed
// URL via signer, and returns the updated DownloadFulfillmentData for persistence.
func AuthorizeDownload(
	ctx context.Context,
	grant DownloadGrantState,
	file DownloadBenefitFile,
	signer DownloadSigner,
	expiresInSeconds int,
	now time.Time,
) (*DownloadAuthorizationResult, error) {
	if signer == nil {
		return nil, ErrDownloadSignerMissing
	}
	if expiresInSeconds <= 0 {
		expiresInSeconds = DefaultDownloadURLExpirySeconds
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	prev := ReadDownloadFulfillment(grant.FulfillmentData)
	if _, err := CheckDownloadAllowance(grant.Status, grant.ExpiresAt, grant.Config, prev, now); err != nil {
		return nil, err
	}

	signedURL, err := signer.SignDownloadURL(ctx, file.S3Key, expiresInSeconds, file.Filename)
	if err != nil {
		return nil, err
	}

	updated := RecordDownload(prev, now)
	res := &DownloadAuthorizationResult{
		URL:                    signedURL,
		Filename:               file.Filename,
		ExpiresIn:              expiresInSeconds,
		DownloadCount:          updated.DownloadCount,
		UpdatedFulfillmentData: updated,
	}
	if grant.Config.DownloadLimit != nil && *grant.Config.DownloadLimit > 0 {
		rem := max(0, *grant.Config.DownloadLimit-updated.DownloadCount)
		res.Remaining = &rem
	}
	return res, nil
}
