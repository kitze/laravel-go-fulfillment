package fulfillment

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Engine executes digital benefit delivery, revocation (with live GitHub
// credential preflight and shared-seat protection), and license validation/activation.
type Engine struct {
	GitHub                   *GitHubClient
	Discord                  *DiscordClient
	LicenseStore             LicenseKeyStore
	Credentials              CredentialProvider
	Entitlements             EntitlementSource
	FulfillmentToken         string
	AllowedServerTokenOwners []string
	HTTPClient               *http.Client
	Now                      func() time.Time
	OnDeliveryFailure        func(ctx context.Context, ev DeliveryFailureEvent)
}

// NewEngine constructs an Engine with default GitHub, Discord, and in-memory license stores.
func NewEngine() *Engine {
	hc := &http.Client{Timeout: 15 * time.Second}
	return &Engine{
		GitHub:       &GitHubClient{HTTPClient: hc},
		Discord:      &DiscordClient{HTTPClient: hc},
		LicenseStore: NewMemoryLicenseKeyStore(),
		HTTPClient:   hc,
	}
}

func (e *Engine) nowTime() time.Time {
	if e != nil && e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

func (e *Engine) httpClient() *http.Client {
	if e != nil && e.HTTPClient != nil {
		return e.HTTPClient
	}
	return &http.Client{Timeout: 15 * time.Second}
}

func (e *Engine) githubClient() *GitHubClient {
	if e != nil && e.GitHub != nil {
		return e.GitHub
	}
	return &GitHubClient{HTTPClient: e.httpClient()}
}

func (e *Engine) serverTokenAllowedForTargets(targets []NormalizedGitHubTarget) bool {
	if len(targets) == 0 || len(e.AllowedServerTokenOwners) == 0 {
		return false
	}
	allowed := make(map[string]bool, len(e.AllowedServerTokenOwners))
	for _, owner := range e.AllowedServerTokenOwners {
		if norm := strings.ToLower(strings.TrimSpace(owner)); norm != "" {
			allowed[norm] = true
		}
	}
	if len(allowed) == 0 {
		return false
	}
	for _, t := range targets {
		owner := strings.ToLower(strings.TrimSpace(t.Owner))
		if owner == "" || !allowed[owner] {
			return false
		}
	}
	return true
}

func (e *Engine) listCredentialCandidates(ctx context.Context, fctx FulfillmentContext, targets []NormalizedGitHubTarget) ([]CredentialCandidate, error) {
	var out []CredentialCandidate
	add := func(src, tok string) {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			return
		}
		for _, c := range out {
			if c.Token == tok {
				return
			}
		}
		out = append(out, CredentialCandidate{Source: src, Token: tok})
	}

	add("context", fctx.GitHubAccessToken)
	var credLookupErr error
	if e.Credentials != nil && strings.TrimSpace(fctx.SellerUserID) != "" {
		if creds, err := e.Credentials.ListGitHubCredentials(ctx, fctx.SellerUserID); err == nil {
			for _, c := range creds {
				src := strings.TrimSpace(c.Source)
				if src == "" {
					src = "seller-oauth"
				}
				add(src, c.Token)
			}
		} else {
			credLookupErr = err
		}
	}
	if e.serverTokenAllowedForTargets(targets) {
		serverTok := fctx.FulfillmentToken
		if strings.TrimSpace(serverTok) == "" {
			serverTok = e.FulfillmentToken
		}
		add("fulfillment-token", serverTok)
	}
	return out, credLookupErr
}

// ResolveRepoAdminCredential runs a live GitHub admin preflight check across
// candidate tokens (explicit context token -> seller OAuth credentials ->
// server GITHUB_FULFILLMENT_TOKEN when all target owners are in AllowedServerTokenOwners)
// for every unique repo and organization target.
func (e *Engine) ResolveRepoAdminCredential(ctx context.Context, fctx FulfillmentContext, targets []NormalizedGitHubTarget) (token string, source string, errMsg string) {
	token, source, errMsg, _ = e.resolveRepoAdminCredential(ctx, fctx, targets)
	return token, source, errMsg
}

func (e *Engine) resolveRepoAdminCredential(ctx context.Context, fctx FulfillmentContext, targets []NormalizedGitHubTarget) (token string, source string, errMsg string, retryable bool) {
	candidates, credLookupErr := e.listCredentialCandidates(ctx, fctx, targets)
	if len(candidates) == 0 {
		if credLookupErr != nil {
			return "", "", fmt.Sprintf("Failed to load seller GitHub credentials: %s", credLookupErr.Error()), true
		}
		return "", "", "No seller GitHub credential: seller must connect GitHub or configure an allowed owner for GITHUB_FULFILLMENT_TOKEN", false
	}

	seen := make(map[string]bool)
	unique := make([]NormalizedGitHubTarget, 0, len(targets))
	hasOrg := false
	for _, t := range targets {
		key := RepoKey(t.Owner, t.Repo)
		if t.Kind == "organization" {
			key = OrgKey(t.Owner)
			hasOrg = true
		}
		if !seen[key] {
			seen[key] = true
			unique = append(unique, t)
		}
	}

	gh := e.githubClient()
	var failures []string
	transient := credLookupErr != nil
	for _, cand := range candidates {
		failure := ""
		for _, target := range unique {
			var res RepoAdminCheckResult
			var err error
			if target.Kind == "organization" {
				res, err = gh.CheckOrgAdmin(ctx, cand.Token, target.Owner)
			} else {
				res, err = gh.CheckRepoAdmin(ctx, cand.Token, target.Owner, target.Repo)
			}
			if err != nil {
				transient = true
				failure = fmt.Sprintf("%s: %s", cand.Source, err.Error())
				break
			}
			if !res.OK {
				if res.Status == http.StatusRequestTimeout || res.Status == http.StatusTooManyRequests || res.Status >= http.StatusInternalServerError {
					transient = true
				}
				label := fmt.Sprintf("%s/%s", target.Owner, target.Repo)
				if target.Kind == "organization" {
					label = "org " + target.Owner
				}
				detailSuffix := ""
				if res.Detail != "" {
					detailSuffix = " (" + res.Detail + ")"
				}
				scopesSuffix := ""
				if res.Scopes != "" {
					scopesSuffix = ", scopes " + res.Scopes
				}
				failure = fmt.Sprintf("%s: HTTP %d on %s%s%s", cand.Source, res.Status, label, detailSuffix, scopesSuffix)
				break
			}
		}
		if failure == "" {
			return cand.Token, cand.Source, "", false
		}
		failures = append(failures, failure)
	}

	guidance := "Seller must reconnect GitHub (repo scope) or set GITHUB_FULFILLMENT_TOKEN."
	orgWord := ""
	if hasOrg {
		orgWord = "organization "
		guidance = "Set GITHUB_FULFILLMENT_TOKEN with Organization Members (Read and write) permission (fine-grained PAT) or admin:org scope (classic PAT)."
	}
	return "", "", fmt.Sprintf("Seller GitHub credential lacks %sadmin access (%s). %s", orgWord, strings.Join(failures, "; "), guidance), transient
}

// FulfillBenefit dispatches a single benefit grant to its type-specific fulfiller.
func (e *Engine) FulfillBenefit(ctx context.Context, grant GrantRecord, fctx FulfillmentContext) FulfillmentResult {
	switch grant.BenefitType {
	case BenefitTypeRepo:
		var cfg RepoBenefitConfig
		if err := json.Unmarshal(grant.BenefitConfig, &cfg); err != nil {
			return FulfillmentResult{Success: false, Error: "Invalid repo benefit config", Retryable: false}
		}
		return e.fulfillRepo(ctx, grant, cfg, fctx)

	case BenefitTypeDiscord:
		var cfg DiscordBenefitConfig
		if err := json.Unmarshal(grant.BenefitConfig, &cfg); err != nil {
			return FulfillmentResult{Success: false, Error: "Invalid discord benefit config", Retryable: false}
		}
		return e.fulfillDiscord(ctx, grant, cfg)

	case BenefitTypeLicenseKey:
		var cfg LicenseKeyBenefitConfig
		if err := json.Unmarshal(grant.BenefitConfig, &cfg); err != nil {
			return FulfillmentResult{Success: false, Error: "Invalid license_key benefit config", Retryable: false}
		}
		return e.fulfillLicenseKey(ctx, grant, cfg)

	case BenefitTypeDownload:
		data := DownloadFulfillmentData{
			Type:          BenefitTypeDownload,
			FulfilledAt:   e.nowTime().Format(time.RFC3339Nano),
			DownloadCount: 0,
		}
		if prev := ReadDownloadFulfillment(grant.FulfillmentData); prev != nil {
			if strings.TrimSpace(prev.FulfilledAt) != "" {
				data.FulfilledAt = prev.FulfilledAt
			}
			if prev.DownloadCount > 0 {
				data.DownloadCount = prev.DownloadCount
			}
			if strings.TrimSpace(prev.LastDownloadAt) != "" {
				data.LastDownloadAt = prev.LastDownloadAt
			}
		}
		return FulfillmentResult{
			Success: true,
			Data:    data,
		}

	case BenefitTypeText:
		return FulfillmentResult{
			Success: true,
			Data: TextFulfillmentData{
				Type:        BenefitTypeText,
				FulfilledAt: e.nowTime().Format(time.RFC3339Nano),
			},
		}

	case BenefitTypeURL:
		return FulfillmentResult{
			Success: true,
			Data: URLFulfillmentData{
				Type:        BenefitTypeURL,
				FulfilledAt: e.nowTime().Format(time.RFC3339Nano),
			},
		}

	default:
		return FulfillmentResult{Success: false, Error: fmt.Sprintf("Unknown benefit type: %s", grant.BenefitType), Retryable: false}
	}
}

// RevokeBenefit revokes a fulfilled benefit. For GitHub repo/org benefits, it
// respects AlreadyHadAccess AND shared-seat protection (KeepRepos or automatic
// ReposHeldElsewhere query when Engine.Entitlements is configured).
func (e *Engine) RevokeBenefit(ctx context.Context, grant GrantRecord, fctx FulfillmentContext) (bool, string) {
	switch grant.BenefitType {
	case BenefitTypeRepo:
		var cfg RepoBenefitConfig
		if err := json.Unmarshal(grant.BenefitConfig, &cfg); err != nil {
			return false, "Invalid repo benefit config"
		}
		return e.revokeRepo(ctx, grant, cfg, fctx)

	case BenefitTypeDiscord:
		var cfg DiscordBenefitConfig
		if err := json.Unmarshal(grant.BenefitConfig, &cfg); err != nil {
			return false, "Invalid discord benefit config"
		}
		return e.revokeDiscord(ctx, grant, cfg)

	case BenefitTypeLicenseKey:
		return e.revokeLicenseKey(ctx, grant)

	case BenefitTypeDownload, BenefitTypeText, BenefitTypeURL:
		return true, ""

	default:
		return true, ""
	}
}

// --- GitHub Repo & Organization Fulfillment ---

func (e *Engine) fulfillRepo(ctx context.Context, grant GrantRecord, cfg RepoBenefitConfig, fctx FulfillmentContext) FulfillmentResult {
	username := strings.TrimSpace(grant.BuyerGithubUsername)
	if username == "" {
		return FulfillmentResult{Success: false, Error: "Buyer GitHub username not available", Retryable: false}
	}
	if len(cfg.Repos) == 0 {
		return FulfillmentResult{Success: false, Error: "No GitHub repositories or organizations configured for this benefit", Retryable: false}
	}
	linked := fctx.LinkedRepo
	if linked == nil {
		linked = grant.LinkedRepo
	}
	targets := make([]NormalizedGitHubTarget, 0, len(cfg.Repos))
	for _, r := range cfg.Repos {
		targets = append(targets, NormalizeGitHubTarget(r, linked))
	}

	token, _, credErr, credRetryable := e.resolveRepoAdminCredential(ctx, fctx, targets)
	if credErr != "" {
		return FulfillmentResult{Success: false, Error: credErr, Retryable: credRetryable}
	}

	gh := e.githubClient()
	nowStr := e.nowTime().Format(time.RFC3339Nano)
	prev := ReadRepoFulfillment(grant.FulfillmentData)
	invitedByThisGrant := func(owner, repo string) bool {
		if prev == nil || !strings.EqualFold(prev.GithubUsername, username) {
			return false
		}
		key := RepoKey(owner, repo)
		for _, inv := range prev.Invites {
			if RepoKey(inv.Owner, inv.Repo) == key && inv.Status != "failed" && !inv.AlreadyHadAccess {
				return true
			}
		}
		return false
	}
	findPrior := func(owner, repo string) *RepoInviteRecord {
		if prev == nil {
			return nil
		}
		key := RepoKey(owner, repo)
		for i := range prev.Invites {
			if RepoKey(prev.Invites[i].Owner, prev.Invites[i].Repo) == key {
				return &prev.Invites[i]
			}
		}
		return nil
	}

	invites := make([]RepoInviteRecord, 0, len(targets))
	for _, target := range targets {
		if target.Kind == "organization" {
			outcome, _, err := gh.InviteOrgMember(ctx, token, target.Owner, username, target.Role, target.TeamIDs)
			if err != nil {
				invites = append(invites, RepoInviteRecord{
					Owner:      target.Owner,
					Repo:       OrgWildcardRepo,
					TargetType: "Organization",
					Status:     "failed",
					InvitedAt:  nowStr,
					Error:      formatOrgError(target.Owner, err),
				})
				continue
			}
			ours := invitedByThisGrant(target.Owner, OrgWildcardRepo)
			prior := findPrior(target.Owner, OrgWildcardRepo)
			invAt := nowStr
			if ours && prior != nil {
				invAt = prior.InvitedAt
			}
			switch outcome {
			case "already_member":
				invites = append(invites, RepoInviteRecord{
					Owner:            target.Owner,
					Repo:             OrgWildcardRepo,
					TargetType:       "Organization",
					Status:           "accepted",
					InvitedAt:        invAt,
					AcceptedAt:       nowStr,
					AlreadyHadAccess: !ours,
				})
			case "already_invited":
				invites = append(invites, RepoInviteRecord{
					Owner:            target.Owner,
					Repo:             OrgWildcardRepo,
					TargetType:       "Organization",
					Status:           "pending",
					InvitedAt:        invAt,
					AlreadyHadAccess: false,
				})
			default:
				invites = append(invites, RepoInviteRecord{
					Owner:            target.Owner,
					Repo:             OrgWildcardRepo,
					TargetType:       "Organization",
					Status:           "pending",
					InvitedAt:        nowStr,
					AlreadyHadAccess: false,
				})
			}
			continue
		}

		already, err := gh.CheckRepoCollaborator(ctx, token, target.Owner, target.Repo, username)
		if err != nil {
			invites = append(invites, RepoInviteRecord{
				Owner:     target.Owner,
				Repo:      target.Repo,
				Status:    "failed",
				InvitedAt: nowStr,
				Error:     formatRepoError(target, err),
			})
			continue
		}
		if already {
			ours := invitedByThisGrant(target.Owner, target.Repo)
			prior := findPrior(target.Owner, target.Repo)
			invAt := nowStr
			if ours && prior != nil {
				invAt = prior.InvitedAt
			}
			invites = append(invites, RepoInviteRecord{
				Owner:            target.Owner,
				Repo:             target.Repo,
				Status:           "accepted",
				InvitedAt:        invAt,
				AcceptedAt:       nowStr,
				AlreadyHadAccess: !ours,
			})
			continue
		}
		status, err := gh.AddRepoCollaborator(ctx, token, target.Owner, target.Repo, username, target.Permission)
		if err != nil {
			invites = append(invites, RepoInviteRecord{
				Owner:     target.Owner,
				Repo:      target.Repo,
				Status:    "failed",
				InvitedAt: nowStr,
				Error:     formatRepoError(target, err),
			})
			continue
		}
		if status == http.StatusNoContent {
			invites = append(invites, RepoInviteRecord{
				Owner:            target.Owner,
				Repo:             target.Repo,
				Status:           "accepted",
				InvitedAt:        nowStr,
				AcceptedAt:       nowStr,
				AlreadyHadAccess: true,
			})
		} else {
			invites = append(invites, RepoInviteRecord{
				Owner:            target.Owner,
				Repo:             target.Repo,
				Status:           "pending",
				InvitedAt:        nowStr,
				AlreadyHadAccess: false,
			})
		}
	}

	var failed []RepoInviteRecord
	for _, inv := range invites {
		if inv.Status == "failed" {
			failed = append(failed, inv)
		}
	}
	if len(failed) == len(invites) {
		errs := make([]string, 0, len(failed))
		for _, f := range failed {
			errs = append(errs, f.Error)
		}
		return FulfillmentResult{
			Success:   false,
			Error:     "All repository invites failed: " + strings.Join(errs, ", "),
			Retryable: true,
		}
	}

	data := RepoFulfillmentData{
		Type:           BenefitTypeRepo,
		GithubUsername: username,
		Invites:        invites,
	}
	if len(failed) > 0 {
		parts := make([]string, 0, len(failed))
		for _, f := range failed {
			parts = append(parts, fmt.Sprintf("%s: %s", FormatInviteTarget(f), f.Error))
		}
		return FulfillmentResult{
			Success:   false,
			Error:     fmt.Sprintf("%d of %d repository invites failed: %s", len(failed), len(invites), strings.Join(parts, "; ")),
			Retryable: true,
			Data:      data,
		}
	}
	return FulfillmentResult{Success: true, Data: data}
}

func formatRepoError(target NormalizedGitHubTarget, err error) string {
	var apiErr *GitHubAPIError
	if errors.As(err, &apiErr) {
		switch apiErr.Status {
		case http.StatusForbidden:
			return fmt.Sprintf("Permission denied. GitHub token may not have admin access to this repository or required scopes. (%s)", apiErr.Message)
		case http.StatusNotFound:
			return fmt.Sprintf("Repository %s/%s not found or not accessible with current token. (%s)", target.Owner, target.Repo, apiErr.Message)
		case http.StatusUnprocessableEntity:
			return fmt.Sprintf("Invalid request. The GitHub username may not exist or the repository configuration is incorrect. (%s)", apiErr.Message)
		}
	}
	return err.Error()
}

func formatOrgError(org string, err error) string {
	var apiErr *GitHubAPIError
	if errors.As(err, &apiErr) {
		switch apiErr.Status {
		case http.StatusForbidden:
			return fmt.Sprintf("Permission denied. GitHub token lacks permission to invite members to organization %s (%s)", org, apiErr.Detail)
		case http.StatusNotFound:
			return apiErr.Error()
		case http.StatusUnprocessableEntity:
			return fmt.Sprintf("GitHub rejected the organization invitation for %s. (%s)", org, apiErr.Detail)
		}
	}
	return err.Error()
}

func (e *Engine) revokeRepo(ctx context.Context, grant GrantRecord, cfg RepoBenefitConfig, fctx FulfillmentContext) (bool, string) {
	linked := fctx.LinkedRepo
	if linked == nil {
		linked = grant.LinkedRepo
	}
	targets := make([]NormalizedGitHubTarget, 0, len(cfg.Repos))
	for _, r := range cfg.Repos {
		targets = append(targets, NormalizeGitHubTarget(r, linked))
	}
	token, _, credErr := e.ResolveRepoAdminCredential(ctx, fctx, targets)
	if credErr != "" {
		return false, credErr
	}
	fulData := ReadRepoFulfillment(grant.FulfillmentData)
	username := ""
	if fulData != nil {
		username = fulData.GithubUsername
	}
	if username == "" {
		username = grant.BuyerGithubUsername
	}
	if username == "" {
		return false, "GitHub username not available for revocation"
	}

	keepRepos := fctx.KeepRepos
	if keepRepos == nil && e.Entitlements != nil {
		held, err := ReposHeldElsewhere(ctx, e.Entitlements, grant)
		if err != nil {
			return false, fmt.Sprintf("Failed to check shared-seat entitlements: %s", err.Error())
		}
		keepRepos = held
	}

	gh := e.githubClient()
	var errs []string
	for _, target := range targets {
		key := RepoKey(target.Owner, target.Repo)
		label := fmt.Sprintf("%s/%s", target.Owner, target.Repo)
		if target.Kind == "organization" {
			key = OrgKey(target.Owner)
			label = fmt.Sprintf("%s (organization)", target.Owner)
		}
		predated := false
		if fulData != nil {
			for _, inv := range fulData.Invites {
				if RepoKey(inv.Owner, inv.Repo) == key && inv.AlreadyHadAccess {
					predated = true
					break
				}
			}
		}
		if predated || (keepRepos != nil && keepRepos[key]) {
			continue
		}
		var err error
		if target.Kind == "organization" {
			err = gh.RemoveOrgMember(ctx, token, target.Owner, username)
		} else {
			err = gh.RemoveRepoCollaborator(ctx, token, target.Owner, target.Repo, username)
		}
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %s", label, err.Error()))
		}
	}
	if len(errs) > 0 {
		return false, fmt.Sprintf("%d of %d revocations failed: %s", len(errs), len(targets), strings.Join(errs, "; "))
	}
	return true, ""
}

// --- Discord Fulfillment & Revocation ---

func (e *Engine) fulfillDiscord(ctx context.Context, grant GrantRecord, cfg DiscordBenefitConfig) FulfillmentResult {
	if e.Discord == nil || strings.TrimSpace(e.Discord.BotToken) == "" {
		return FulfillmentResult{Success: false, Error: "Discord bot token not configured", Retryable: false}
	}
	data := DiscordFulfillmentData{
		Type:          BenefitTypeDiscord,
		RolesAssigned: []string{},
	}
	discordUserID := strings.TrimSpace(grant.BuyerDiscordID)
	inServer := false
	var memberErr error
	var roleErrs []string
	if discordUserID != "" {
		data.DiscordUserID = discordUserID
		inServer, memberErr = e.Discord.checkUserInServerErr(ctx, cfg.ServerID, discordUserID)
		if memberErr == nil && inServer {
			for _, roleID := range cfg.Roles {
				if err := e.Discord.assignRoleErr(ctx, cfg.ServerID, discordUserID, roleID); err == nil {
					data.RolesAssigned = append(data.RolesAssigned, roleID)
				} else {
					roleErrs = append(roleErrs, err.Error())
				}
			}
			if cfg.WelcomeMessage != "" {
				data.WelcomeMessageSent = e.Discord.SendWelcomeDM(ctx, discordUserID, cfg.WelcomeMessage)
			}
		}
	}
	var inviteErr error
	if cfg.InviteChannelID != "" {
		invURL, err := e.Discord.CreateInvite(ctx, cfg.InviteChannelID)
		if err == nil && invURL != "" {
			data.InviteURL = invURL
			parts := strings.Split(invURL, "/")
			data.InviteCode = parts[len(parts)-1]
			data.InviteCreatedAt = e.nowTime().Format(time.RFC3339Nano)
		} else if err != nil {
			inviteErr = err
		}
	}
	if len(roleErrs) > 0 {
		return FulfillmentResult{
			Success:   false,
			Error:     fmt.Sprintf("Failed to assign %d of %d Discord roles: %s", len(roleErrs), len(cfg.Roles), strings.Join(roleErrs, "; ")),
			Retryable: true,
			Data:      data,
		}
	}
	if memberErr != nil {
		return FulfillmentResult{
			Success:   false,
			Error:     memberErr.Error(),
			Retryable: true,
			Data:      data,
		}
	}
	if data.InviteURL == "" && !inServer {
		msg := "Could not create invite and user is not in Discord server"
		if discordUserID == "" {
			msg = "Could not create invite and user has not linked Discord"
		} else if inviteErr != nil {
			msg = inviteErr.Error()
		}
		return FulfillmentResult{Success: false, Error: msg, Retryable: true, Data: data}
	}
	return FulfillmentResult{Success: true, Data: data}
}

func (e *Engine) revokeDiscord(ctx context.Context, grant GrantRecord, cfg DiscordBenefitConfig) (bool, string) {
	if e.Discord == nil || strings.TrimSpace(e.Discord.BotToken) == "" {
		return false, "Discord bot token not configured"
	}
	var fulData DiscordFulfillmentData
	_ = json.Unmarshal(grant.FulfillmentData, &fulData)
	discordUserID := fulData.DiscordUserID
	if discordUserID == "" {
		discordUserID = grant.BuyerDiscordID
	}
	if discordUserID == "" {
		return true, ""
	}
	roles := fulData.RolesAssigned
	if len(roles) == 0 {
		roles = cfg.Roles
	}
	for _, rID := range roles {
		_ = e.Discord.RemoveRole(ctx, cfg.ServerID, discordUserID, rID)
	}
	if cfg.KickOnRevoke {
		_ = e.Discord.KickMember(ctx, cfg.ServerID, discordUserID)
	}
	return true, ""
}

// --- License Key Fulfillment, Revocation, Validation & Device Activations ---

func (e *Engine) fulfillLicenseKey(ctx context.Context, grant GrantRecord, cfg LicenseKeyBenefitConfig) FulfillmentResult {
	if e.LicenseStore == nil {
		return FulfillmentResult{Success: false, Error: "License key store not configured", Retryable: false}
	}

	var exp *time.Time
	var expiresAtStr string
	if cfg.ExpiryDays != nil && *cfg.ExpiryDays > 0 {
		t := e.nowTime().Add(time.Duration(*cfg.ExpiryDays) * 24 * time.Hour)
		exp = &t
		expiresAtStr = t.Format(time.RFC3339Nano)
	}

	var rec *LicenseKeyRecord
	var errMsg string
	retryable := false

	switch cfg.KeySource {
	case "pool":
		var err error
		rec, err = e.LicenseStore.ClaimAvailableKey(ctx, grant.BenefitID, grant.OrderID, cfg.ActivationLimit, exp)
		if errors.Is(err, ErrPoolEmpty) {
			errMsg, retryable = "No available keys in pool", false
		} else if err != nil {
			errMsg, retryable = "Failed to assign key from pool", true
		}

	case "generated":
		if cfg.Generation == nil {
			return FulfillmentResult{Success: false, Error: "Key generation not configured", Retryable: false}
		}
		for attempt := 0; attempt < 5; attempt++ {
			candidate, err := GenerateRandomKey(cfg.Generation.Pattern, cfg.Generation.Charset, cfg.Generation.Prefix)
			if err != nil {
				return FulfillmentResult{Success: false, Error: err.Error(), Retryable: false}
			}
			created, err := e.LicenseStore.CreateAssignedKey(ctx, grant.BenefitID, grant.OrderID, candidate, cfg.ActivationLimit, exp)
			if err == nil {
				rec = created
				break
			}
			if errors.Is(err, ErrKeyAlreadyExists) && attempt < 4 {
				continue
			}
			errMsg, retryable = err.Error(), true
			break
		}
		if rec == nil && errMsg == "" {
			errMsg, retryable = "Failed to generate a unique key", true
		}

	case "webhook":
		rec, errMsg, retryable = e.fetchLicenseKeyWebhook(ctx, grant, cfg, exp)

	default:
		return FulfillmentResult{Success: false, Error: "Unknown key source", Retryable: false}
	}

	if errMsg != "" {
		return FulfillmentResult{Success: false, Error: errMsg, Retryable: retryable}
	}

	return FulfillmentResult{
		Success: true,
		Data: LicenseKeyFulfillmentData{
			Type:            BenefitTypeLicenseKey,
			LicenseKeyID:    rec.ID,
			Key:             rec.Key,
			AssignedAt:      e.nowTime().Format(time.RFC3339Nano),
			ExpiresAt:       expiresAtStr,
			ActivationLimit: cfg.ActivationLimit,
		},
	}
}

func (e *Engine) fetchLicenseKeyWebhook(ctx context.Context, grant GrantRecord, cfg LicenseKeyBenefitConfig, exp *time.Time) (*LicenseKeyRecord, string, bool) {
	if cfg.Webhook == nil || strings.TrimSpace(cfg.Webhook.URL) == "" {
		return nil, "Webhook URL not configured", false
	}
	payload, _ := json.Marshal(map[string]any{
		"grantId":    grant.ID,
		"orderId":    grant.OrderID,
		"buyerId":    grant.BuyerID,
		"buyerEmail": grant.BuyerEmail,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.Webhook.URL, bytes.NewReader(payload))
	if err != nil {
		return nil, "Failed to build webhook request", false
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range cfg.Webhook.Headers {
		req.Header.Set(k, v)
	}
	resp, err := e.httpClient().Do(req)
	if err != nil {
		return nil, "Failed to fetch key from webhook", true
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		retryable := resp.StatusCode == http.StatusRequestTimeout ||
			resp.StatusCode == http.StatusTooManyRequests ||
			resp.StatusCode >= http.StatusInternalServerError
		return nil, fmt.Sprintf("Webhook returned %d", resp.StatusCode), retryable
	}
	const maxWebhookBody = 1 << 20
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxWebhookBody+1))
	if readErr != nil {
		return nil, "Failed to read webhook response", true
	}
	if len(body) > maxWebhookBody {
		return nil, "Webhook response exceeded size limit", false
	}
	var parsed map[string]any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if dec.Decode(&parsed) != nil {
		return nil, "Webhook did not return a key", false
	}
	key := readJSONKeyString(parsed, "key")
	if key == "" {
		return nil, "Webhook did not return a key", false
	}
	rec, err := e.LicenseStore.AssignOrCreateWebhookKey(ctx, grant.BenefitID, grant.OrderID, key, cfg.ActivationLimit, exp)
	if errors.Is(err, ErrKeyBelongsToAnotherBenefit) {
		return nil, "Webhook returned a key that belongs to another benefit", false
	}
	if errors.Is(err, ErrKeyAlreadyAssigned) {
		return nil, "Webhook returned a key that is already assigned", false
	}
	if err != nil {
		return nil, err.Error(), true
	}
	return rec, "", false
}

func readJSONKeyString(m map[string]any, field string) string {
	switch v := m[field].(type) {
	case string:
		return strings.TrimSpace(v)
	case json.Number:
		s := strings.TrimSpace(v.String())
		if s == "" {
			return ""
		}
		if strings.ContainsAny(s, ".eE") {
			return ""
		}
		if _, err := strconv.ParseInt(s, 10, 64); err == nil {
			return s
		}
		if _, err := strconv.ParseUint(s, 10, 64); err == nil {
			return s
		}
		return ""
	case float64:
		return strconv.FormatInt(int64(v), 10)
	case int64:
		return strconv.FormatInt(v, 10)
	case int:
		return strconv.Itoa(v)
	}
	return ""
}

func (e *Engine) revokeLicenseKey(ctx context.Context, grant GrantRecord) (bool, string) {
	if e.LicenseStore == nil {
		return false, "License key store not configured"
	}
	var fulData LicenseKeyFulfillmentData
	_ = json.Unmarshal(grant.FulfillmentData, &fulData)
	if err := e.LicenseStore.RevokeKey(ctx, fulData.LicenseKeyID, grant.BenefitID, grant.OrderID); err != nil {
		return false, err.Error()
	}
	return true, ""
}

// ValidateLicenseKey checks existence, status, expiration, and optional instanceID activation.
func (e *Engine) ValidateLicenseKey(ctx context.Context, key, instanceID string) (LicenseValidationResult, error) {
	if e.LicenseStore == nil {
		return LicenseValidationResult{}, errors.New("fulfillment: license key store not configured")
	}
	rec, err := e.LicenseStore.GetKeyByValue(ctx, key)
	if errors.Is(err, ErrKeyNotFound) {
		return LicenseValidationResult{Valid: false, Error: "License key not found"}, nil
	}
	if err != nil {
		return LicenseValidationResult{}, err
	}
	if rec.Status == LicenseStatusRevoked {
		return LicenseValidationResult{Valid: false, Error: "License key has been revoked"}, nil
	}
	if rec.Status == LicenseStatusAvailable {
		return LicenseValidationResult{Valid: false, Error: "License key has not been purchased yet"}, nil
	}
	active := activeActivations(rec.Activations)
	used := len(active)
	lim := rec.ActivationLimit
	var expStr *string
	if rec.ExpiresAt != nil {
		s := rec.ExpiresAt.UTC().Format(time.RFC3339Nano)
		expStr = &s
		if e.nowTime().After(*rec.ExpiresAt) {
			return LicenseValidationResult{
				Valid:            false,
				Error:            "License key has expired",
				ExpiresAt:        expStr,
				ActivationsUsed:  &used,
				ActivationsLimit: &lim,
			}, nil
		}
	}
	res := LicenseValidationResult{
		Valid:            true,
		ExpiresAt:        expStr,
		ActivationsUsed:  &used,
		ActivationsLimit: &lim,
	}
	if instanceID != "" {
		found := false
		for _, a := range active {
			if a.InstanceID == instanceID {
				found = true
				break
			}
		}
		res.Activated = &found
	}
	return res, nil
}

// ActivateLicenseKeyOnDevice atomically activates key on instanceID.
func (e *Engine) ActivateLicenseKeyOnDevice(ctx context.Context, key, instanceID, instanceName, ipHash, userAgent string) (success bool, remaining int, errMsg string, err error) {
	if e.LicenseStore == nil {
		return false, 0, "", errors.New("fulfillment: license key store not configured")
	}
	return e.LicenseStore.ActivateDevice(ctx, key, instanceID, instanceName, ipHash, userAgent, e.nowTime())
}

// DeactivateLicenseKeyFromDevice atomically deactivates instanceID from key.
func (e *Engine) DeactivateLicenseKeyFromDevice(ctx context.Context, key, instanceID string) (success bool, errMsg string, err error) {
	if e.LicenseStore == nil {
		return false, "", errors.New("fulfillment: license key store not configured")
	}
	return e.LicenseStore.DeactivateDevice(ctx, key, instanceID, e.nowTime())
}
