package fulfillment

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const (
	// GitHubInviteTTL is GitHub's 7-day pending invitation expiration window.
	GitHubInviteTTL = 7 * 24 * time.Hour
	// OrgWildcardRepo is the canonical repo sentinel denoting an Organization-wide invite.
	OrgWildcardRepo = "*"
)

// LinkedRepoContext carries an owning product/repo record's type and owner for
// legacy organization-target normalization.
type LinkedRepoContext struct {
	Type  string // "Repo" | "Organization"
	Owner string
}

// NormalizedGitHubTarget is the normalized representation of a RepoBenefitTarget.
type NormalizedGitHubTarget struct {
	Kind       string // "organization" | "repo"
	Owner      string // org name when Kind == "organization"
	Repo       string // "*" when Kind == "organization"
	Permission string // pull | push | admin | maintain | triage
	Role       string // direct_member | admin | billing_manager
	TeamIDs    []int64
}

// NormalizeGitHubTarget resolves repo vs organization ("*") targets, handling
// explicit type/kind fields, wildcard/empty repo names, and legacy org aliases
// where repo == owner.
func NormalizeGitHubTarget(entry RepoBenefitTarget, linkedRepo *LinkedRepoContext) NormalizedGitHubTarget {
	owner := strings.TrimSpace(entry.Owner)
	repo := strings.TrimSpace(entry.Repo)
	rawType := strings.ToLower(strings.TrimSpace(entry.Type))
	if rawType == "" {
		rawType = strings.ToLower(strings.TrimSpace(entry.Kind))
	}

	explicitOrg := rawType == "organization" || rawType == "org"
	explicitRepo := rawType == "repo" || rawType == "repository"
	wildcardOrEmpty := repo == "" || repo == OrgWildcardRepo
	legacyOrgAlias := !explicitRepo &&
		linkedRepo != nil &&
		linkedRepo.Type == "Organization" &&
		strings.EqualFold(strings.TrimSpace(linkedRepo.Owner), owner) &&
		strings.EqualFold(repo, owner)

	if explicitOrg || wildcardOrEmpty || legacyOrgAlias {
		role := strings.TrimSpace(entry.Role)
		if role == "" {
			role = "direct_member"
		}
		return NormalizedGitHubTarget{
			Kind:    "organization",
			Owner:   owner,
			Repo:    OrgWildcardRepo,
			Role:    role,
			TeamIDs: entry.TeamIDs,
		}
	}

	perm := strings.TrimSpace(entry.Permission)
	if perm == "" {
		perm = "pull"
	}
	return NormalizedGitHubTarget{
		Kind:       "repo",
		Owner:      owner,
		Repo:       repo,
		Permission: perm,
	}
}

// ReadRepoFulfillment decodes fulfillmentData if it is a RepoFulfillmentData object.
func ReadRepoFulfillment(raw json.RawMessage) *RepoFulfillmentData {
	if len(raw) == 0 {
		return nil
	}
	var data RepoFulfillmentData
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil
	}
	if data.Type != BenefitTypeRepo || data.Invites == nil {
		return nil
	}
	return &data
}

// InviteNeedsRefresh reports whether a single GitHub invite failed or exceeded the 7-day pending TTL.
func InviteNeedsRefresh(inv RepoInviteRecord, now time.Time) bool {
	if inv.Status == "failed" {
		return true
	}
	if inv.Status != "pending" {
		return false
	}
	invitedAt, err := time.Parse(time.RFC3339Nano, inv.InvitedAt)
	if err != nil {
		invitedAt, err = time.Parse(time.RFC3339, inv.InvitedAt)
		if err != nil {
			return true
		}
	}
	return now.Sub(invitedAt) >= GitHubInviteTTL
}

// RepoGrantNeedsRefresh reports whether any invite in fulfillmentData needs a fresh GitHub invite.
func RepoGrantNeedsRefresh(raw json.RawMessage, now time.Time) bool {
	data := ReadRepoFulfillment(raw)
	if data == nil {
		return false
	}
	for _, inv := range data.Invites {
		if InviteNeedsRefresh(inv, now) {
			return true
		}
	}
	return false
}

// RepoKey returns the canonical lowercased "owner/repo" key.
func RepoKey(owner, repo string) string {
	return strings.ToLower(strings.TrimSpace(owner) + "/" + strings.TrimSpace(repo))
}

// OrgKey returns the canonical lowercased "org/*" key.
func OrgKey(org string) string {
	return RepoKey(org, OrgWildcardRepo)
}

// IsOrgInvite reports whether an invite targets a GitHub Organization.
func IsOrgInvite(inv RepoInviteRecord) bool {
	return inv.TargetType == "Organization" || inv.Repo == OrgWildcardRepo
}

// FormatInviteTarget formats an invite for logs & error messages.
func FormatInviteTarget(inv RepoInviteRecord) string {
	if IsOrgInvite(inv) {
		return fmt.Sprintf("%s (organization)", inv.Owner)
	}
	return fmt.Sprintf("%s/%s", inv.Owner, inv.Repo)
}

// EntitlementSource queries other active entitlements held by the same GitHub
// username so revoking one purchase does NOT remove access granted by another
// active purchase or direct activation (shared-seat protection).
type EntitlementSource interface {
	// ActiveRepoGrantsForUsername returns RepoFulfillmentData from other active
	// (fulfilled/pending) grants for githubUsername excluding excludeGrantID and excludeOrderID.
	ActiveRepoGrantsForUsername(ctx context.Context, excludeGrantID, excludeOrderID, githubUsername string) ([]RepoFulfillmentData, error)
	// ActiveDirectTargetsForUsername returns any additional active repo/org targets
	// (e.g. legacy approved activations or team seats) still held by githubUsername.
	ActiveDirectTargetsForUsername(ctx context.Context, githubUsername string) ([]NormalizedGitHubTarget, error)
}

// ComputeReposHeldElsewhere builds the canonical keep-set of "owner/repo" and
// "org/*" keys from other active grants and direct entitlements.
func ComputeReposHeldElsewhere(otherGrants []RepoFulfillmentData, directTargets []NormalizedGitHubTarget) map[string]bool {
	held := make(map[string]bool)
	for _, other := range otherGrants {
		for _, inv := range other.Invites {
			if inv.Status != "failed" {
				if IsOrgInvite(inv) {
					held[OrgKey(inv.Owner)] = true
				} else {
					held[RepoKey(inv.Owner, inv.Repo)] = true
				}
			}
		}
	}
	for _, t := range directTargets {
		if t.Kind == "organization" || t.Repo == "" || t.Repo == OrgWildcardRepo {
			if strings.TrimSpace(t.Owner) != "" {
				held[OrgKey(t.Owner)] = true
			}
		} else if strings.TrimSpace(t.Owner) != "" && strings.TrimSpace(t.Repo) != "" {
			held[RepoKey(t.Owner, t.Repo)] = true
		}
	}
	return held
}

// ReposHeldElsewhere queries src for all GitHub repos/orgs still held by grant's
// GitHub username through another active purchase or direct activation.
func ReposHeldElsewhere(ctx context.Context, src EntitlementSource, grant GrantRecord) (map[string]bool, error) {
	if src == nil {
		return map[string]bool{}, nil
	}
	username := strings.TrimSpace(grant.BuyerGithubUsername)
	if ful := ReadRepoFulfillment(grant.FulfillmentData); ful != nil && strings.TrimSpace(ful.GithubUsername) != "" {
		username = strings.TrimSpace(ful.GithubUsername)
	}
	if username == "" {
		return map[string]bool{}, nil
	}
	otherGrants, err := src.ActiveRepoGrantsForUsername(ctx, grant.ID, grant.OrderID, username)
	if err != nil {
		return nil, err
	}
	directTargets, err := src.ActiveDirectTargetsForUsername(ctx, username)
	if err != nil {
		return nil, err
	}
	return ComputeReposHeldElsewhere(otherGrants, directTargets), nil
}

// ConfigValidationResult holds validation errors and non-fatal warnings for a benefit config.
type ConfigValidationResult struct {
	Valid    bool     `json:"valid"`
	Errors   []string `json:"errors"`
	Warnings []string `json:"warnings"`
}

// ValidateRepoBenefitConfig validates raw JSON against the RepoBenefitConfig schema.
func ValidateRepoBenefitConfig(raw json.RawMessage) ConfigValidationResult {
	errs := make([]string, 0)
	warns := make([]string, 0)

	var c map[string]any
	if err := json.Unmarshal(raw, &c); err != nil || c == nil {
		return ConfigValidationResult{Valid: false, Errors: []string{"Config must be an object"}, Warnings: warns}
	}

	if t, _ := c["type"].(string); t != BenefitTypeRepo {
		errs = append(errs, fmt.Sprintf(`Expected type "repo", got "%v"`, c["type"]))
	}

	reposRaw, ok := c["repos"].([]any)
	if !ok {
		errs = append(errs, "Config must have a 'repos' array")
		return ConfigValidationResult{Valid: false, Errors: errs, Warnings: warns}
	}
	if len(reposRaw) == 0 {
		errs = append(errs, "At least one repository is required")
	}

	validPerms := map[string]bool{"pull": true, "push": true, "admin": true, "maintain": true, "triage": true}
	validRoles := map[string]bool{"direct_member": true, "admin": true, "billing_manager": true}

	for i, item := range reposRaw {
		r, ok := item.(map[string]any)
		if !ok {
			errs = append(errs, fmt.Sprintf("repos[%d] must be an object", i))
			continue
		}
		if nameVal, hasName := r["name"]; hasName {
			if _, hasRepo := r["repo"]; !hasRepo {
				errs = append(errs, fmt.Sprintf(`repos[%d]: Use "repo" not "name". Change: {"name": "%v"} -> {"repo": "%v"}`, i, nameVal, nameVal))
			}
		}
		owner, ownerOK := r["owner"].(string)
		if !ownerOK || owner == "" {
			errs = append(errs, fmt.Sprintf(`repos[%d]: "owner" field is required (string)`, i))
		} else {
			if strings.HasPrefix(owner, "@") {
				warns = append(warns, fmt.Sprintf(`repos[%d]: Owner "%s" starts with @. GitHub usernames don't need @. Did you mean "%s"?`, i, owner, owner[1:]))
			}
			if strings.Contains(owner, "/") {
				errs = append(errs, fmt.Sprintf(`repos[%d]: Owner "%s" contains /. Use separate owner and repo fields.`, i, owner))
			}
			if owner == "." || owner == ".." || strings.ContainsAny(owner, "\\?#\r\n") {
				errs = append(errs, fmt.Sprintf(`repos[%d]: Owner "%s" contains invalid path characters.`, i, owner))
			}
		}

		repoStr, _ := r["repo"].(string)
		repoStr = strings.TrimSpace(repoStr)
		typeVal, hasType := r["type"]
		typeStr, _ := typeVal.(string)
		isOrg := typeStr == "Organization" || repoStr == "" || repoStr == OrgWildcardRepo

		if hasType && typeVal != nil && typeStr != "Repo" && typeStr != "Organization" {
			errs = append(errs, fmt.Sprintf(`repos[%d]: Invalid type "%v". Must be "Repo" or "Organization".`, i, typeVal))
		}

		if isOrg {
			if typeStr == "Repo" {
				errs = append(errs, fmt.Sprintf(`repos[%d]: "repo" field is required when type is "Repo"`, i))
			}
			if roleVal, hasRole := r["role"]; hasRole && roleVal != nil {
				if rs, _ := roleVal.(string); !validRoles[rs] {
					errs = append(errs, fmt.Sprintf(`repos[%d]: Invalid organization role "%v". Must be one of: direct_member, admin, billing_manager`, i, roleVal))
				}
			}
		} else {
			if repoStr == "" {
				errs = append(errs, fmt.Sprintf(`repos[%d]: "repo" field is required (string)`, i))
			}
			perm, hasPerm := r["permission"].(string)
			if !hasPerm || perm == "" {
				errs = append(errs, fmt.Sprintf(`repos[%d]: "permission" field is required (pull, push, admin, maintain, or triage)`, i))
			} else if !validPerms[perm] {
				errs = append(errs, fmt.Sprintf(`repos[%d]: Invalid permission "%s". Must be one of: pull, push, admin, maintain, triage`, i, perm))
			}
			if strings.Contains(repoStr, "/") {
				errs = append(errs, fmt.Sprintf(`repos[%d]: Repo name "%s" contains /. Use only the repository name, not owner/repo.`, i, repoStr))
			}
			if repoStr == "." || repoStr == ".." || strings.ContainsAny(repoStr, "\\?#\r\n") {
				errs = append(errs, fmt.Sprintf(`repos[%d]: Repo name "%s" contains invalid path characters.`, i, repoStr))
			}
			if strings.Contains(repoStr, " ") {
				warns = append(warns, fmt.Sprintf(`repos[%d]: Repo name "%s" contains spaces. GitHub repo names usually don't have spaces.`, i, repoStr))
			}
		}
	}

	if _, ok := c["requireUsername"].(bool); !ok {
		errs = append(errs, `"requireUsername" must be a boolean (true or false)`)
	}

	return ConfigValidationResult{Valid: len(errs) == 0, Errors: errs, Warnings: warns}
}

// GenerateRepoConfigTemplate produces a pretty-printed JSON template for a repo or org benefit.
func GenerateRepoConfigTemplate(owner, repo, repoType string) string {
	var tpl map[string]any
	if repoType == "Organization" || repo == "" || repo == OrgWildcardRepo {
		tpl = map[string]any{
			"type": BenefitTypeRepo,
			"repos": []map[string]any{{
				"owner": owner,
				"type":  "Organization",
				"role":  "direct_member",
			}},
			"requireUsername": true,
		}
	} else {
		tpl = map[string]any{
			"type": BenefitTypeRepo,
			"repos": []map[string]any{{
				"owner":      owner,
				"repo":       repo,
				"permission": "pull",
			}},
			"requireUsername": true,
		}
	}
	b, _ := json.MarshalIndent(tpl, "", "  ")
	return string(b)
}
