package fulfillment

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// GitHubAPIError captures an HTTP status and parsed GitHub REST error message/details.
type GitHubAPIError struct {
	Status  int
	Message string
	Detail  string
}

func (e *GitHubAPIError) Error() string {
	if e.Detail != "" && e.Detail != e.Message {
		return fmt.Sprintf("%s (%s)", e.Message, e.Detail)
	}
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("GitHub API error (status %d)", e.Status)
}

// CredentialCandidate pairs a human-readable source label with a GitHub token.
type CredentialCandidate struct {
	Source string
	Token  string
}

// CredentialProvider supplies seller GitHub OAuth or PAT credentials for live preflight.
type CredentialProvider interface {
	ListGitHubCredentials(ctx context.Context, sellerUserID string) ([]CredentialCandidate, error)
}

// CredentialProviderFunc adapts a function to CredentialProvider.
type CredentialProviderFunc func(ctx context.Context, sellerUserID string) ([]CredentialCandidate, error)

func (f CredentialProviderFunc) ListGitHubCredentials(ctx context.Context, sellerUserID string) ([]CredentialCandidate, error) {
	return f(ctx, sellerUserID)
}

// GitHubClient talks to the GitHub REST API for user identity, scope inspection,
// repository collaborator invites/removals, and organization member invites/removals.
type GitHubClient struct {
	APIBaseURL string // defaults to https://api.github.com
	HTTPClient *http.Client
}

func (g *GitHubClient) baseURL() string {
	if g != nil && strings.TrimSpace(g.APIBaseURL) != "" {
		return strings.TrimRight(g.APIBaseURL, "/")
	}
	return "https://api.github.com"
}

func (g *GitHubClient) client() *http.Client {
	if g != nil && g.HTTPClient != nil {
		return g.HTTPClient
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func (g *GitHubClient) do(ctx context.Context, method, path, token string, body any) (int, http.Header, []byte, error) {
	var bodyReader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, nil, err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, g.baseURL()+path, bodyReader)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := g.client().Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return resp.StatusCode, resp.Header, nil, err
	}
	return resp.StatusCode, resp.Header, rawResp, nil
}

func parseGitHubError(status int, body []byte) *GitHubAPIError {
	var parsed struct {
		Message string `json:"message"`
		Errors  []any  `json:"errors"`
	}
	_ = json.Unmarshal(body, &parsed)
	parts := []string{}
	if s := strings.TrimSpace(parsed.Message); s != "" {
		parts = append(parts, s)
	}
	for _, item := range parsed.Errors {
		switch v := item.(type) {
		case string:
			if s := strings.TrimSpace(v); s != "" {
				parts = append(parts, s)
			}
		case map[string]any:
			if s, ok := v["message"].(string); ok && strings.TrimSpace(s) != "" {
				parts = append(parts, strings.TrimSpace(s))
			}
		}
	}
	detail := strings.Join(parts, "; ")
	msg := parsed.Message
	if msg == "" {
		msg = fmt.Sprintf("GitHub API error (status %d)", status)
	}
	return &GitHubAPIError{Status: status, Message: msg, Detail: detail}
}

// GitHubProfile represents the authenticated GitHub user from GET /user.
type GitHubProfile struct {
	ID        int64  `json:"id"`
	Login     string `json:"login"`
	Name      string `json:"name"`
	Email     string `json:"email"`
	AvatarURL string `json:"avatar_url"`
}

// GetAuthenticatedUser calls GET /user and returns the profile plus X-OAuth-Scopes.
func (g *GitHubClient) GetAuthenticatedUser(ctx context.Context, token string) (*GitHubProfile, []string, error) {
	status, hdr, body, err := g.do(ctx, http.MethodGet, "/user", token, nil)
	if err != nil {
		return nil, nil, err
	}
	if status < 200 || status >= 300 {
		return nil, nil, parseGitHubError(status, body)
	}
	var p GitHubProfile
	if err := json.Unmarshal(body, &p); err != nil {
		return nil, nil, err
	}
	return &p, parseScopesHeader(hdr.Get("X-OAuth-Scopes")), nil
}

// LiveScopes returns the active OAuth scopes reported by GitHub for token.
func (g *GitHubClient) LiveScopes(ctx context.Context, token string) ([]string, bool) {
	_, scopes, err := g.GetAuthenticatedUser(ctx, token)
	if err != nil {
		return nil, false
	}
	return scopes, true
}

func parseScopesHeader(header string) []string {
	if strings.TrimSpace(header) == "" {
		return nil
	}
	parts := strings.Split(header, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// RepoAdminCheckResult records the outcome of a live GitHub admin preflight check.
type RepoAdminCheckResult struct {
	OK     bool
	Status int
	Scopes string
	Detail string
}

func escapeGitHubSegment(field, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "." || trimmed == ".." {
		return "", fmt.Errorf("fulfillment: invalid GitHub %s segment %q", field, raw)
	}
	if strings.ContainsAny(trimmed, "/\\?#\r\n") {
		return "", fmt.Errorf("fulfillment: GitHub %s segment %q contains forbidden path characters", field, raw)
	}
	return url.PathEscape(trimmed), nil
}

// CheckRepoAdmin verifies via GET /repos/{owner}/{repo} that token has permissions.admin == true.
func (g *GitHubClient) CheckRepoAdmin(ctx context.Context, token, owner, repo string) (RepoAdminCheckResult, error) {
	escOwner, err := escapeGitHubSegment("owner", owner)
	if err != nil {
		return RepoAdminCheckResult{}, err
	}
	escRepo, err := escapeGitHubSegment("repo", repo)
	if err != nil {
		return RepoAdminCheckResult{}, err
	}
	path := fmt.Sprintf("/repos/%s/%s", escOwner, escRepo)
	status, hdr, body, err := g.do(ctx, http.MethodGet, path, token, nil)
	if err != nil {
		return RepoAdminCheckResult{}, err
	}
	scopes := hdr.Get("X-OAuth-Scopes")
	if status < 200 || status >= 300 {
		return RepoAdminCheckResult{OK: false, Status: status, Scopes: scopes}, nil
	}
	var parsed struct {
		Permissions struct {
			Admin bool `json:"admin"`
		} `json:"permissions"`
	}
	_ = json.Unmarshal(body, &parsed)
	if parsed.Permissions.Admin {
		return RepoAdminCheckResult{OK: true, Status: status, Scopes: scopes}, nil
	}
	return RepoAdminCheckResult{OK: false, Status: http.StatusForbidden, Scopes: scopes}, nil
}

// CheckOrgAdmin verifies via GET /user/memberships/orgs/{org} that token belongs
// to an active org admin AND carries the admin:org scope (when classic OAuth scopes are reported).
func (g *GitHubClient) CheckOrgAdmin(ctx context.Context, token, org string) (RepoAdminCheckResult, error) {
	escOrg, err := escapeGitHubSegment("org", org)
	if err != nil {
		return RepoAdminCheckResult{}, err
	}
	path := fmt.Sprintf("/user/memberships/orgs/%s", escOrg)
	status, hdr, body, err := g.do(ctx, http.MethodGet, path, token, nil)
	if err != nil {
		return RepoAdminCheckResult{}, err
	}
	scopes := hdr.Get("X-OAuth-Scopes")
	if status < 200 || status >= 300 {
		return RepoAdminCheckResult{OK: false, Status: status, Scopes: scopes}, nil
	}
	var parsed struct {
		Role  string `json:"role"`
		State string `json:"state"`
	}
	_ = json.Unmarshal(body, &parsed)
	isActiveAdmin := parsed.Role == "admin" && (parsed.State == "" || parsed.State == "active")
	if !isActiveAdmin {
		detail := fmt.Sprintf("org role is %s", parsed.Role)
		if parsed.Role == "" {
			detail = "org role is unknown"
		}
		if parsed.State != "" {
			detail += fmt.Sprintf(" (%s)", parsed.State)
		}
		detail += ", admin required"
		return RepoAdminCheckResult{OK: false, Status: http.StatusForbidden, Scopes: scopes, Detail: detail}, nil
	}
	scopeList := parseScopesHeader(scopes)
	if len(scopeList) > 0 {
		hasAdminOrg := false
		for _, s := range scopeList {
			if s == "admin:org" {
				hasAdminOrg = true
				break
			}
		}
		if !hasAdminOrg {
			return RepoAdminCheckResult{OK: false, Status: http.StatusForbidden, Scopes: scopes, Detail: "missing admin:org scope"}, nil
		}
	}
	return RepoAdminCheckResult{OK: true, Status: status, Scopes: scopes}, nil
}

// CheckRepoCollaborator returns true if username is already a collaborator (204), false on 404.
func (g *GitHubClient) CheckRepoCollaborator(ctx context.Context, token, owner, repo, username string) (bool, error) {
	escOwner, err := escapeGitHubSegment("owner", owner)
	if err != nil {
		return false, err
	}
	escRepo, err := escapeGitHubSegment("repo", repo)
	if err != nil {
		return false, err
	}
	escUser, err := escapeGitHubSegment("username", username)
	if err != nil {
		return false, err
	}
	path := fmt.Sprintf("/repos/%s/%s/collaborators/%s", escOwner, escRepo, escUser)
	status, _, body, err := g.do(ctx, http.MethodGet, path, token, nil)
	if err != nil {
		return false, err
	}
	if status == http.StatusNoContent {
		return true, nil
	}
	if status == http.StatusNotFound {
		return false, nil
	}
	return false, parseGitHubError(status, body)
}

// AddRepoCollaborator invites or adds username with permission (pull/push/admin/maintain/triage).
// Returns HTTP status (201 = invited, 204 = already collaborator).
func (g *GitHubClient) AddRepoCollaborator(ctx context.Context, token, owner, repo, username, permission string) (int, error) {
	if permission == "" {
		permission = "pull"
	}
	escOwner, err := escapeGitHubSegment("owner", owner)
	if err != nil {
		return 0, err
	}
	escRepo, err := escapeGitHubSegment("repo", repo)
	if err != nil {
		return 0, err
	}
	escUser, err := escapeGitHubSegment("username", username)
	if err != nil {
		return 0, err
	}
	path := fmt.Sprintf("/repos/%s/%s/collaborators/%s", escOwner, escRepo, escUser)
	status, _, body, err := g.do(ctx, http.MethodPut, path, token, map[string]string{"permission": permission})
	if err != nil {
		return 0, err
	}
	if status == http.StatusCreated || status == http.StatusNoContent {
		return status, nil
	}
	return status, parseGitHubError(status, body)
}

// RemoveRepoCollaborator removes username as collaborator AND deletes any pending repo invitations for them.
func (g *GitHubClient) RemoveRepoCollaborator(ctx context.Context, token, owner, repo, username string) error {
	escOwner, err := escapeGitHubSegment("owner", owner)
	if err != nil {
		return err
	}
	escRepo, err := escapeGitHubSegment("repo", repo)
	if err != nil {
		return err
	}
	escUser, err := escapeGitHubSegment("username", username)
	if err != nil {
		return err
	}
	path := fmt.Sprintf("/repos/%s/%s/collaborators/%s", escOwner, escRepo, escUser)
	status, _, body, err := g.do(ctx, http.MethodDelete, path, token, nil)
	if err != nil {
		return err
	}
	if status >= 400 && status != http.StatusNotFound {
		return parseGitHubError(status, body)
	}
	var invIDs []int64
	for page := 1; page <= 100; page++ {
		invPath := fmt.Sprintf("/repos/%s/%s/invitations?per_page=100&page=%d", escOwner, escRepo, page)
		iStatus, iHdr, iBody, err := g.do(ctx, http.MethodGet, invPath, token, nil)
		if err != nil {
			return err
		}
		if iStatus == http.StatusNotFound {
			break
		}
		if iStatus < 200 || iStatus >= 300 {
			return parseGitHubError(iStatus, iBody)
		}
		var invitations []struct {
			ID      int64 `json:"id"`
			Invitee *struct {
				Login string `json:"login"`
			} `json:"invitee"`
		}
		if err := json.Unmarshal(iBody, &invitations); err != nil {
			return fmt.Errorf("fulfillment: decode repository invitations: %w", err)
		}
		for _, inv := range invitations {
			if inv.Invitee != nil && strings.EqualFold(inv.Invitee.Login, username) {
				invIDs = append(invIDs, inv.ID)
			}
		}
		if !hasNextLink(iHdr.Get("Link")) && len(invitations) < 100 {
			break
		}
		if len(invitations) == 0 {
			break
		}
	}
	for _, id := range invIDs {
		delPath := fmt.Sprintf("/repos/%s/%s/invitations/%d", escOwner, escRepo, id)
		dStatus, _, dBody, dErr := g.do(ctx, http.MethodDelete, delPath, token, nil)
		if dErr != nil {
			return dErr
		}
		if dStatus >= 400 && dStatus != http.StatusNotFound {
			return parseGitHubError(dStatus, dBody)
		}
	}
	return nil
}

func hasNextLink(linkHeader string) bool {
	if linkHeader == "" {
		return false
	}
	for _, part := range strings.Split(linkHeader, ",") {
		if strings.Contains(part, `rel="next"`) {
			return true
		}
	}
	return false
}

var (
	alreadyOrgMemberRe  = regexp.MustCompile(`(?i)already\s+(?:a\s+)?(?:part\s+of\s+this\s+organization|member)`)
	alreadyOrgInvitedRe = regexp.MustCompile(`(?i)already\s+(?:been\s+)?invited|already\s+has\s+(?:a\s+)?pending\s+invitation|overlapping\s+invitation`)
)

// InviteOrgMember invites username to a GitHub organization idempotently.
// Returns outcome: "invited" | "already_member" | "already_invited".
func (g *GitHubClient) InviteOrgMember(ctx context.Context, token, org, username, role string, teamIDs []int64) (string, int64, error) {
	if role == "" {
		role = "direct_member"
	}
	escOrg, err := escapeGitHubSegment("org", org)
	if err != nil {
		return "", 0, err
	}
	escUser, err := escapeGitHubSegment("username", username)
	if err != nil {
		return "", 0, err
	}
	memPath := fmt.Sprintf("/orgs/%s/members/%s", escOrg, escUser)
	mStatus, _, mBody, err := g.do(ctx, http.MethodGet, memPath, token, nil)
	if err != nil {
		return "", 0, err
	}
	if mStatus == http.StatusNoContent {
		return "already_member", 0, nil
	}
	if mStatus == http.StatusFound {
		return "", 0, &GitHubAPIError{Status: http.StatusForbidden, Message: fmt.Sprintf("Authenticated GitHub account is not a member of organization %s", org)}
	}
	if mStatus != http.StatusNotFound {
		return "", 0, parseGitHubError(mStatus, mBody)
	}

	uPath := fmt.Sprintf("/users/%s", escUser)
	uStatus, _, uBody, err := g.do(ctx, http.MethodGet, uPath, token, nil)
	if err != nil {
		return "", 0, err
	}
	if uStatus == http.StatusNotFound {
		return "", 0, &GitHubAPIError{Status: http.StatusNotFound, Message: fmt.Sprintf(`GitHub user "%s" not found`, username)}
	}
	if uStatus < 200 || uStatus >= 300 {
		return "", 0, parseGitHubError(uStatus, uBody)
	}
	var userResp struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(uBody, &userResp); err != nil || userResp.ID == 0 {
		return "", 0, fmt.Errorf(`GitHub user "%s" did not return a numeric user ID`, username)
	}

	payload := map[string]any{
		"invitee_id": userResp.ID,
		"role":       role,
	}
	if len(teamIDs) > 0 {
		payload["team_ids"] = teamIDs
	}
	invPath := fmt.Sprintf("/orgs/%s/invitations", escOrg)
	iStatus, _, iBody, err := g.do(ctx, http.MethodPost, invPath, token, payload)
	if err != nil {
		return "", userResp.ID, err
	}
	if iStatus == http.StatusCreated || iStatus == http.StatusOK || iStatus == http.StatusNoContent {
		return "invited", userResp.ID, nil
	}
	apiErr := parseGitHubError(iStatus, iBody)
	if iStatus == http.StatusUnprocessableEntity {
		if alreadyOrgMemberRe.MatchString(apiErr.Detail) {
			return "already_member", userResp.ID, nil
		}
		if alreadyOrgInvitedRe.MatchString(apiErr.Detail) {
			return "already_invited", userResp.ID, nil
		}
	}
	return "", userResp.ID, apiErr
}

// RemoveOrgMember removes username from org and cancels any pending org invitation.
func (g *GitHubClient) RemoveOrgMember(ctx context.Context, token, org, username string) error {
	escOrg, err := escapeGitHubSegment("org", org)
	if err != nil {
		return err
	}
	escUser, err := escapeGitHubSegment("username", username)
	if err != nil {
		return err
	}
	path := fmt.Sprintf("/orgs/%s/memberships/%s", escOrg, escUser)
	status, _, body, err := g.do(ctx, http.MethodDelete, path, token, nil)
	if err != nil {
		return err
	}
	if status >= 400 && status != http.StatusNotFound {
		return parseGitHubError(status, body)
	}
	var invIDs []int64
	for page := 1; page <= 100; page++ {
		invPath := fmt.Sprintf("/orgs/%s/invitations?per_page=100&page=%d", escOrg, page)
		iStatus, iHdr, iBody, err := g.do(ctx, http.MethodGet, invPath, token, nil)
		if err != nil {
			return err
		}
		if iStatus == http.StatusNotFound {
			break
		}
		if iStatus < 200 || iStatus >= 300 {
			return parseGitHubError(iStatus, iBody)
		}
		var invs []struct {
			ID    int64  `json:"id"`
			Login string `json:"login"`
		}
		if err := json.Unmarshal(iBody, &invs); err != nil {
			return fmt.Errorf("fulfillment: decode organization invitations: %w", err)
		}
		for _, inv := range invs {
			if strings.EqualFold(inv.Login, username) {
				invIDs = append(invIDs, inv.ID)
			}
		}
		if !hasNextLink(iHdr.Get("Link")) && len(invs) < 100 {
			break
		}
		if len(invs) == 0 {
			break
		}
	}
	for _, id := range invIDs {
		delPath := fmt.Sprintf("/orgs/%s/invitations/%d", escOrg, id)
		dStatus, _, dBody, dErr := g.do(ctx, http.MethodDelete, delPath, token, nil)
		if dErr != nil {
			return dErr
		}
		if dStatus >= 400 && dStatus != http.StatusNotFound {
			return parseGitHubError(dStatus, dBody)
		}
	}
	return nil
}
