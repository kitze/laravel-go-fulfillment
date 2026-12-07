package fulfillment

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DiscordClient wraps Discord REST API v10 for single-use invites, guild
// membership checks, role assignment/removal, member kicks, and welcome DMs.
type DiscordClient struct {
	BotToken   string
	APIBaseURL string // defaults to https://discord.com/api/v10
	HTTPClient *http.Client
}

func (d *DiscordClient) baseURL() string {
	if d != nil && strings.TrimSpace(d.APIBaseURL) != "" {
		return strings.TrimRight(d.APIBaseURL, "/")
	}
	return "https://discord.com/api/v10"
}

func (d *DiscordClient) client() *http.Client {
	if d != nil && d.HTTPClient != nil {
		return d.HTTPClient
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func (d *DiscordClient) do(ctx context.Context, method, path string, body any) (int, []byte, error) {
	if d == nil || strings.TrimSpace(d.BotToken) == "" {
		return 0, nil, fmt.Errorf("fulfillment: discord bot token not configured")
	}
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, d.baseURL()+path, reader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bot "+strings.TrimSpace(d.BotToken))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := d.client().Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	return resp.StatusCode, data, err
}

// CreateInvite creates a single-use 1-hour Discord invite link for channelID.
func (d *DiscordClient) CreateInvite(ctx context.Context, channelID string) (string, error) {
	path := fmt.Sprintf("/channels/%s/invites", url.PathEscape(channelID))
	status, body, err := d.do(ctx, http.MethodPost, path, map[string]any{
		"max_age":   3600,
		"max_uses":  1,
		"temporary": false,
		"unique":    true,
	})
	if err != nil {
		return "", err
	}
	if status < 200 || status >= 300 {
		return "", fmt.Errorf("fulfillment: discord invite failed: HTTP %d: %s", status, string(body))
	}
	var res struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(body, &res); err != nil || res.Code == "" {
		return "", fmt.Errorf("fulfillment: discord invite returned no code")
	}
	return "https://discord.gg/" + res.Code, nil
}

// CheckUserInServer reports whether userID is currently a member of guild serverID.
func (d *DiscordClient) CheckUserInServer(ctx context.Context, serverID, userID string) bool {
	path := fmt.Sprintf("/guilds/%s/members/%s", url.PathEscape(serverID), url.PathEscape(userID))
	status, _, err := d.do(ctx, http.MethodGet, path, nil)
	return err == nil && status >= 200 && status < 300
}

// AssignRole adds roleID to userID in guild serverID.
func (d *DiscordClient) AssignRole(ctx context.Context, serverID, userID, roleID string) bool {
	path := fmt.Sprintf("/guilds/%s/members/%s/roles/%s", url.PathEscape(serverID), url.PathEscape(userID), url.PathEscape(roleID))
	status, _, err := d.do(ctx, http.MethodPut, path, nil)
	return err == nil && (status == http.StatusNoContent || (status >= 200 && status < 300))
}

// RemoveRole removes roleID from userID in guild serverID.
func (d *DiscordClient) RemoveRole(ctx context.Context, serverID, userID, roleID string) bool {
	path := fmt.Sprintf("/guilds/%s/members/%s/roles/%s", url.PathEscape(serverID), url.PathEscape(userID), url.PathEscape(roleID))
	status, _, err := d.do(ctx, http.MethodDelete, path, nil)
	return err == nil && (status == http.StatusNoContent || (status >= 200 && status < 300))
}

// KickMember removes userID from guild serverID.
func (d *DiscordClient) KickMember(ctx context.Context, serverID, userID string) bool {
	path := fmt.Sprintf("/guilds/%s/members/%s", url.PathEscape(serverID), url.PathEscape(userID))
	status, _, err := d.do(ctx, http.MethodDelete, path, nil)
	return err == nil && (status == http.StatusNoContent || (status >= 200 && status < 300))
}

// SendWelcomeDM creates a DM channel with userID and sends message.
func (d *DiscordClient) SendWelcomeDM(ctx context.Context, userID, message string) bool {
	status, body, err := d.do(ctx, http.MethodPost, "/users/@me/channels", map[string]string{
		"recipient_id": userID,
	})
	if err != nil || status < 200 || status >= 300 {
		return false
	}
	var ch struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(body, &ch) != nil || ch.ID == "" {
		return false
	}
	mStatus, _, err := d.do(ctx, http.MethodPost, fmt.Sprintf("/channels/%s/messages", url.PathEscape(ch.ID)), map[string]string{
		"content": message,
	})
	return err == nil && mStatus >= 200 && mStatus < 300
}
