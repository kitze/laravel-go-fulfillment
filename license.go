package fulfillment

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"go.laravel.com/web"
)

const (
	// DefaultLicensePattern is the default 4x4 segmented key pattern.
	DefaultLicensePattern = "XXXX-XXXX-XXXX-XXXX"
	// DefaultLicenseCharset excludes visually ambiguous characters (0, 1, I, O).
	DefaultLicenseCharset = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
)

const (
	LicenseStatusAvailable = "available"
	LicenseStatusAssigned  = "assigned"
	LicenseStatusRevoked   = "revoked"
)

var (
	// ErrPoolEmpty indicates no available unassigned license keys remain in a benefit's pool.
	ErrPoolEmpty = errors.New("fulfillment: no available keys in pool")
	// ErrKeyAlreadyExists indicates a license key string already exists in the store.
	ErrKeyAlreadyExists = errors.New("fulfillment: license key already exists")
	// ErrKeyBelongsToAnotherBenefit indicates a webhook key already exists for a different benefit.
	ErrKeyBelongsToAnotherBenefit = errors.New("fulfillment: key belongs to another benefit")
	// ErrKeyAlreadyAssigned indicates a webhook key is already assigned or revoked.
	ErrKeyAlreadyAssigned = errors.New("fulfillment: key is already assigned")
	// ErrKeyNotFound indicates a license key was not found.
	ErrKeyNotFound = errors.New("fulfillment: license key not found")
)

// LicenseKeyRecord models a single license key stored in a pool or generated on purchase.
type LicenseKeyRecord struct {
	ID                 string                    `json:"id"`
	BenefitID          string                    `json:"benefitId"`
	Key                string                    `json:"key"`
	Status             string                    `json:"status"` // available | assigned | revoked
	AssignedToOrderID  string                    `json:"assignedToOrderId,omitempty"`
	ActivationLimit    int                       `json:"activationLimit"`
	CurrentActivations int                       `json:"currentActivations"`
	Activations        []LicenseActivationRecord `json:"activations"`
	ExpiresAt          *time.Time                `json:"expiresAt,omitempty"`
	CreatedAt          time.Time                 `json:"createdAt"`
	UpdatedAt          time.Time                 `json:"updatedAt"`
}

// LicensePoolStats summarizes key inventory counts for a license benefit.
type LicensePoolStats struct {
	Available int `json:"available"`
	Assigned  int `json:"assigned"`
	Revoked   int `json:"revoked"`
	Total     int `json:"total"`
}

// LicenseKeyStore abstracts atomic license key pool claims, generated/webhook key
// persistence, revocation, and device activation/deactivation. PostgreSQL
// implementations should use FOR UPDATE SKIP LOCKED for ClaimAvailableKey and
// FOR UPDATE for ActivateDevice/DeactivateDevice.
type LicenseKeyStore interface {
	ClaimAvailableKey(ctx context.Context, benefitID, orderID string, activationLimit int, expiresAt *time.Time) (*LicenseKeyRecord, error)
	CreateAssignedKey(ctx context.Context, benefitID, orderID, key string, activationLimit int, expiresAt *time.Time) (*LicenseKeyRecord, error)
	AssignOrCreateWebhookKey(ctx context.Context, benefitID, orderID, key string, activationLimit int, expiresAt *time.Time) (*LicenseKeyRecord, error)
	RevokeKey(ctx context.Context, licenseKeyID, benefitID, orderID string) error
	GetKeyByValue(ctx context.Context, key string) (*LicenseKeyRecord, error)
	ActivateDevice(ctx context.Context, key, instanceID, instanceName, ipHash, userAgent string, now time.Time) (activated bool, remaining int, errMsg string, err error)
	DeactivateDevice(ctx context.Context, key, instanceID string, now time.Time) (deactivated bool, errMsg string, err error)
	AddPoolKeys(ctx context.Context, benefitID string, keys []string, activationLimit int) (int, error)
	ResetKey(ctx context.Context, keyID string) error
	PoolStats(ctx context.Context, benefitID string) (LicensePoolStats, error)
}

// GenerateRandomKey generates a cryptographically random license key by replacing
// every 'X' in pattern with a character drawn uniformly from charset, prepending prefix.
func GenerateRandomKey(pattern, charset, prefix string) (string, error) {
	if pattern == "" {
		pattern = DefaultLicensePattern
	}
	if charset == "" {
		charset = DefaultLicenseCharset
	}
	runes := []rune(charset)
	if len(runes) == 0 {
		return "", errors.New("fulfillment: license key charset is empty")
	}
	maxIdx := big.NewInt(int64(len(runes)))
	var b strings.Builder
	b.WriteString(prefix)
	for _, r := range pattern {
		if r == 'X' {
			n, err := rand.Int(rand.Reader, maxIdx)
			if err != nil {
				return "", err
			}
			b.WriteRune(runes[n.Int64()])
		} else {
			b.WriteRune(r)
		}
	}
	return b.String(), nil
}

// GenerateBatchKeys generates count unique random license keys matching pattern/charset/prefix.
func GenerateBatchKeys(count int, pattern, charset, prefix string) ([]string, error) {
	if count <= 0 {
		return nil, errors.New("fulfillment: count must be positive")
	}
	if pattern == "" {
		pattern = DefaultLicensePattern
	}
	if charset == "" {
		charset = DefaultLicenseCharset
	}
	seen := make(map[string]bool, count)
	out := make([]string, 0, count)
	maxAttempts := count * 20
	if maxAttempts < 100 {
		maxAttempts = 100
	}
	for attempts := 0; len(out) < count && attempts < maxAttempts; attempts++ {
		k, err := GenerateRandomKey(pattern, charset, prefix)
		if err != nil {
			return nil, err
		}
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	if len(out) < count {
		return nil, fmt.Errorf("fulfillment: could only generate %d unique keys out of %d requested", len(out), count)
	}
	return out, nil
}

// ParseLicenseKeyList accepts either a JSON string array or a newline/comma-delimited
// JSON string and returns trimmed, non-empty keys.
func ParseLicenseKeyList(raw json.RawMessage) []string {
	var arr []string
	if json.Unmarshal(raw, &arr) == nil {
		out := make([]string, 0, len(arr))
		for _, k := range arr {
			if t := strings.TrimSpace(k); t != "" {
				out = append(out, t)
			}
		}
		return out
	}
	var str string
	if json.Unmarshal(raw, &str) == nil {
		parts := strings.FieldsFunc(str, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' })
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if t := strings.TrimSpace(p); t != "" {
				out = append(out, t)
			}
		}
		return out
	}
	return nil
}

// HashClientIP produces a privacy-preserving HMAC-SHA256 hash of a client IP address
// suitable for storing alongside license activations.
// Returns "" (fails closed) when rawIP or secret is empty.
func HashClientIP(rawIP, secret string) string {
	ip := strings.TrimSpace(rawIP)
	sec := strings.TrimSpace(secret)
	if ip == "" || sec == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(sec))
	mac.Write([]byte(ip))
	return "hmac:" + hex.EncodeToString(mac.Sum(nil))[:32]
}

func activeActivations(list []LicenseActivationRecord) []LicenseActivationRecord {
	out := make([]LicenseActivationRecord, 0, len(list))
	for _, a := range list {
		if a.DeactivatedAt == "" && a.InstanceID != "" {
			out = append(out, a)
		}
	}
	return out
}

var randReader io.Reader = rand.Reader

func randomHexID(nBytes int) (string, error) {
	if nBytes <= 0 {
		return "", errors.New("fulfillment: randomHexID length must be positive")
	}
	buf := make([]byte, nBytes)
	if _, err := io.ReadFull(randReader, buf); err != nil {
		return "", fmt.Errorf("fulfillment: generate random ID: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// MemoryLicenseKeyStore is a thread-safe in-memory implementation of LicenseKeyStore
// suitable for testing, prototyping, and single-process deployments.
type MemoryLicenseKeyStore struct {
	mu    sync.Mutex
	order []string // preserves FIFO insertion order per pool
	byID  map[string]*LicenseKeyRecord
	byKey map[string]string // key string -> ID
}

// NewMemoryLicenseKeyStore constructs an empty MemoryLicenseKeyStore.
func NewMemoryLicenseKeyStore() *MemoryLicenseKeyStore {
	return &MemoryLicenseKeyStore{
		byID:  make(map[string]*LicenseKeyRecord),
		byKey: make(map[string]string),
	}
}

func cloneLicenseRecord(rec *LicenseKeyRecord) *LicenseKeyRecord {
	if rec == nil {
		return nil
	}
	cp := *rec
	if rec.ExpiresAt != nil {
		t := *rec.ExpiresAt
		cp.ExpiresAt = &t
	}
	if rec.Activations != nil {
		cp.Activations = make([]LicenseActivationRecord, len(rec.Activations))
		copy(cp.Activations, rec.Activations)
	}
	return &cp
}

func (s *MemoryLicenseKeyStore) AddPoolKeys(_ context.Context, benefitID string, keys []string, activationLimit int) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if activationLimit <= 0 {
		activationLimit = 1
	}
	// Reject duplicates up front (atomically).
	seen := make(map[string]bool, len(keys))
	for _, raw := range keys {
		k := strings.TrimSpace(raw)
		if k == "" {
			continue
		}
		if seen[k] {
			return 0, fmt.Errorf("%w: duplicate key %q in batch", ErrKeyAlreadyExists, k)
		}
		if _, exists := s.byKey[k]; exists {
			return 0, fmt.Errorf("%w: %q", ErrKeyAlreadyExists, k)
		}
		seen[k] = true
	}

	now := time.Now().UTC()
	cleaned := make([]string, 0, len(keys))
	ids := make([]string, 0, len(keys))
	for _, raw := range keys {
		k := strings.TrimSpace(raw)
		if k == "" {
			continue
		}
		hexID, err := randomHexID(12)
		if err != nil {
			return 0, err
		}
		cleaned = append(cleaned, k)
		ids = append(ids, "lk_"+hexID)
	}
	for i, k := range cleaned {
		id := ids[i]
		s.byID[id] = &LicenseKeyRecord{
			ID:              id,
			BenefitID:       benefitID,
			Key:             k,
			Status:          LicenseStatusAvailable,
			ActivationLimit: activationLimit,
			Activations:     []LicenseActivationRecord{},
			CreatedAt:       now,
			UpdatedAt:       now,
		}
		s.byKey[k] = id
		s.order = append(s.order, id)
	}
	return len(cleaned), nil
}

func (s *MemoryLicenseKeyStore) ClaimAvailableKey(_ context.Context, benefitID, orderID string, activationLimit int, expiresAt *time.Time) (*LicenseKeyRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if orderID != "" {
		for _, id := range s.order {
			rec := s.byID[id]
			if rec != nil && rec.BenefitID == benefitID && rec.Status == LicenseStatusAssigned && rec.AssignedToOrderID == orderID {
				return cloneLicenseRecord(rec), nil
			}
		}
	}

	now := time.Now().UTC()
	for _, id := range s.order {
		rec := s.byID[id]
		if rec != nil && rec.BenefitID == benefitID && rec.Status == LicenseStatusAvailable {
			rec.Status = LicenseStatusAssigned
			rec.AssignedToOrderID = orderID
			rec.ActivationLimit = activationLimit
			rec.CurrentActivations = 0
			rec.Activations = []LicenseActivationRecord{}
			if expiresAt != nil {
				t := expiresAt.UTC()
				rec.ExpiresAt = &t
			} else {
				rec.ExpiresAt = nil
			}
			rec.UpdatedAt = now
			return cloneLicenseRecord(rec), nil
		}
	}
	return nil, ErrPoolEmpty
}

func (s *MemoryLicenseKeyStore) CreateAssignedKey(_ context.Context, benefitID, orderID, key string, activationLimit int, expiresAt *time.Time) (*LicenseKeyRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.byKey[key]; exists {
		return nil, ErrKeyAlreadyExists
	}
	now := time.Now().UTC()
	hexID, err := randomHexID(12)
	if err != nil {
		return nil, err
	}
	id := "lk_" + hexID
	rec := &LicenseKeyRecord{
		ID:                id,
		BenefitID:         benefitID,
		Key:               key,
		Status:            LicenseStatusAssigned,
		AssignedToOrderID: orderID,
		ActivationLimit:   activationLimit,
		Activations:       []LicenseActivationRecord{},
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if expiresAt != nil {
		t := expiresAt.UTC()
		rec.ExpiresAt = &t
	}
	s.byID[id] = rec
	s.byKey[key] = id
	s.order = append(s.order, id)
	return cloneLicenseRecord(rec), nil
}

func (s *MemoryLicenseKeyStore) AssignOrCreateWebhookKey(_ context.Context, benefitID, orderID, key string, activationLimit int, expiresAt *time.Time) (*LicenseKeyRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	if id, exists := s.byKey[key]; exists {
		rec := s.byID[id]
		if rec.BenefitID != benefitID {
			return nil, ErrKeyBelongsToAnotherBenefit
		}
		if rec.Status != LicenseStatusAvailable {
			return nil, ErrKeyAlreadyAssigned
		}
		rec.Status = LicenseStatusAssigned
		rec.AssignedToOrderID = orderID
		rec.ActivationLimit = activationLimit
		rec.CurrentActivations = 0
		rec.Activations = []LicenseActivationRecord{}
		if expiresAt != nil {
			t := expiresAt.UTC()
			rec.ExpiresAt = &t
		} else {
			rec.ExpiresAt = nil
		}
		rec.UpdatedAt = now
		return cloneLicenseRecord(rec), nil
	}

	hexID, err := randomHexID(12)
	if err != nil {
		return nil, err
	}
	id := "lk_" + hexID
	rec := &LicenseKeyRecord{
		ID:                id,
		BenefitID:         benefitID,
		Key:               key,
		Status:            LicenseStatusAssigned,
		AssignedToOrderID: orderID,
		ActivationLimit:   activationLimit,
		Activations:       []LicenseActivationRecord{},
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if expiresAt != nil {
		t := expiresAt.UTC()
		rec.ExpiresAt = &t
	}
	s.byID[id] = rec
	s.byKey[key] = id
	s.order = append(s.order, id)
	return cloneLicenseRecord(rec), nil
}

func (s *MemoryLicenseKeyStore) RevokeKey(_ context.Context, licenseKeyID, benefitID, orderID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	for _, rec := range s.byID {
		match := false
		if licenseKeyID != "" {
			match = rec.ID == licenseKeyID && rec.BenefitID == benefitID && rec.AssignedToOrderID == orderID
		} else {
			match = rec.BenefitID == benefitID && rec.AssignedToOrderID == orderID
		}
		if match {
			rec.Status = LicenseStatusRevoked
			rec.CurrentActivations = 0
			rec.Activations = []LicenseActivationRecord{}
			rec.UpdatedAt = now
		}
	}
	return nil
}

func (s *MemoryLicenseKeyStore) GetKeyByValue(_ context.Context, key string) (*LicenseKeyRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	id, ok := s.byKey[key]
	if !ok {
		return nil, ErrKeyNotFound
	}
	return cloneLicenseRecord(s.byID[id]), nil
}

func (s *MemoryLicenseKeyStore) ActivateDevice(_ context.Context, key, instanceID, instanceName, ipHash, userAgent string, now time.Time) (bool, int, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	id, ok := s.byKey[key]
	if !ok {
		return false, 0, "License key not found", nil
	}
	rec := s.byID[id]
	if rec.Status == LicenseStatusRevoked {
		return false, 0, "License key has been revoked", nil
	}
	if rec.Status == LicenseStatusAvailable {
		return false, 0, "License key has not been purchased yet", nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if rec.ExpiresAt != nil && now.UTC().After(*rec.ExpiresAt) {
		return false, 0, "License key has expired", nil
	}

	active := activeActivations(rec.Activations)
	for _, a := range active {
		if a.InstanceID == instanceID {
			return true, max(0, rec.ActivationLimit-len(active)), "", nil
		}
	}
	if rec.ActivationLimit > 0 && len(active) >= rec.ActivationLimit {
		return false, 0, "Activation limit reached", nil
	}

	actHex, err := randomHexID(12)
	if err != nil {
		return false, 0, "", err
	}
	rec.Activations = append(rec.Activations, LicenseActivationRecord{
		ID:           "act_" + actHex,
		InstanceID:   instanceID,
		InstanceName: instanceName,
		IPAddress:    ipHash,
		UserAgent:    userAgent,
		ActivatedAt:  now.UTC().Format(time.RFC3339Nano),
	})
	rec.CurrentActivations = len(active) + 1
	rec.UpdatedAt = now.UTC()
	return true, max(0, rec.ActivationLimit-rec.CurrentActivations), "", nil
}

func (s *MemoryLicenseKeyStore) DeactivateDevice(_ context.Context, key, instanceID string, now time.Time) (bool, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	id, ok := s.byKey[key]
	if !ok {
		return false, "License key not found", nil
	}
	rec := s.byID[id]
	if now.IsZero() {
		now = time.Now().UTC()
	}
	foundIdx := -1
	for i, a := range rec.Activations {
		if a.InstanceID == instanceID && a.DeactivatedAt == "" {
			foundIdx = i
			break
		}
	}
	if foundIdx == -1 {
		return false, "Activation not found", nil
	}
	rec.Activations[foundIdx].DeactivatedAt = now.UTC().Format(time.RFC3339Nano)
	rec.CurrentActivations = len(activeActivations(rec.Activations))
	rec.UpdatedAt = now.UTC()
	return true, "", nil
}

func (s *MemoryLicenseKeyStore) ResetKey(_ context.Context, keyID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.byID[keyID]
	if !ok {
		return ErrKeyNotFound
	}
	rec.Status = LicenseStatusAvailable
	rec.AssignedToOrderID = ""
	rec.CurrentActivations = 0
	rec.Activations = []LicenseActivationRecord{}
	rec.ExpiresAt = nil
	rec.UpdatedAt = time.Now().UTC()
	return nil
}

func (s *MemoryLicenseKeyStore) PoolStats(_ context.Context, benefitID string) (LicensePoolStats, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var st LicensePoolStats
	for _, rec := range s.byID {
		if rec.BenefitID != benefitID {
			continue
		}
		st.Total++
		switch rec.Status {
		case LicenseStatusAvailable:
			st.Available++
		case LicenseStatusAssigned:
			st.Assigned++
		case LicenseStatusRevoked:
			st.Revoked++
		}
	}
	return st, nil
}

// --- Public License Validation HTTP & Laravel Handlers ---

func setLicenseCORS(h http.Header) {
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	h.Set("Access-Control-Allow-Headers", "Content-Type")
}

func buildLicenseValidatePayload(ctx context.Context, eng *Engine, key, instanceID string) (int, map[string]any) {
	if strings.TrimSpace(key) == "" {
		return http.StatusBadRequest, map[string]any{
			"valid":             false,
			"error":             "Missing key parameter",
			"activations_used":  0,
			"activations_limit": 0,
		}
	}
	res, err := eng.ValidateLicenseKey(ctx, key, instanceID)
	if err != nil {
		return http.StatusInternalServerError, map[string]any{
			"valid":             false,
			"error":             "Internal server error",
			"activations_used":  0,
			"activations_limit": 0,
		}
	}
	used, lim := 0, 0
	if res.ActivationsUsed != nil {
		used = *res.ActivationsUsed
	}
	if res.ActivationsLimit != nil {
		lim = *res.ActivationsLimit
	}
	payload := map[string]any{
		"valid":             res.Valid,
		"activations_used":  used,
		"activations_limit": lim,
	}
	if res.Activated != nil {
		payload["activated"] = *res.Activated
	}
	if res.ExpiresAt != nil {
		payload["expires_at"] = *res.ExpiresAt
	}
	if res.Error != "" {
		payload["error"] = res.Error
	}
	status := http.StatusOK
	if !res.Valid {
		status = http.StatusBadRequest
	}
	return status, payload
}

// NewLicenseValidateHTTPHandler returns a CORS-enabled net/http handler serving
// GET, POST, and OPTIONS for public license validation.
func NewLicenseValidateHTTPHandler(eng *Engine) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setLicenseCORS(w.Header())
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var key, instanceID string
		switch r.Method {
		case http.MethodGet:
			key = r.URL.Query().Get("key")
			instanceID = r.URL.Query().Get("instance_id")
		case http.MethodPost:
			raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			if err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"valid": false, "error": "Invalid request body", "activations_used": 0, "activations_limit": 0,
				})
				return
			}
			var body struct {
				Key        any `json:"key"`
				InstanceID any `json:"instance_id"`
			}
			if err := json.Unmarshal(raw, &body); err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"valid": false, "error": "Invalid request body", "activations_used": 0, "activations_limit": 0,
				})
				return
			}
			key, _ = body.Key.(string)
			instanceID, _ = body.InstanceID.(string)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		status, payload := buildLicenseValidatePayload(r.Context(), eng, key, instanceID)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(payload)
	})
}

// NewLicenseValidateWebHandler returns a Laravel web.Handler for GET/POST/OPTIONS license validation.
func NewLicenseValidateWebHandler(eng *Engine) web.Handler {
	return func(r *web.Request) *web.Response {
		if r.Method == http.MethodOptions {
			resp := web.NoContent()
			setLicenseCORS(resp.Header)
			return resp
		}
		var key, instanceID string
		switch r.Method {
		case http.MethodGet:
			key = r.URL.Query().Get("key")
			instanceID = r.URL.Query().Get("instance_id")
		case http.MethodPost:
			raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			if err != nil {
				resp := web.JSON(map[string]any{
					"valid": false, "error": "Invalid request body", "activations_used": 0, "activations_limit": 0,
				}).WithStatus(http.StatusBadRequest)
				setLicenseCORS(resp.Header)
				return resp
			}
			var body struct {
				Key        any `json:"key"`
				InstanceID any `json:"instance_id"`
			}
			if err := json.Unmarshal(raw, &body); err != nil {
				resp := web.JSON(map[string]any{
					"valid": false, "error": "Invalid request body", "activations_used": 0, "activations_limit": 0,
				}).WithStatus(http.StatusBadRequest)
				setLicenseCORS(resp.Header)
				return resp
			}
			key, _ = body.Key.(string)
			instanceID, _ = body.InstanceID.(string)
		default:
			resp := web.NoContent().WithStatus(http.StatusMethodNotAllowed)
			setLicenseCORS(resp.Header)
			return resp
		}
		status, payload := buildLicenseValidatePayload(r.Context(), eng, key, instanceID)
		resp := web.JSON(payload).WithStatus(status)
		setLicenseCORS(resp.Header)
		return resp
	}
}
