package fulfillment_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	fulfillment "github.com/kitze/laravel-go-fulfillment"
)

const (
	astra63OrderID = "astra63-order"
	astra63GrantID = "astra63-grant"
	astra63UserID  = "astra63-user"

	astra63Timeout = 3 * time.Second
)

// astra63Order creates an active order eligible for claiming.
func astra63Order(metadata string) fulfillment.ClaimOrderSnapshot {
	return fulfillment.ClaimOrderSnapshot{
		OrderID:  astra63OrderID,
		Status:   "completed",
		Metadata: json.RawMessage(metadata),
	}
}

// astra63Claim centralizes the handler and request fixture so all integration
// tests exercise the same public claim entry point.
func astra63Claim(
	ctx context.Context,
	store fulfillment.ClaimStore,
	hook func(context.Context, fulfillment.DeliveryFailureEvent),
) fulfillment.ClaimOutcome {
	engine := &fulfillment.Engine{}
	engine.OnDeliveryFailure = hook

	handler := &fulfillment.ClaimHandler{
		Store:  store,
		Engine: engine,
	}

	return handler.ExecuteClaim(ctx, fulfillment.ClaimRequest{
		OrderID:           astra63OrderID,
		UserID:            astra63UserID,
		GithubUsername:    "astra63-buyer",
		AcceptedAgreement: true,
	})
}

// astra63Within bounds operations that could otherwise deadlock when a
// regression strands an order mutex or invokes a callback under that mutex.
//
// The worker never calls testing.T methods. Completion through the channel
// also synchronizes the worker's writes with assertions in the test goroutine.
func astra63Within(t *testing.T, fn func()) {
	t.Helper()

	done := make(chan any, 1)

	go func() {
		defer func() {
			done <- recover()
		}()

		fn()
	}()

	timer := time.NewTimer(astra63Timeout)
	defer timer.Stop()

	select {
	case recovered := <-done:
		if recovered != nil {
			t.Fatalf("unexpected panic: %v", recovered)
		}
	case <-timer.C:
		t.Fatalf(
			"operation did not complete within %s; possible order-lock deadlock",
			astra63Timeout,
		)
	}
}

// LGFUL-01 / LGFUL-02: unmarshaling JSON null into a map produces a nil
// map. The claim must initialize it before assignment and release both locks.
func TestAstra63NullMetadataDoesNotPanicOrStrandLock(t *testing.T) {
	store := fulfillment.NewMemoryClaimStore()
	store.PutOrder(astra63Order("null"), nil)

	ctx := context.Background()

	var first fulfillment.ClaimOutcome
	astra63Within(t, func() {
		first = astra63Claim(ctx, store, nil)
	})

	if first.Status != http.StatusOK {
		t.Fatalf(
			"first claim: status = %d, want %d; error = %q",
			first.Status,
			http.StatusOK,
			first.Error,
		)
	}

	var snapshot fulfillment.ClaimOrderSnapshot
	var found bool

	// Snapshot must be able to acquire the same per-order mutex.
	astra63Within(t, func() {
		snapshot, _, found = store.Snapshot(astra63OrderID)
	})

	if !found {
		t.Fatal("order disappeared after successful claim")
	}

	var metadata map[string]json.RawMessage
	if err := json.Unmarshal(snapshot.Metadata, &metadata); err != nil {
		t.Fatalf("stored metadata is not valid JSON: %v", err)
	}

	if len(metadata) == 0 {
		t.Fatalf(
			"claim binding was not persisted; metadata = %s",
			snapshot.Metadata,
		)
	}

	// A repeated claim by the same account must also acquire and release
	// both transaction locks successfully.
	var second fulfillment.ClaimOutcome
	astra63Within(t, func() {
		second = astra63Claim(ctx, store, nil)
	})

	if second.Status != http.StatusOK {
		t.Fatalf(
			"follow-up claim: status = %d, want %d; error = %q",
			second.Status,
			http.StatusOK,
			second.Error,
		)
	}
}

// LGFUL-02: decoding unrelated metadata into map[string]any would convert
// this integer to float64 and round it to 9007199254740992.
func TestAstra63LargeIntegerMetadataRoundTrip(t *testing.T) {
	const integer = "9007199254740993"

	store := fulfillment.NewMemoryClaimStore()
	store.PutOrder(
		astra63Order(
			`{"externalID":9007199254740993,`+
				`"nested":{"invoiceID":9007199254740993},`+
				`"unrelated":"preserve-me"}`,
		),
		nil,
	)

	out := astra63Claim(context.Background(), store, nil)

	if out.Status != http.StatusOK {
		t.Fatalf(
			"claim: status = %d, want %d; error = %q",
			out.Status,
			http.StatusOK,
			out.Error,
		)
	}

	snapshot, _, found := store.Snapshot(astra63OrderID)
	if !found {
		t.Fatal("order not found after claim")
	}

	// Do not decode through interface{} in this assertion: doing so would
	// introduce the very float64 conversion this regression guards against.
	var metadata map[string]json.RawMessage
	if err := json.Unmarshal(snapshot.Metadata, &metadata); err != nil {
		t.Fatalf("decode stored metadata: %v", err)
	}

	if got := string(metadata["externalID"]); got != integer {
		t.Fatalf(
			"externalID token = %q, want exactly %q; metadata = %s",
			got,
			integer,
			snapshot.Metadata,
		)
	}

	var nested map[string]json.RawMessage
	if err := json.Unmarshal(metadata["nested"], &nested); err != nil {
		t.Fatalf("decode nested metadata: %v", err)
	}

	if got := string(nested["invoiceID"]); got != integer {
		t.Fatalf(
			"nested invoiceID token = %q, want exactly %q",
			got,
			integer,
		)
	}

	if got := string(metadata["unrelated"]); got != `"preserve-me"` {
		t.Fatalf("unrelated metadata changed: got %s", got)
	}
}

// LGFUL-02: invalid metadata must not be silently discarded or replaced
// with an object containing only the new ownership binding.
func TestAstra63MalformedMetadataReturns500AndReleasesLock(t *testing.T) {
	tests := []struct {
		name     string
		metadata string
	}{
		{
			name:     "truncated object",
			metadata: `{"externalID":`,
		},
		{
			name:     "array instead of object",
			metadata: `[1,2,3]`,
		},
		{
			name:     "string instead of object",
			metadata: `"invalid metadata"`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := fulfillment.NewMemoryClaimStore()
			store.PutOrder(astra63Order(tc.metadata), nil)

			var out fulfillment.ClaimOutcome

			astra63Within(t, func() {
				out = astra63Claim(context.Background(), store, nil)
			})

			if out.Status != http.StatusInternalServerError {
				t.Fatalf(
					"status = %d, want %d",
					out.Status,
					http.StatusInternalServerError,
				)
			}

			var snapshot fulfillment.ClaimOrderSnapshot
			var found bool

			astra63Within(t, func() {
				snapshot, _, found = store.Snapshot(astra63OrderID)
			})

			if !found {
				t.Fatal("order not found after rejected claim")
			}

			if got := string(snapshot.Metadata); got != tc.metadata {
				t.Fatalf(
					"invalid metadata was overwritten: got %q, want %q",
					got,
					tc.metadata,
				)
			}
		})
	}
}

// astra63Phase1Store supplies a fake first-phase transaction. All other
// store methods must remain unused because these test cases fail in Phase 1.
type astra63Phase1Store struct {
	fulfillment.ClaimStore
	tx *astra63Phase1Tx
}

func (s *astra63Phase1Store) BeginPhase1Lock(
	_ context.Context,
	_ string,
) (fulfillment.ClaimPhase1Tx, error) {
	return s.tx, nil
}

// astra63Phase1Tx injects failures at distinct transaction boundaries and
// records every rollback invocation, including the cleanup context state.
type astra63Phase1Tx struct {
	mode   string
	cancel context.CancelFunc

	saveCalls     int
	commitCalls   int
	rollbackCalls int

	rollbackContextErr error
	rollbackDeadline   bool
	rollbackRemaining  time.Duration
}

const astra63Phase1Panic = "astra63: injected Phase 1 panic"

func (tx *astra63Phase1Tx) Order() fulfillment.ClaimOrderSnapshot {
	if tx.mode == "panic" {
		tx.cancel()
		panic(astra63Phase1Panic)
	}

	return astra63Order(`{}`)
}

func (tx *astra63Phase1Tx) SaveClaimMetadata(
	_ context.Context,
	_ json.RawMessage,
) error {
	tx.saveCalls++

	if tx.mode == "save error" {
		tx.cancel()
		return errors.New("astra63: injected metadata save failure")
	}

	return nil
}

func (tx *astra63Phase1Tx) Commit(_ context.Context) error {
	tx.commitCalls++

	if tx.mode == "commit error" {
		tx.cancel()
		return errors.New("astra63: injected Phase 1 commit failure")
	}

	return nil
}

func (tx *astra63Phase1Tx) Rollback(ctx context.Context) error {
	tx.rollbackCalls++
	tx.rollbackContextErr = ctx.Err()

	deadline, ok := ctx.Deadline()
	tx.rollbackDeadline = ok

	if ok {
		tx.rollbackRemaining = time.Until(deadline)
	}

	return nil
}

var _ fulfillment.ClaimStore = (*astra63Phase1Store)(nil)
var _ fulfillment.ClaimPhase1Tx = (*astra63Phase1Tx)(nil)

// LGFUL-01: every unsuccessful Phase 1 path must roll back exactly once,
// even if the request context has already been canceled.
func TestAstra63Phase1RollbackExactlyOnce(t *testing.T) {
	tests := []struct {
		mode        string
		wantPanic   bool
		wantSaves   int
		wantCommits int
	}{
		{
			mode:        "panic",
			wantPanic:   true,
			wantSaves:   0,
			wantCommits: 0,
		},
		{
			mode:        "save error",
			wantSaves:   1,
			wantCommits: 0,
		},
		{
			mode:        "commit error",
			wantSaves:   1,
			wantCommits: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			tx := &astra63Phase1Tx{
				mode:   tc.mode,
				cancel: cancel,
			}

			store := &astra63Phase1Store{tx: tx}

			var out fulfillment.ClaimOutcome
			var recovered any

			func() {
				defer func() {
					recovered = recover()
				}()

				out = astra63Claim(ctx, store, nil)
			}()

			if tc.wantPanic {
				if recovered != astra63Phase1Panic {
					t.Fatalf(
						"recovered panic = %v, want %q",
						recovered,
						astra63Phase1Panic,
					)
				}
			} else {
				if recovered != nil {
					t.Fatalf("unexpected panic: %v", recovered)
				}

				if out.Status != http.StatusInternalServerError {
					t.Fatalf(
						"status = %d, want %d",
						out.Status,
						http.StatusInternalServerError,
					)
				}
			}

			if tx.saveCalls != tc.wantSaves {
				t.Errorf(
					"SaveClaimMetadata calls = %d, want %d",
					tx.saveCalls,
					tc.wantSaves,
				)
			}

			if tx.commitCalls != tc.wantCommits {
				t.Errorf(
					"Commit calls = %d, want %d",
					tx.commitCalls,
					tc.wantCommits,
				)
			}

			if tx.rollbackCalls != 1 {
				t.Fatalf(
					"Rollback calls = %d, want exactly 1",
					tx.rollbackCalls,
				)
			}

			if !errors.Is(ctx.Err(), context.Canceled) {
				t.Fatal("fixture did not cancel the request context")
			}

			if tx.rollbackContextErr != nil {
				t.Errorf(
					"rollback received an already-canceled context: %v",
					tx.rollbackContextErr,
				)
			}

			if !tx.rollbackDeadline {
				t.Fatal("rollback cleanup context has no deadline")
			}

			if tx.rollbackRemaining <= 0 ||
				tx.rollbackRemaining > 5*time.Second {
				t.Errorf(
					"rollback cleanup deadline remaining = %s, want (0, 5s]",
					tx.rollbackRemaining,
				)
			}
		})
	}
}

// astra63Phase2Store delegates locking and persistence to the real memory
// store while allowing a failure after grant updates but before commit.
type astra63Phase2Store struct {
	*fulfillment.MemoryClaimStore

	failCount bool

	failedUpdates int
	committed     bool
	rollbackCalls int
}

func (s *astra63Phase2Store) BeginPhase2Lock(
	ctx context.Context,
	orderID string,
) (fulfillment.ClaimPhase2Tx, error) {
	tx, err := s.MemoryClaimStore.BeginPhase2Lock(ctx, orderID)
	if err != nil {
		return nil, err
	}

	return &astra63Phase2Tx{
		ClaimPhase2Tx: tx,
		store:         s,
	}, nil
}

type astra63Phase2Tx struct {
	fulfillment.ClaimPhase2Tx
	store *astra63Phase2Store
}

func (tx *astra63Phase2Tx) UpdateGrantFailed(
	ctx context.Context,
	grantID, status, errMsg string,
	data json.RawMessage,
) error {
	err := tx.ClaimPhase2Tx.UpdateGrantFailed(
		ctx,
		grantID,
		status,
		errMsg,
		data,
	)

	if err == nil {
		tx.store.failedUpdates++
	}

	return err
}

func (tx *astra63Phase2Tx) CountUnfulfilledRepoGrants(
	ctx context.Context,
) (int, error) {
	if tx.store.failCount {
		return 0, errors.New("astra63: injected grant count failure")
	}

	return tx.ClaimPhase2Tx.CountUnfulfilledRepoGrants(ctx)
}

func (tx *astra63Phase2Tx) Commit(ctx context.Context) error {
	err := tx.ClaimPhase2Tx.Commit(ctx)

	if err == nil {
		// The underlying memory transaction has released rec.mu by now.
		tx.store.committed = true
	}

	return err
}

func (tx *astra63Phase2Tx) Rollback(ctx context.Context) error {
	tx.store.rollbackCalls++
	return tx.ClaimPhase2Tx.Rollback(ctx)
}

var _ fulfillment.ClaimStore = (*astra63Phase2Store)(nil)
var _ fulfillment.ClaimPhase2Tx = (*astra63Phase2Tx)(nil)

// LGFUL-05: failure callbacks must observe committed state, must be able
// to re-enter Snapshot, and must never run for rolled-back grant updates.
func TestAstra63DeliveryFailureAfterCommitOnly(t *testing.T) {
	tests := []struct {
		name          string
		failCount     bool
		wantStatus    int
		wantCallbacks int
		wantRollbacks int
	}{
		{
			name:          "committed failure permits reentrant snapshot",
			wantStatus:    http.StatusBadGateway,
			wantCallbacks: 1,
			wantRollbacks: 0,
		},
		{
			name:          "count error rolls back without callback",
			failCount:     true,
			wantStatus:    http.StatusInternalServerError,
			wantCallbacks: 0,
			wantRollbacks: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := &astra63Phase2Store{
				MemoryClaimStore: fulfillment.NewMemoryClaimStore(),
				failCount:        tc.failCount,
			}

			originalUpdatedAt := time.Date(
				2025, time.January, 1, 0, 0, 0, 0, time.UTC,
			)

			// A repository grant with neither a linked repository nor
			// provider configuration exercises the delivery failure path
			// without making an external API request.
			store.PutOrder(
				astra63Order(`{}`),
				[]fulfillment.GrantRecord{
					{
						ID:          astra63GrantID,
						BenefitType: fulfillment.BenefitTypeRepo,
						Status:      fulfillment.GrantStatusPending,
						UpdatedAt:   originalUpdatedAt,
					},
				},
			)

			var out fulfillment.ClaimOutcome
			var callbacks int
			var callbackCommitted bool
			var callbackSnapshotFound bool
			var callbackGrants []fulfillment.GrantRecord
			var event fulfillment.DeliveryFailureEvent

			hook := func(
				_ context.Context,
				ev fulfillment.DeliveryFailureEvent,
			) {
				callbacks++
				event = ev
				callbackCommitted = store.committed

				// This call deadlocks on the original implementation:
				// Phase 2 still holds the same non-reentrant rec.mu.
				_, callbackGrants, callbackSnapshotFound =
					store.Snapshot(ev.OrderID)
			}

			astra63Within(t, func() {
				out = astra63Claim(context.Background(), store, hook)
			})

			if out.Status != tc.wantStatus {
				t.Fatalf(
					"status = %d, want %d; error = %q",
					out.Status,
					tc.wantStatus,
					out.Error,
				)
			}

			// Prevent a false-positive rollback test where fulfillment
			// never reached the failure-event creation path.
			if store.failedUpdates != 1 {
				t.Fatalf(
					"UpdateGrantFailed calls = %d, want 1",
					store.failedUpdates,
				)
			}

			if callbacks != tc.wantCallbacks {
				t.Fatalf(
					"callback calls = %d, want %d",
					callbacks,
					tc.wantCallbacks,
				)
			}

			if store.rollbackCalls != tc.wantRollbacks {
				t.Fatalf(
					"Phase 2 rollback calls = %d, want %d",
					store.rollbackCalls,
					tc.wantRollbacks,
				)
			}

			var grants []fulfillment.GrantRecord
			var found bool

			astra63Within(t, func() {
				_, grants, found = store.Snapshot(astra63OrderID)
			})

			if !found || len(grants) != 1 {
				t.Fatalf(
					"final snapshot: found = %v, grants = %d; want true, 1",
					found,
					len(grants),
				)
			}

			if tc.failCount {
				if store.committed {
					t.Fatal("Phase 2 committed despite count failure")
				}

				if grants[0].RetryCount != 0 {
					t.Errorf(
						"rolled-back RetryCount = %d, want 0",
						grants[0].RetryCount,
					)
				}

				if grants[0].LastError != nil {
					t.Errorf(
						"rolled-back LastError = %q, want nil",
						*grants[0].LastError,
					)
				}

				if grants[0].Status != fulfillment.GrantStatusPending {
					t.Errorf(
						"rolled-back status = %q, want %q",
						grants[0].Status,
						fulfillment.GrantStatusPending,
					)
				}

				if !grants[0].UpdatedAt.Equal(originalUpdatedAt) {
					t.Errorf(
						"rollback did not restore UpdatedAt: got %v, want %v",
						grants[0].UpdatedAt,
						originalUpdatedAt,
					)
				}

				return
			}

			if !store.committed {
				t.Fatal("successful Phase 2 transaction did not commit")
			}

			if !callbackCommitted {
				t.Fatal("delivery failure callback ran before Commit returned")
			}

			if event.OrderID != astra63OrderID {
				t.Errorf(
					"event OrderID = %q, want %q",
					event.OrderID,
					astra63OrderID,
				)
			}

			if event.GrantID != astra63GrantID {
				t.Errorf(
					"event GrantID = %q, want %q",
					event.GrantID,
					astra63GrantID,
				)
			}

			if event.Provider != fulfillment.BenefitTypeRepo {
				t.Errorf(
					"event Provider = %q, want %q",
					event.Provider,
					fulfillment.BenefitTypeRepo,
				)
			}

			if !callbackSnapshotFound || len(callbackGrants) != 1 {
				t.Fatalf(
					"callback snapshot: found = %v, grants = %d; want true, 1",
					callbackSnapshotFound,
					len(callbackGrants),
				)
			}

			if callbackGrants[0].RetryCount != 1 {
				t.Errorf(
					"callback observed RetryCount = %d, want 1",
					callbackGrants[0].RetryCount,
				)
			}

			if callbackGrants[0].LastError == nil {
				t.Fatal("callback could not observe committed failure")
			}

			if got := *callbackGrants[0].LastError; got != event.Error {
				t.Errorf(
					"committed grant error = %q, event error = %q",
					got,
					event.Error,
				)
			}

			if grants[0].RetryCount != 1 {
				t.Errorf(
					"committed RetryCount = %d, want 1",
					grants[0].RetryCount,
				)
			}
		})
	}
}

// astra63UpdateGrant executes a single update in a real memory transaction.
func astra63UpdateGrant(
	t *testing.T,
	store *fulfillment.MemoryClaimStore,
	update func(context.Context, fulfillment.ClaimPhase2Tx) error,
) fulfillment.GrantRecord {
	t.Helper()

	ctx := context.Background()

	tx, err := store.BeginPhase2Lock(ctx, astra63OrderID)
	if err != nil {
		t.Fatalf("BeginPhase2Lock: %v", err)
	}

	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()

	if err := update(ctx, tx); err != nil {
		t.Fatalf("update grant: %v", err)
	}

	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	committed = true

	_, grants, found := store.Snapshot(astra63OrderID)
	if !found || len(grants) != 1 {
		t.Fatalf(
			"snapshot: found = %v, grants = %d; want true, 1",
			found,
			len(grants),
		)
	}

	return grants[0]
}

// LGFUL-11: retry eligibility must be measured from the actual failure
// timestamp, not from the grant's creation or previous update timestamp.
func TestAstra63UpdateGrantFailedAdvancesUpdatedAtAndRetryBackoff(t *testing.T) {
	failureTime := time.Date(
		2026, time.January, 15, 12, 0, 0, 0, time.UTC,
	)

	now := failureTime

	store := fulfillment.NewMemoryClaimStore()
	store.Now = func() time.Time {
		return now
	}

	store.PutOrder(
		astra63Order(`{}`),
		[]fulfillment.GrantRecord{
			{
				ID:          astra63GrantID,
				BenefitType: fulfillment.BenefitTypeRepo,
				Status:      fulfillment.GrantStatusPending,
				RetryCount:  0,
				UpdatedAt:   failureTime.Add(-24 * time.Hour),
			},
		},
	)

	fail := func(
		ctx context.Context,
		tx fulfillment.ClaimPhase2Tx,
	) error {
		return tx.UpdateGrantFailed(
			ctx,
			astra63GrantID,
			fulfillment.GrantStatusPending,
			"temporary delivery failure",
			nil,
		)
	}

	grant := astra63UpdateGrant(t, store, fail)

	if !grant.UpdatedAt.Equal(failureTime) {
		t.Fatalf(
			"UpdatedAt = %v, want failure time %v",
			grant.UpdatedAt,
			failureTime,
		)
	}

	if grant.RetryCount != 1 {
		t.Fatalf("RetryCount = %d, want 1", grant.RetryCount)
	}

	if grant.LastError == nil ||
		*grant.LastError != "temporary delivery failure" {
		t.Fatalf("unexpected LastError: %v", grant.LastError)
	}

	checks := []struct {
		name string
		at   time.Time
		want bool
	}{
		{
			name: "at failure time",
			at:   failureTime,
			want: false,
		},
		{
			name: "one second before first retry",
			at:   failureTime.Add(4*time.Minute + 59*time.Second),
			want: false,
		},
		{
			name: "exact first retry boundary",
			at:   failureTime.Add(5 * time.Minute),
			want: true,
		},
	}

	for _, check := range checks {
		t.Run(check.name, func(t *testing.T) {
			got := fulfillment.IsDueForRetry(grant.Status, grant.LastError, grant.RetryCount, grant.UpdatedAt, check.at)

			if got != check.want {
				t.Errorf(
					"IsDueForRetry at %v = %v, want %v; UpdatedAt = %v",
					check.at,
					got,
					check.want,
					grant.UpdatedAt,
				)
			}
		})
	}

	// The second failure must advance the timestamp again and restart
	// the next exponential-backoff interval from that new timestamp.
	secondFailureTime := failureTime.Add(5 * time.Minute)
	now = secondFailureTime

	second := astra63UpdateGrant(t, store, fail)

	if !second.UpdatedAt.Equal(secondFailureTime) {
		t.Fatalf(
			"second UpdatedAt = %v, want %v",
			second.UpdatedAt,
			secondFailureTime,
		)
	}

	if second.RetryCount != 2 {
		t.Fatalf("second RetryCount = %d, want 2", second.RetryCount)
	}

	if fulfillment.IsDueForRetry(second.Status, second.LastError, second.RetryCount, second.UpdatedAt, secondFailureTime) {
		t.Error("second failure was immediately eligible for retry")
	}

	beforeSecondRetry := secondFailureTime.Add(
		9*time.Minute + 59*time.Second,
	)

	if fulfillment.IsDueForRetry(second.Status, second.LastError, second.RetryCount, second.UpdatedAt, beforeSecondRetry) {
		t.Error("second failure was eligible before the 10-minute boundary")
	}

	atSecondRetry := secondFailureTime.Add(10 * time.Minute)

	if !fulfillment.IsDueForRetry(second.Status, second.LastError, second.RetryCount, second.UpdatedAt, atSecondRetry) {
		t.Error("second failure was not eligible at the 10-minute boundary")
	}
}

// LGFUL-11: successful fulfillment must advance UpdatedAt as well, while
// preserving the existing status, error-clearing, and data behavior.
func TestAstra63UpdateGrantFulfilledAdvancesUpdatedAt(t *testing.T) {
	fulfilledAt := time.Date(
		2026, time.January, 15, 15, 30, 0, 0, time.UTC,
	)

	store := fulfillment.NewMemoryClaimStore()
	store.Now = func() time.Time {
		return fulfilledAt
	}

	previousError := "previous delivery failure"

	store.PutOrder(
		astra63Order(`{}`),
		[]fulfillment.GrantRecord{
			{
				ID:          astra63GrantID,
				BenefitType: fulfillment.BenefitTypeRepo,
				Status:      fulfillment.GrantStatusFailed,
				RetryCount:  1,
				LastError:   &previousError,
				UpdatedAt:   fulfilledAt.Add(-time.Hour),
			},
		},
	)

	data := json.RawMessage(`{"invitationID":12345}`)

	grant := astra63UpdateGrant(
		t,
		store,
		func(
			ctx context.Context,
			tx fulfillment.ClaimPhase2Tx,
		) error {
			return tx.UpdateGrantFulfilled(
				ctx,
				astra63GrantID,
				data,
			)
		},
	)

	if !grant.UpdatedAt.Equal(fulfilledAt) {
		t.Errorf(
			"UpdatedAt = %v, want fulfillment time %v",
			grant.UpdatedAt,
			fulfilledAt,
		)
	}

	if grant.Status != fulfillment.GrantStatusFulfilled {
		t.Errorf(
			"status = %q, want %q",
			grant.Status,
			fulfillment.GrantStatusFulfilled,
		)
	}

	if grant.LastError != nil {
		t.Errorf("LastError = %q, want nil", *grant.LastError)
	}

	if got := string(grant.FulfillmentData); got != string(data) {
		t.Errorf(
			"FulfillmentData = %s, want %s",
			got,
			data,
		)
	}
}
