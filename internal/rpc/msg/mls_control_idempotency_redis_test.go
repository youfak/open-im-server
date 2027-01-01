package msg

import (
	"context"
	"errors"
	"testing"

	"github.com/go-redis/redismock/v9"
)

// The ledger of a running server is Redis: a delivered control message must be
// remembered by every instance of the message service, and every entry must
// expire.

func TestRedisControlLedgerStartsAKeyThatIsFree(t *testing.T) {
	rdb, mock := redismock.NewClientMock()
	ledger := newRedisControlIdempotencyLedger(rdb)
	const key = "e2ee:mls:control:v1:free"

	mock.ExpectExists(controlDeliveredKey(key)).SetVal(0)
	mock.ExpectSetNX(controlInFlightKey(key), "1", controlInFlightTTL).SetVal(true)

	claim, err := ledger.Begin(context.Background(), key)
	if err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if claim != controlFree {
		t.Fatalf("claim = %d, want controlFree", claim)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("the ledger did not record the key as being delivered: %v", err)
	}
}

func TestRedisControlLedgerReportsAKeyThatIsBeingDelivered(t *testing.T) {
	rdb, mock := redismock.NewClientMock()
	ledger := newRedisControlIdempotencyLedger(rdb)
	const key = "e2ee:mls:control:v1:busy"

	mock.ExpectExists(controlDeliveredKey(key)).SetVal(0)
	mock.ExpectSetNX(controlInFlightKey(key), "1", controlInFlightTTL).SetVal(false)

	claim, err := ledger.Begin(context.Background(), key)
	if err != nil {
		t.Fatalf("a key that is being delivered is not a failure: %v", err)
	}
	if claim != controlBusy {
		t.Fatalf("claim = %d, want controlBusy", claim)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("the ledger did not ask for the key: %v", err)
	}
}

func TestRedisControlLedgerReportsAKeyThatReachedTheQueue(t *testing.T) {
	rdb, mock := redismock.NewClientMock()
	ledger := newRedisControlIdempotencyLedger(rdb)
	const key = "e2ee:mls:control:v1:done"

	mock.ExpectExists(controlDeliveredKey(key)).SetVal(1)

	claim, err := ledger.Begin(context.Background(), key)
	if err != nil {
		t.Fatalf("a key that reached the queue is not a failure: %v", err)
	}
	if claim != controlDelivered {
		t.Fatalf("claim = %d, want controlDelivered", claim)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("the ledger did not ask for the key: %v", err)
	}
}

func TestRedisControlLedgerReportsTheFailureOfRedis(t *testing.T) {
	rdb, mock := redismock.NewClientMock()
	ledger := newRedisControlIdempotencyLedger(rdb)
	const key = "e2ee:mls:control:v1:broken"
	boom := errors.New("redis is unreachable")

	mock.ExpectExists(controlDeliveredKey(key)).SetErr(boom)

	claim, err := ledger.Begin(context.Background(), key)
	if err == nil {
		t.Fatalf("a ledger that cannot answer must report it")
	}
	if claim != controlFree {
		t.Fatalf("a key that could not be read must not be reported as delivered: claim = %d", claim)
	}
}

func TestRedisControlLedgerCompletesAKey(t *testing.T) {
	rdb, mock := redismock.NewClientMock()
	ledger := newRedisControlIdempotencyLedger(rdb)
	const key = "e2ee:mls:control:v1:completed"

	mock.ExpectSet(controlDeliveredKey(key), "1", controlIdempotencyTTL).SetVal("OK")
	mock.ExpectDel(controlInFlightKey(key)).SetVal(1)

	if err := ledger.Complete(context.Background(), key); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("the ledger did not remember the key as delivered: %v", err)
	}
}

func TestRedisControlLedgerReportsAFailedCompletion(t *testing.T) {
	rdb, mock := redismock.NewClientMock()
	ledger := newRedisControlIdempotencyLedger(rdb)
	const key = "e2ee:mls:control:v1:uncompleted"

	mock.ExpectSet(controlDeliveredKey(key), "1", controlIdempotencyTTL).SetErr(errors.New("redis is unreachable"))

	if err := ledger.Complete(context.Background(), key); err == nil {
		t.Fatalf("a completion that did not happen must be reported")
	}
}

func TestRedisControlLedgerAbortsAKey(t *testing.T) {
	rdb, mock := redismock.NewClientMock()
	ledger := newRedisControlIdempotencyLedger(rdb)
	const key = "e2ee:mls:control:v1:aborted"

	mock.ExpectDel(controlInFlightKey(key)).SetVal(1)

	if err := ledger.Abort(context.Background(), key); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("the ledger did not release the key: %v", err)
	}
}

func TestRedisControlLedgerReportsAFailedAbort(t *testing.T) {
	rdb, mock := redismock.NewClientMock()
	ledger := newRedisControlIdempotencyLedger(rdb)
	const key = "e2ee:mls:control:v1:stuck"

	mock.ExpectDel(controlInFlightKey(key)).SetErr(errors.New("redis is unreachable"))

	if err := ledger.Abort(context.Background(), key); err == nil {
		t.Fatalf("an abort that did not happen must be reported")
	}
}
