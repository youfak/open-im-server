package msg

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/openimsdk/protocol/sdkws"
	"github.com/openimsdk/tools/log"
	"github.com/redis/go-redis/v9"
)

// Idempotency of the control messages of a group.
//
// A change of the members of a group is delivered by sending its control
// messages again until the server accepted them. The server accepts a message
// before any member applied it, so a sender that lost the answer of an accepted
// control message sends it again.
//
// # Rules
//
//   - Only a Commit and a Welcome of a group are recorded. An ordinary chat
//     message is never touched.
//   - A control message is remembered as delivered only after it reached the
//     queue. A message that is still on its way is not remembered as
//     delivered: that attempt may still fail.
//   - A control message that is being delivered by another attempt is not
//     delivered a second time, and it is not answered with a success either:
//     the sender keeps it and sends it again.
//   - A control message that could not be delivered is released, so the sender
//     may send it again.
//   - A ledger that cannot answer never stops a change of the members of a
//     group: a control message that reaches a member twice is refused by the
//     member that already applied it, so a duplicate is safe.
const (
	// controlIdempotencyTTL bounds how long a delivered control message is
	// remembered. It is longer than any retry of a sender.
	controlIdempotencyTTL = 24 * time.Hour
	// controlInFlightTTL bounds how long a control message that is being
	// delivered keeps the other attempts away. It only has to outlive one
	// delivery: an attempt that never ends must not keep a change of the
	// members of a group from being delivered for good.
	controlInFlightTTL = 2 * time.Minute
	// controlIdempotencyKeyPrefix names the entries of this ledger.
	controlIdempotencyKeyPrefix = "e2ee:mls:control:v1:"
	// controlInFlightSuffix names the entry of a control message that is being
	// delivered.
	controlInFlightSuffix = ":inflight"
	// controlDeliveredSuffix names the entry of a control message that reached
	// the queue.
	controlDeliveredSuffix = ":done"
)

// controlClaim is what the ledger knows about one control message.
type controlClaim int

const (
	// controlFree means no attempt is delivering this control message and it
	// did not reach the queue yet: the caller delivers it.
	controlFree controlClaim = iota
	// controlBusy means another attempt is delivering this control message
	// right now: the caller delivers nothing and answers no success.
	controlBusy
	// controlDelivered means this control message reached the queue already:
	// the caller delivers nothing and answers a success.
	controlDelivered
)

// controlIdempotencyLedger remembers the control messages this server
// delivered.
type controlIdempotencyLedger interface {
	// Begin reports what is known about key and records that this call
	// delivers it when nothing else does.
	Begin(ctx context.Context, key string) (controlClaim, error)
	// Complete remembers that key reached the queue.
	Complete(ctx context.Context, key string) error
	// Abort forgets that key is being delivered, so it may be delivered
	// again.
	Abort(ctx context.Context, key string) error
}

// controlIdempotencyKey derives the ledger key of one control message.
//
// Every field is length prefixed, so no value can imitate a separator, and the
// key is a hash, so it carries no identifier in the clear.
func controlIdempotencyKey(data *sdkws.MsgData) string {
	raw := fmt.Sprintf("%d:%s|%d:%s|%d:%s",
		len(data.GroupID), data.GroupID,
		len(data.SendID), data.SendID,
		len(data.ClientMsgID), data.ClientMsgID)
	sum := sha256.Sum256([]byte(raw))
	return controlIdempotencyKeyPrefix + hex.EncodeToString(sum[:])
}

// controlInFlightKey names the entry of a control message that is being
// delivered.
func controlInFlightKey(key string) string { return key + controlInFlightSuffix }

// controlDeliveredKey names the entry of a control message that reached the
// queue.
func controlDeliveredKey(key string) string { return key + controlDeliveredSuffix }

// beginControlMessage reports what this server knows about the delivery of one
// message.
//
// A message that is not a control message, a server without a ledger and a
// ledger that cannot answer all start: none of them may stop a change of the
// members of a group.
func (m *msgServer) beginControlMessage(ctx context.Context, data *sdkws.MsgData) controlClaim {
	if !IsMLSControl(data) || m.controlLedger == nil {
		return controlFree
	}
	claim, err := m.controlLedger.Begin(ctx, controlIdempotencyKey(data))
	if err != nil {
		log.ZWarn(ctx, "control message ledger unavailable", err)
		return controlFree
	}
	return claim
}

// completeControlMessage remembers a control message that reached the queue.
func (m *msgServer) completeControlMessage(ctx context.Context, data *sdkws.MsgData) {
	if !IsMLSControl(data) || m.controlLedger == nil {
		return
	}
	if err := m.controlLedger.Complete(ctx, controlIdempotencyKey(data)); err != nil {
		// The message reached the queue, so a completion that failed costs a
		// duplicate at most: a sender that sends it again delivers it twice,
		// and a member that applied it already refuses it.
		log.ZWarn(ctx, "control message ledger completion failed", err)
	}
}

// abortControlMessage forgets a control message that did not reach the queue.
func (m *msgServer) abortControlMessage(ctx context.Context, data *sdkws.MsgData) {
	if !IsMLSControl(data) || m.controlLedger == nil {
		return
	}
	if err := m.controlLedger.Abort(ctx, controlIdempotencyKey(data)); err != nil {
		// The entry that is being delivered expires on its own, so the sender
		// sends the message again after it.
		log.ZWarn(ctx, "control message ledger abort failed", err)
	}
}

// newRedisControlIdempotencyLedger builds the ledger of a running server. The
// entries live in Redis, so every instance of the message service shares them.
func newRedisControlIdempotencyLedger(rdb redis.UniversalClient) controlIdempotencyLedger {
	return &redisControlLedger{rdb: rdb}
}

// redisControlLedger remembers a delivered control message in Redis. Every
// entry expires after its time to live, so a key can never keep a group from
// changing its members for good.
type redisControlLedger struct {
	rdb redis.UniversalClient
}

// Begin reads the entry of a control message that reached the queue and
// records that this call delivers it when no other call does.
//
// A control message that is being delivered by another call is not a failure:
// it reports controlBusy.
func (l *redisControlLedger) Begin(ctx context.Context, key string) (controlClaim, error) {
	delivered, err := l.rdb.Exists(ctx, controlDeliveredKey(key)).Result()
	if err != nil {
		return controlFree, err
	}
	if delivered > 0 {
		return controlDelivered, nil
	}
	free, err := l.rdb.SetNX(ctx, controlInFlightKey(key), "1", controlInFlightTTL).Result()
	if err != nil {
		return controlFree, err
	}
	if !free {
		return controlBusy, nil
	}
	return controlFree, nil
}

// Complete remembers that a control message reached the queue and stops
// keeping the other attempts away.
//
// The entry of the queue is written first: an attempt that reads in between
// sees a control message that reached the queue, never a free one.
func (l *redisControlLedger) Complete(ctx context.Context, key string) error {
	if err := l.rdb.Set(ctx, controlDeliveredKey(key), "1", controlIdempotencyTTL).Err(); err != nil {
		return err
	}
	return l.rdb.Del(ctx, controlInFlightKey(key)).Err()
}

// Abort forgets that a control message is being delivered. An entry that
// expired already needs no removal, so only a failure of Redis itself is
// reported.
func (l *redisControlLedger) Abort(ctx context.Context, key string) error {
	return l.rdb.Del(ctx, controlInFlightKey(key)).Err()
}
