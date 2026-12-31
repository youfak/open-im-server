// Copyright © 2023 OpenIM. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package acceptance

import (
	"context"
	"errors"
	"sort"

	"github.com/openimsdk/tools/db/mongoutil"
	"github.com/openimsdk/tools/errs"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.mongodb.org/mongo-driver/mongo/readpref"
)

// Collection names of the acceptance ledger. These collections hold the
// business key, a digest of the ciphertext envelope, the authoritative
// acceptance time, the server message ID and the keyed marker: no message
// body, no ciphertext copy, no user private key and no session secret
// (ADR 0032 section 10.1).
const (
	ledgerCollectionName     = "e2ee_acceptance_ledger"
	keyVersionCollectionName = "e2ee_acceptance_marker_key_version"
)

type recordDoc struct {
	ID               primitive.ObjectID `bson:"_id,omitempty"`
	TenantID         string             `bson:"tenant_id,omitempty"`
	SendID           string             `bson:"send_id,omitempty"`
	ConversationID   string             `bson:"conversation_id,omitempty"`
	ClientMsgID      string             `bson:"client_msg_id,omitempty"`
	RawKeyPresent    bool               `bson:"raw_key_present,omitempty"`
	AcceptedTime     int64              `bson:"accepted_time,omitempty"`
	ServerMsgID      string             `bson:"server_msg_id,omitempty"`
	EnvelopeDigest   string             `bson:"envelope_digest,omitempty"`
	State            string             `bson:"state"`
	TerminalAt       int64              `bson:"terminal_at,omitempty"`
	CompactedAt      int64              `bson:"compacted_at,omitempty"`
	Marker           string             `bson:"marker"`
	MarkerKeyVersion int                `bson:"marker_key_version"`
	MarkerEncoding   int                `bson:"marker_encoding"`
	CreatedAt        int64              `bson:"created_at,omitempty"`
}

type keyVersionDoc struct {
	Version    int   `bson:"_id"`
	RecordedAt int64 `bson:"recorded_at"`
}

// Mongo is the MongoDB implementation of Ledger.
type Mongo struct {
	ring KeyRing

	records     *mongo.Collection
	keyVersions *mongo.Collection
}

// NewMongo returns a ledger backed by db and creates the indexes the rules
// depend on.
//
// The uniqueness of a business key is enforced by the database, not by a read
// followed by a write: two server instances accepting the same message at the
// same moment produce one insert and one duplicate key error.
func NewMongo(db *mongo.Database, ring KeyRing) (*Mongo, error) {
	if db == nil {
		return nil, ErrInvalidRequest
	}
	if ring == nil {
		return nil, ErrInvalidMarkerKey
	}
	// The ledger must read from the primary: a stale read could miss a record
	// another instance already wrote. The unique indexes still turn such a miss
	// into ErrConcurrency instead of a second acceptance, but reading the
	// primary removes the window instead of relying on it.
	//
	// The key version collection is append-only. Losing a version row would make
	// the compacted records of that version unreachable by marker, so it must be
	// protected like the ledger itself and covered by backup and audit.
	primary := options.Collection().SetReadPreference(readpref.Primary())
	m := &Mongo{
		ring:        ring,
		records:     db.Collection(ledgerCollectionName, primary),
		keyVersions: db.Collection(keyVersionCollectionName, primary),
	}
	if err := createIndexes(context.Background(), m.records,
		// One record per business key. The partial filter keeps compacted
		// records out of the index: they no longer carry the business key, and
		// their marker is what stops a deleted message from coming back.
		mongo.IndexModel{
			Keys: bson.D{
				{Key: "tenant_id", Value: 1},
				{Key: "send_id", Value: 1},
				{Key: "conversation_id", Value: 1},
				{Key: "client_msg_id", Value: 1},
			},
			Options: options.Index().
				SetName("uniq_business_key").
				SetUnique(true).
				SetPartialFilterExpression(bson.M{"raw_key_present": true}),
		},
		// One record per marker of a key version. A marker is the minimal
		// idempotency marker that survives compaction.
		mongo.IndexModel{
			Keys: bson.D{
				{Key: "marker_key_version", Value: 1},
				{Key: "marker", Value: 1},
			},
			Options: options.Index().SetName("uniq_marker").SetUnique(true),
		},
		// Serves the compaction scan: terminal records, oldest first, ties broken
		// by the marker so the result does not depend on storage order.
		mongo.IndexModel{
			Keys: bson.D{
				{Key: "state", Value: 1},
				{Key: "terminal_at", Value: 1},
				{Key: "marker", Value: 1},
			},
			Options: options.Index().SetName("compaction_scan"),
		},
	); err != nil {
		return nil, err
	}
	return m, nil
}

func createIndexes(ctx context.Context, coll *mongo.Collection, models ...mongo.IndexModel) error {
	if len(models) == 0 {
		return nil
	}
	if _, err := coll.Indexes().CreateMany(ctx, models); err != nil {
		return errs.WrapMsg(err, "acceptance: create indexes", "collection", coll.Name())
	}
	return nil
}

func (m *Mongo) Accept(ctx context.Context, req AcceptRequest) (*AcceptResult, error) {
	digest, err := normalizeRequest(req)
	if err != nil {
		return nil, err
	}

	// Every recorded version must resolve before anything is written: a record
	// this process cannot recompute a marker for must never be missed.
	versions, err := m.recordedVersions(ctx)
	if err != nil {
		return nil, err
	}
	refs, err := m.markersFor(ctx, req.Key, versions)
	if err != nil {
		return nil, err
	}
	current, err := m.ring.Current()
	if err != nil {
		return nil, err
	}
	if err := validateMarkerKey(current); err != nil {
		return nil, err
	}
	// The version a record is written with must be recorded before the write,
	// so a later lookup on any instance can recompute its marker.
	if err := m.recordKeyVersion(ctx, current.Version, req.NowMs); err != nil {
		return nil, err
	}
	if !containsVersion(versions, current.Version) {
		versions, err = m.recordedVersions(ctx)
		if err != nil {
			return nil, err
		}
		refs, err = m.markersFor(ctx, req.Key, versions)
		if err != nil {
			return nil, err
		}
	}
	currentMarker, err := Marker(current, req.Key)
	if err != nil {
		return nil, err
	}

	existing, err := m.findRecord(ctx, refs)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		return classifyRecord(docToRecord(existing), digest)
	}

	serverMsgID, err := newServerMsgID()
	if err != nil {
		return nil, err
	}
	doc := &recordDoc{
		TenantID:         req.Key.TenantID,
		SendID:           req.Key.SendID,
		ConversationID:   req.Key.ConversationID,
		ClientMsgID:      req.Key.ClientMsgID,
		RawKeyPresent:    true,
		AcceptedTime:     req.NowMs,
		ServerMsgID:      serverMsgID,
		EnvelopeDigest:   digest,
		State:            string(StateAccepted),
		Marker:           currentMarker,
		MarkerKeyVersion: current.Version,
		MarkerEncoding:   MarkerEncodingV1,
		CreatedAt:        req.NowMs,
	}
	if err := mongoutil.InsertOne(ctx, m.records, doc); err != nil {
		if !isDuplicateKeyError(err) {
			return nil, wrapStoreError("accept", err)
		}
		// Another instance won the race. Its record is the acceptance.
		winner, findErr := m.findRecord(ctx, refs)
		if findErr != nil {
			return nil, findErr
		}
		if winner == nil {
			return nil, ErrConcurrency
		}
		return classifyRecord(docToRecord(winner), digest)
	}
	return &AcceptResult{Record: docToRecord(doc), Created: true}, nil
}

func (m *Mongo) Get(ctx context.Context, key Key) (*Record, error) {
	if err := validateKey(key); err != nil {
		return nil, err
	}
	versions, err := m.recordedVersions(ctx)
	if err != nil {
		return nil, err
	}
	refs, err := m.markersFor(ctx, key, versions)
	if err != nil {
		return nil, err
	}
	doc, err := m.findRecord(ctx, refs)
	if err != nil {
		return nil, err
	}
	if doc == nil {
		return nil, ErrNotFound
	}
	return docToRecord(doc), nil
}

func (m *Mongo) MarkTerminal(ctx context.Context, key Key, nowMs int64) error {
	if err := validateKey(key); err != nil {
		return err
	}
	if nowMs <= 0 {
		return ErrInvalidRequest
	}
	versions, err := m.recordedVersions(ctx)
	if err != nil {
		return err
	}
	refs, err := m.markersFor(ctx, key, versions)
	if err != nil {
		return err
	}
	doc, err := m.findRecord(ctx, refs)
	if err != nil {
		return err
	}
	if doc == nil {
		return ErrNotFound
	}
	// A terminal record keeps its first terminal time and a compacted record is
	// already terminal: neither may change.
	if doc.State != string(StateAccepted) {
		return nil
	}
	// The state is part of the filter, so a concurrent writer can never move a
	// record that already left ACCEPTED.
	result, err := m.records.UpdateOne(ctx, bson.M{
		"_id":   doc.ID,
		"state": string(StateAccepted),
	}, bson.M{"$set": bson.M{
		"state":       string(StateTerminal),
		"terminal_at": nowMs,
	}})
	if err != nil {
		return wrapStoreError("mark terminal", err)
	}
	if result.MatchedCount == 0 {
		// Another writer made it terminal first; that is the terminal state.
		return nil
	}
	return nil
}

func (m *Mongo) CompactEligible(ctx context.Context, nowMs, minAgeMs int64, limit int) (int, error) {
	if nowMs <= 0 || minAgeMs < 0 || limit <= 0 {
		return 0, ErrInvalidRequest
	}
	cutoff := nowMs - minAgeMs
	docs, err := mongoutil.Find[*recordDoc](ctx, m.records, bson.M{
		"state":       string(StateTerminal),
		"terminal_at": bson.M{"$lte": cutoff},
	}, options.Find().
		SetProjection(bson.M{"_id": 1}).
		SetSort(bson.D{{Key: "terminal_at", Value: 1}, {Key: "marker", Value: 1}}).
		SetLimit(int64(limit)))
	if err != nil {
		return 0, wrapStoreError("scan compactable records", err)
	}
	compacted := 0
	for _, doc := range docs {
		// The state and the terminal time are part of the filter, so a record
		// that changed since the scan is left alone instead of being compacted
		// on stale information.
		result, err := m.records.UpdateOne(ctx, bson.M{
			"_id":         doc.ID,
			"state":       string(StateTerminal),
			"terminal_at": bson.M{"$lte": cutoff},
		}, bson.M{
			"$set": bson.M{
				"state":        string(StateCompacted),
				"compacted_at": nowMs,
			},
			"$unset": bson.M{
				"tenant_id":       "",
				"send_id":         "",
				"conversation_id": "",
				"client_msg_id":   "",
				"raw_key_present": "",
				"accepted_time":   "",
				"server_msg_id":   "",
				"envelope_digest": "",
				"terminal_at":     "",
				"created_at":      "",
			},
		})
		if err != nil {
			return compacted, wrapStoreError("compact record", err)
		}
		if result.ModifiedCount == 1 {
			compacted++
		}
	}
	return compacted, nil
}

func (m *Mongo) KeyVersions(ctx context.Context) ([]int, error) {
	return m.recordedVersions(ctx)
}

// Close is a no-op: the Mongo ledger borrows a database handle owned by the
// server process and must not disconnect the shared client.
func (m *Mongo) Close(ctx context.Context) error { return nil }

// recordedVersions returns every marker key version this ledger has ever
// written with. It is read on every operation, so a version another instance
// recorded is never missed.
func (m *Mongo) recordedVersions(ctx context.Context) ([]int, error) {
	docs, err := mongoutil.Find[*keyVersionDoc](ctx, m.keyVersions, bson.M{},
		options.Find().SetSort(bson.D{{Key: "_id", Value: 1}}))
	if err != nil {
		return nil, wrapStoreError("read marker key versions", err)
	}
	out := make([]int, 0, len(docs))
	for _, doc := range docs {
		out = append(out, doc.Version)
	}
	sort.Ints(out)
	return out, nil
}

func (m *Mongo) recordKeyVersion(ctx context.Context, version int, nowMs int64) error {
	err := mongoutil.InsertOne(ctx, m.keyVersions, &keyVersionDoc{Version: version, RecordedAt: nowMs})
	if err == nil || isDuplicateKeyError(err) {
		return nil
	}
	return wrapStoreError("record marker key version", err)
}

// markersFor resolves the marker of a business key under every recorded key
// version. It fails closed when one of them cannot be resolved.
func (m *Mongo) markersFor(ctx context.Context, key Key, versions []int) ([]markerRef, error) {
	refs := make([]markerRef, 0, len(versions))
	for _, version := range versions {
		mk, ok := m.ring.Key(version)
		if !ok {
			return nil, ErrKeyUnavailable
		}
		marker, err := Marker(mk, key)
		if err != nil {
			return nil, err
		}
		refs = append(refs, markerRef{version: version, marker: marker})
	}
	return refs, nil
}

func (m *Mongo) findRecord(ctx context.Context, refs []markerRef) (*recordDoc, error) {
	for _, ref := range refs {
		doc, err := mongoutil.FindOne[*recordDoc](ctx, m.records, bson.M{
			"marker_key_version": ref.version,
			"marker":             ref.marker,
		})
		if err != nil {
			if isNotFoundError(err) {
				continue
			}
			return nil, wrapStoreError("find record", err)
		}
		return doc, nil
	}
	return nil, nil
}

func docToRecord(doc *recordDoc) *Record {
	return &Record{
		Key: Key{
			TenantID:       doc.TenantID,
			SendID:         doc.SendID,
			ConversationID: doc.ConversationID,
			ClientMsgID:    doc.ClientMsgID,
		},
		AcceptedTime:     doc.AcceptedTime,
		ServerMsgID:      doc.ServerMsgID,
		EnvelopeDigest:   doc.EnvelopeDigest,
		State:            State(doc.State),
		TerminalAt:       doc.TerminalAt,
		CompactedAt:      doc.CompactedAt,
		Marker:           doc.Marker,
		MarkerKeyVersion: doc.MarkerKeyVersion,
		MarkerEncoding:   doc.MarkerEncoding,
		CreatedAt:        doc.CreatedAt,
	}
}

func isNotFoundError(err error) bool {
	return errors.Is(err, mongo.ErrNoDocuments)
}

func isDuplicateKeyError(err error) bool {
	return mongo.IsDuplicateKeyError(err)
}

func wrapStoreError(op string, err error) error {
	if err == nil {
		return nil
	}
	return errs.WrapMsg(err, "acceptance: "+op)
}
