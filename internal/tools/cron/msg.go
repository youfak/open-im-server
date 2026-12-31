package cron

// deleteMsg is refused.
//
// The legacy task deleted whole Mongo message documents older than the
// configured retention, through a cross-process call that ran under an IM
// administrator account this process impersonated. It wrote no tombstone, kept
// no idempotency record and produced no audit, and because it deleted whole
// documents by a global age threshold it could remove a message that was still
// inside its authoritative deadline.
//
// The method is kept so that a direct call cannot silently succeed: it raises
// the same alarm the scheduler raises, and deletes nothing. The deletion moves
// into the message service, where the deletion ledger, the scope tombstones,
// the ActorSystem principal and the audit trail already live.
func (c *cronServer) deleteMsg() {
	c.reportBlockedCleanup(c.deleteMsgTask())
}
