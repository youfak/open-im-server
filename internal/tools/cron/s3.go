package cron

// clearS3 is refused.
//
// The legacy task asked the third service to delete objects older than the
// configured expiry, through a cross-process call that ran under an IM
// administrator account this process impersonated. It selected objects by age
// alone, so it could delete an object that was still referenced, and it kept no
// tombstone, no idempotency record and no audit.
//
// The method is kept so that a direct call cannot silently succeed: it raises
// the same alarm the scheduler raises, and deletes nothing. Object reclamation
// belongs to the attachment lifecycle and garbage collector, which reclaims
// only objects it can prove nothing references any more and which proves a
// complete physical deletion before it records one.
func (c *cronServer) clearS3() {
	c.reportBlockedCleanup(c.clearS3Task())
}
