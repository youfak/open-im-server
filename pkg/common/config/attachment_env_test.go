package config

import "testing"

// The container deployment of openim-docker overrides the attachment domain
// from the environment, so the names it sets must really reach the config
// struct. A name that silently does nothing would leave a deployment that
// believes it enabled attachments with attachments off, or the other way
// round.
func TestTheAttachmentEnvironmentOverridesTheFile(t *testing.T) {
	t.Setenv("IMENV_OPENIM_ATTACHMENT_ENABLED", "true")
	t.Setenv("IMENV_OPENIM_ATTACHMENT_MAXCONCURRENT", "8")
	t.Setenv("IMENV_OPENIM_ATTACHMENT_MINIO_BUCKET", "env-bucket")
	t.Setenv("IMENV_OPENIM_ATTACHMENT_MINIO_ACCESSKEYID", "env-key")
	t.Setenv("IMENV_OPENIM_ATTACHMENT_MINIO_SECRETACCESSKEY", "env-secret")
	t.Setenv("IMENV_OPENIM_ATTACHMENT_MINIO_INTERNALADDRESS", "minio:9000")
	t.Setenv("IMENV_OPENIM_ATTACHMENT_MINIO_EXTERNALADDRESS", "127.0.0.1:9000")

	var att Attachment
	if err := Load("../../../config/", OpenIMRPCAttachmentCfgFileName, EnvPrefixMap[OpenIMRPCAttachmentCfgFileName], &att); err != nil {
		t.Fatalf("load: %v", err)
	}
	if !att.Enabled {
		t.Fatal("IMENV_OPENIM_ATTACHMENT_ENABLED must enable the domain")
	}
	if att.MaxConcurrent != 8 {
		t.Fatalf("IMENV_OPENIM_ATTACHMENT_MAXCONCURRENT: want 8, got %d", att.MaxConcurrent)
	}
	if att.Minio.Bucket != "env-bucket" {
		t.Fatalf("bucket: want env-bucket, got %q", att.Minio.Bucket)
	}
	if att.Minio.AccessKeyID != "env-key" || att.Minio.SecretAccessKey != "env-secret" {
		t.Fatalf("credential: got %q / %q", att.Minio.AccessKeyID, att.Minio.SecretAccessKey)
	}
	if att.Minio.InternalAddress != "minio:9000" || att.Minio.ExternalAddress != "127.0.0.1:9000" {
		t.Fatalf("addresses: got %q / %q", att.Minio.InternalAddress, att.Minio.ExternalAddress)
	}
}

// Without any environment the domain must stay off and keep its reviewed
// ceiling: an unset variable must never turn a deployment on.
func TestTheAttachmentDefaultsStayOff(t *testing.T) {
	var att Attachment
	if err := Load("../../../config/", OpenIMRPCAttachmentCfgFileName, EnvPrefixMap[OpenIMRPCAttachmentCfgFileName], &att); err != nil {
		t.Fatalf("load: %v", err)
	}
	if att.Enabled {
		t.Fatal("the attachment domain must be off by default")
	}
	if att.MaxConcurrent != 64 {
		t.Fatalf("want the reviewed default ceiling 64, got %d", att.MaxConcurrent)
	}
	if len(att.GC.Providers) != 0 {
		t.Fatalf("the collector must have no provider by default, got %d", len(att.GC.Providers))
	}
}

// The collector's schedule is overridden from the environment by
// openim-docker, so the key must be declared in openim-crontask.yml: a key
// that is not in the file is not read from the environment at all.
func TestTheCronTaskEnvironmentEnablesTheAttachmentCollector(t *testing.T) {
	t.Setenv("IMENV_OPENIM_CRONTASK_ATTACHMENTGC_ENABLE", "true")

	var ct CronTask
	if err := Load("../../../config/", OpenIMCronTaskCfgFileName, EnvPrefixMap[OpenIMCronTaskCfgFileName], &ct); err != nil {
		t.Fatalf("load: %v", err)
	}
	if !ct.AttachmentGC.Enable {
		t.Fatal("IMENV_OPENIM_CRONTASK_ATTACHMENTGC_ENABLE must enable the collector")
	}
	if ct.AttachmentGC.UploadPrefix != "e2ee/" {
		t.Fatalf("uploadPrefix: got %q", ct.AttachmentGC.UploadPrefix)
	}
}
