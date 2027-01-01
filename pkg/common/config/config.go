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

package config

import (
	"strings"
	"time"

	"github.com/openimsdk/tools/db/mongoutil"
	"github.com/openimsdk/tools/db/redisutil"
	"github.com/openimsdk/tools/mq/kafka"
	"github.com/openimsdk/tools/s3/aws"
	"github.com/openimsdk/tools/s3/cos"
	"github.com/openimsdk/tools/s3/kodo"
	"github.com/openimsdk/tools/s3/minio"
	"github.com/openimsdk/tools/s3/oss"
)

// FileConfig is implemented by every config struct that is backed by a config
// file; GetConfigFileName reports that file's name (e.g. "redis.yml"). It is the
// single marker used to decide whether a struct field is loaded from a file.
type FileConfig interface {
	GetConfigFileName() string
}

const StructTagName = "yaml"

type Path string

type Index int

type CacheConfig struct {
	Topic         string `yaml:"topic"`
	SlotNum       int    `yaml:"slotNum"`
	SlotSize      int    `yaml:"slotSize"`
	SuccessExpire int    `yaml:"successExpire"`
	FailedExpire  int    `yaml:"failedExpire"`
}

type LocalCache struct {
	Auth         CacheConfig `yaml:"auth"`
	User         CacheConfig `yaml:"user"`
	Group        CacheConfig `yaml:"group"`
	Friend       CacheConfig `yaml:"friend"`
	Conversation CacheConfig `yaml:"conversation"`
}

type Log struct {
	StorageLocation     string `yaml:"storageLocation"`
	RotationTime        uint   `yaml:"rotationTime"`
	RemainRotationCount uint   `yaml:"remainRotationCount"`
	RemainLogLevel      int    `yaml:"remainLogLevel"`
	IsStdout            bool   `yaml:"isStdout"`
	IsJson              bool   `yaml:"isJson"`
	IsSimplify          bool   `yaml:"isSimplify"`
	WithStack           bool   `yaml:"withStack"`
}

type Minio struct {
	Bucket          string `yaml:"bucket"`
	AccessKeyID     string `yaml:"accessKeyID"`
	SecretAccessKey string `yaml:"secretAccessKey"`
	SessionToken    string `yaml:"sessionToken"`
	InternalAddress string `yaml:"internalAddress"`
	ExternalAddress string `yaml:"externalAddress"`
	PublicRead      bool   `yaml:"publicRead"`
}

type Mongo struct {
	URI            string   `yaml:"uri"`
	Address        []string `yaml:"address"`
	Database       string   `yaml:"database"`
	Username       string   `yaml:"username"`
	Password       string   `yaml:"password"`
	AuthSource     string   `yaml:"authSource"`
	MaxPoolSize    int      `yaml:"maxPoolSize"`
	MaxRetry       int      `yaml:"maxRetry"`
	MongoMode      string   `yaml:"mongoMode"`
	ReplicaSet     ReplicaSetConfig
	ReadPreference ReadPrefConfig
	WriteConcern   WriteConcernConfig
}

type ReplicaSetConfig struct {
	Name         string        `yaml:"name"`
	Hosts        []string      `yaml:"hosts"`
	ReadConcern  string        `yaml:"readConcern"`
	MaxStaleness time.Duration `yaml:"maxStaleness"`
}

type ReadPrefConfig struct {
	Mode         string              `yaml:"mode"`
	TagSets      []map[string]string `yaml:"tagSets"`
	MaxStaleness time.Duration       `yaml:"maxStaleness"`
}

type WriteConcernConfig struct {
	W        any           `yaml:"w"`
	J        bool          `yaml:"j"`
	WTimeout time.Duration `yaml:"wtimeout"`
}

type Kafka struct {
	Username           string   `yaml:"username"`
	Password           string   `yaml:"password"`
	ProducerAck        string   `yaml:"producerAck"`
	CompressType       string   `yaml:"compressType"`
	Address            []string `yaml:"address"`
	ToRedisTopic       string   `yaml:"toRedisTopic"`
	ToMongoTopic       string   `yaml:"toMongoTopic"`
	ToPushTopic        string   `yaml:"toPushTopic"`
	ToOfflinePushTopic string   `yaml:"toOfflinePushTopic"`
	ToRedisGroupID     string   `yaml:"toRedisGroupID"`
	ToMongoGroupID     string   `yaml:"toMongoGroupID"`
	ToPushGroupID      string   `yaml:"toPushGroupID"`
	ToOfflineGroupID   string   `yaml:"toOfflinePushGroupID"`

	Tls TLSConfig `yaml:"tls"`
}
type TLSConfig struct {
	EnableTLS          bool   `yaml:"enableTLS"`
	CACrt              string `yaml:"caCrt"`
	ClientCrt          string `yaml:"clientCrt"`
	ClientKey          string `yaml:"clientKey"`
	ClientKeyPwd       string `yaml:"clientKeyPwd"`
	InsecureSkipVerify bool   `yaml:"insecureSkipVerify"`
}

type API struct {
	Api struct {
		ListenIP         string `yaml:"listenIP"`
		Ports            []int  `yaml:"ports"`
		RegisterIP       string `yaml:"registerIP"`
		CompressionLevel int    `yaml:"compressionLevel"`
	} `yaml:"api"`
	Prometheus struct {
		Enable       bool   `yaml:"enable"`
		AutoSetPorts bool   `yaml:"autoSetPorts"`
		Ports        []int  `yaml:"ports"`
		GrafanaURL   string `yaml:"grafanaURL"`
	} `yaml:"prometheus"`

	RateLimiter RateLimiter `yaml:"rateLimiter"`
}

type RateLimiter struct {
	Enable       bool          `yaml:"enable"`
	Window       time.Duration `yaml:"window"`
	Bucket       int           `yaml:"bucket"`
	CPUThreshold int64         `yaml:"cpuThreshold"`
}

type CircuitBreaker struct {
	Enable  bool          `yaml:"enable"`
	Window  time.Duration `yaml:"window"`
	Bucket  int           `yaml:"bucket"`
	Success float64       `yaml:"success"`
	Request int64         `yaml:"request"`
}

type CronTask struct {
	CronExecuteTime   string   `yaml:"cronExecuteTime"`
	RetainChatRecords int      `yaml:"retainChatRecords"`
	FileExpireTime    int      `yaml:"fileExpireTime"`
	DeleteObjectType  []string `yaml:"deleteObjectType"`
	// AttachmentGC configures the attachment garbage collector. It is off
	// unless Enable is true: a physical deletion is irreversible, so a
	// deployment has to opt in explicitly.
	AttachmentGC AttachmentGC `yaml:"attachmentGC"`
}

// AttachmentGC configures the Attachment GC Worker.
//
// The collector only ever reclaims objects that have a record in the
// attachment store, and it only records a deletion after the provider proved
// that no version remains. A deployment that cannot prove that must not run it.
type AttachmentGC struct {
	// Enable registers the collector. False registers nothing and deletes
	// nothing.
	Enable bool `yaml:"enable"`
	// SweepInterval is how often the worker runs the persisted delete tasks
	// that are due. It is one ticker for the whole worker: no attachment ever
	// gets a timer of its own.
	SweepInterval time.Duration `yaml:"sweepInterval"`
	// ScanCron is an optional cron specification for the periodic sweeps.
	// An empty value registers no sweep.
	ScanCron string `yaml:"scanCron"`
	// TaskBatch bounds one pass over the due delete tasks.
	TaskBatch int `yaml:"taskBatch"`
	// ScanLimit bounds one sweep.
	ScanLimit int `yaml:"scanLimit"`
	// OrphanIdleMs is how long an uploaded object must be idle before the
	// orphan sweep considers it. Zero uses the reviewed default.
	OrphanIdleMs int64 `yaml:"orphanIdleMs"`
	// UploadPrefix is the object-key prefix under which unfinished multipart
	// uploads are enumerated. An empty value skips that sweep: enumerating a
	// whole bucket is not something a deployment should get by accident.
	UploadPrefix string `yaml:"uploadPrefix"`
	// Providers is the FORMER location of the collector's endpoints.
	//
	// It moved to openim-attachment.yml (attachment.gc.providers) so that the
	// engine and bucket names the uploader writes and the collector reads can
	// never drift apart. The field is kept only to detect a deployment that
	// still carries the old key: an enabled collector then refuses to
	// register instead of reclaiming from a configuration nobody declared.
	Providers []AttachmentGCProvider `yaml:"providers"`
}

// AttachmentGCProvider is one S3-compatible endpoint and the single bucket the
// collector is bound to.
type AttachmentGCProvider struct {
	Engine          string `yaml:"engine"`
	Bucket          string `yaml:"bucket"`
	Endpoint        string `yaml:"endpoint"`
	AccessKeyID     string `yaml:"accessKeyID"`
	SecretAccessKey string `yaml:"secretAccessKey"`
	SessionToken    string `yaml:"sessionToken"`
	Region          string `yaml:"region"`
}

// AttachmentStorageTier is one configured preset of the SERVER STORAGE
// lifetime.
//
// A tier name is never an authority: the server answers with the authoritative
// deadline. An invalid list (a tier without a name, a duplicate name or a
// negative lifetime) makes an enabled deployment refuse to start.
type AttachmentStorageTier struct {
	Name string `yaml:"name"`
	// TTL is the server storage lifetime of the tier. Zero means permanent.
	TTL time.Duration `yaml:"ttl"`
}

// AttachmentGCStorage is the collector's view of the object storage.
//
// It is deliberately part of the attachment configuration and not of the cron
// task configuration: the collector looks a provider up by the engine name and
// the bucket recorded on an object, and those are written by the upload path.
// Two configuration files would let the two sides drift apart, and a drifted
// name makes a historical object unreclaimable.
type AttachmentGCStorage struct {
	// Providers lists the object-storage providers the collector may reclaim
	// from, keyed by the provider name recorded on the object. A historical
	// object is looked up by that recorded name and never by a current
	// default, so switching the storage backend does not strand old objects.
	Providers []AttachmentGCProvider `yaml:"providers"`
}

// AttachmentUploadEngine is the provider name the attachment UPLOAD path
// records on every object it creates.
//
// It is the engine name of the adapter the upload path builds. The upload path
// refuses to mount when its adapter reports any other name, so this constant
// cannot silently drift away from the adapter, and the collector can require
// an entry under exactly this name for the current bucket.
const AttachmentUploadEngine = "minio"

type OfflinePushConfig struct {
	Enable bool   `yaml:"enable"`
	Title  string `yaml:"title"`
	Desc   string `yaml:"desc"`
	Ext    string `yaml:"ext"`
}

type NotificationConfig struct {
	IsSendMsg        bool              `yaml:"isSendMsg"`
	ReliabilityLevel int               `yaml:"reliabilityLevel"`
	UnreadCount      bool              `yaml:"unreadCount"`
	OfflinePush      OfflinePushConfig `yaml:"offlinePush"`
}

type Notification struct {
	GroupCreated              NotificationConfig `yaml:"groupCreated"`
	GroupInfoSet              NotificationConfig `yaml:"groupInfoSet"`
	JoinGroupApplication      NotificationConfig `yaml:"joinGroupApplication"`
	MemberQuit                NotificationConfig `yaml:"memberQuit"`
	GroupApplicationAccepted  NotificationConfig `yaml:"groupApplicationAccepted"`
	GroupApplicationRejected  NotificationConfig `yaml:"groupApplicationRejected"`
	GroupOwnerTransferred     NotificationConfig `yaml:"groupOwnerTransferred"`
	MemberKicked              NotificationConfig `yaml:"memberKicked"`
	MemberInvited             NotificationConfig `yaml:"memberInvited"`
	MemberEnter               NotificationConfig `yaml:"memberEnter"`
	GroupDismissed            NotificationConfig `yaml:"groupDismissed"`
	GroupMuted                NotificationConfig `yaml:"groupMuted"`
	GroupCancelMuted          NotificationConfig `yaml:"groupCancelMuted"`
	GroupMemberMuted          NotificationConfig `yaml:"groupMemberMuted"`
	GroupMemberCancelMuted    NotificationConfig `yaml:"groupMemberCancelMuted"`
	GroupMemberInfoSet        NotificationConfig `yaml:"groupMemberInfoSet"`
	GroupMemberSetToAdmin     NotificationConfig `yaml:"groupMemberSetToAdmin"`
	GroupMemberSetToOrdinary  NotificationConfig `yaml:"groupMemberSetToOrdinaryUser"`
	GroupInfoSetAnnouncement  NotificationConfig `yaml:"groupInfoSetAnnouncement"`
	GroupInfoSetName          NotificationConfig `yaml:"groupInfoSetName"`
	FriendApplicationAdded    NotificationConfig `yaml:"friendApplicationAdded"`
	FriendApplicationApproved NotificationConfig `yaml:"friendApplicationApproved"`
	FriendApplicationRejected NotificationConfig `yaml:"friendApplicationRejected"`
	FriendAdded               NotificationConfig `yaml:"friendAdded"`
	FriendDeleted             NotificationConfig `yaml:"friendDeleted"`
	FriendRemarkSet           NotificationConfig `yaml:"friendRemarkSet"`
	BlackAdded                NotificationConfig `yaml:"blackAdded"`
	BlackDeleted              NotificationConfig `yaml:"blackDeleted"`
	FriendInfoUpdated         NotificationConfig `yaml:"friendInfoUpdated"`
	UserInfoUpdated           NotificationConfig `yaml:"userInfoUpdated"`
	UserStatusChanged         NotificationConfig `yaml:"userStatusChanged"`
	ConversationChanged       NotificationConfig `yaml:"conversationChanged"`
	ConversationSetPrivate    NotificationConfig `yaml:"conversationSetPrivate"`
}

type Prometheus struct {
	Enable bool  `yaml:"enable"`
	Ports  []int `yaml:"ports"`
}

type MsgGateway struct {
	RPC         RPC        `yaml:"rpc"`
	Prometheus  Prometheus `yaml:"prometheus"`
	ListenIP    string     `yaml:"listenIP"`
	LongConnSvr struct {
		Ports               []int `yaml:"ports"`
		WebsocketMaxConnNum int   `yaml:"websocketMaxConnNum"`
		WebsocketMaxMsgLen  int   `yaml:"websocketMaxMsgLen"`
		WebsocketTimeout    int   `yaml:"websocketTimeout"`
	} `yaml:"longConnSvr"`
	RateLimiter    RateLimiter    `yaml:"rateLimiter"`
	CircuitBreaker CircuitBreaker `yaml:"circuitBreaker"`
}

type MsgTransfer struct {
	Prometheus struct {
		Enable       bool  `yaml:"enable"`
		AutoSetPorts bool  `yaml:"autoSetPorts"`
		Ports        []int `yaml:"ports"`
	} `yaml:"prometheus"`
	RateLimiter    RateLimiter    `yaml:"rateLimiter"`
	CircuitBreaker CircuitBreaker `yaml:"circuitBreaker"`
}

type Push struct {
	RPC                  RPC        `yaml:"rpc"`
	Prometheus           Prometheus `yaml:"prometheus"`
	MaxConcurrentWorkers int        `yaml:"maxConcurrentWorkers"`
	Enable               string     `yaml:"enable"`
	GeTui                struct {
		PushUrl      string `yaml:"pushUrl"`
		MasterSecret string `yaml:"masterSecret"`
		AppKey       string `yaml:"appKey"`
		Intent       string `yaml:"intent"`
		ChannelID    string `yaml:"channelID"`
		ChannelName  string `yaml:"channelName"`
	} `yaml:"geTui"`
	FCM struct {
		FilePath string `yaml:"filePath"`
		AuthURL  string `yaml:"authURL"`
	} `yaml:"fcm"`
	JPush struct {
		AppKey       string `yaml:"appKey"`
		MasterSecret string `yaml:"masterSecret"`
		PushURL      string `yaml:"pushURL"`
		PushIntent   string `yaml:"pushIntent"`
	} `yaml:"jpush"`
	IOSPush struct {
		PushSound  string `yaml:"pushSound"`
		BadgeCount bool   `yaml:"badgeCount"`
		Production bool   `yaml:"production"`
	} `yaml:"iosPush"`
	FullUserCache  bool           `yaml:"fullUserCache"`
	RateLimiter    RateLimiter    `yaml:"rateLimiter"`
	CircuitBreaker CircuitBreaker `yaml:"circuitBreaker"`
}

type Auth struct {
	RPC         RPC        `yaml:"rpc"`
	Prometheus  Prometheus `yaml:"prometheus"`
	TokenPolicy struct {
		Expire int64 `yaml:"expire"`
	} `yaml:"tokenPolicy"`
	RateLimiter    RateLimiter    `yaml:"rateLimiter"`
	CircuitBreaker CircuitBreaker `yaml:"circuitBreaker"`
}

// E2EE holds the configuration of the end-to-end encryption RPC domain.
//
// The three switches are deliberately separate, because they answer different
// questions and must never be collapsed into one flag (AGENTS.md section 26):
//
//   - Enabled answers "does this deployment understand the E2EE modules at
//     all". It is a deployment compatibility switch.
//   - UserVisible answers "may a client offer E2EE to a user".
//   - SecurityEnforced answers "must an E2EE conversation refuse plaintext".
//
// Turning any of them off must never make an existing E2EE session accept
// plaintext, and must never unlock data that has already expired.
type E2EE struct {
	RPC            RPC            `yaml:"rpc"`
	Prometheus     Prometheus     `yaml:"prometheus"`
	RateLimiter    RateLimiter    `yaml:"rateLimiter"`
	CircuitBreaker CircuitBreaker `yaml:"circuitBreaker"`

	Enabled          bool `yaml:"enabled"`
	UserVisible      bool `yaml:"userVisible"`
	SecurityEnforced bool `yaml:"securityEnforced"`

	// The lowest secure client version this deployment accepts. A client below
	// it must be refused, not downgraded.
	MinSecureVersion string `yaml:"minSecureVersion"`
	// Cipher suites this deployment understands. Used for capability
	// negotiation, never for downgrade.
	SupportedCipherSuites []string `yaml:"supportedCipherSuites"`
	// Hard limit on an envelope, enforced before any parsing.
	MaxEnvelopeBytes int `yaml:"maxEnvelopeBytes"`

	// DirectorySigningKeySeed is the base64 encoded Ed25519 seed of the
	// independent server directory signing key.
	//
	// It must never be a user device key, the JWT secret or a TLS key. A
	// deployment that offers E2EE without it must refuse to start, because it
	// could not sign a directory checkpoint and a client could not detect a
	// rolled-back directory.
	DirectorySigningKeySeed string `yaml:"directorySigningKeySeed"`
	// DirectorySigningKeyID identifies that key, so rotating it is visible
	// instead of silent.
	DirectorySigningKeyID string `yaml:"directorySigningKeyId"`

	// Account device policy (AGENTS.md section 35).
	//
	// MaxDevices of 0 means no limit. A reached limit must be surfaced to the
	// user, never resolved by silently evicting a trusted device.
	MaxDevices int32 `yaml:"maxDevices"`
	// IdleExpiryMs expires an idle credential. 0 disables idle expiry.
	IdleExpiryMs int64 `yaml:"idleExpiryMs"`
	// TemporaryGuestAllowed allows a temporary guest session, which never
	// restores history and never authorizes another device.
	TemporaryGuestAllowed bool `yaml:"temporaryGuestAllowed"`

	// Key package inventory (AGENTS.md section 36).
	//
	// A reached limit is refused, never resolved by silently dropping stored
	// material. Zero means "use the built-in default", not "unlimited".
	MaxKeyPackagesPerDevice int `yaml:"maxKeyPackagesPerDevice"`
	MaxKeyPackagesPerUpload int `yaml:"maxKeyPackagesPerUpload"`
	// MaxKeyPackageBytes caps the opaque material of one package.
	MaxKeyPackageBytes int `yaml:"maxKeyPackageBytes"`
	// MaxKeyPackageTTLMs caps how long a package may stay valid. Material that
	// would outlive it is refused instead of being kept indefinitely.
	MaxKeyPackageTTLMs int64 `yaml:"maxKeyPackageTTLMs"`
	// KeyPackageLowWatermark is the level below which a device should
	// replenish. It is reported in logs, never used to hand out material that
	// is not there.
	KeyPackageLowWatermark int `yaml:"keyPackageLowWatermark"`
	// Per-device request rate. Zero means "use the built-in default".
	KeyPackageUploadsPerMinute int `yaml:"keyPackageUploadsPerMinute"`
	KeyPackageFetchesPerMinute int `yaml:"keyPackageFetchesPerMinute"`
	// ChallengeTTLMs bounds the life of a single-use authorization challenge.
	ChallengeTTLMs int64 `yaml:"challengeTTLMs"`
	// MaxDirectoryEntryTTLMs caps how long a published directory entry may stay
	// valid. An entry that would outlive it, or that never expires, is refused.
	// Zero means "use the built-in default", not "unlimited".
	MaxDirectoryEntryTTLMs int64 `yaml:"maxDirectoryEntryTTLMs"`

	// Capability negotiation (AGENTS.md section 45).
	//
	// CapabilityTTLMs caps how long a capability declaration may stay valid.
	// A declaration that would outlive it is refused instead of being cached
	// indefinitely. Zero means "use the built-in default".
	CapabilityTTLMs int64 `yaml:"capabilityTTLMs"`
	// RequiredCapabilities is the minimum policy of a conversation: every
	// device of the conversation must declare them. Names are the protocol
	// enum names, for example CAPABILITY_SINGLE_CHAT_E2EE. An unknown name
	// makes an enabled deployment refuse to start.
	RequiredCapabilities []string `yaml:"requiredCapabilities"`
	// SecurityRequiredCapabilities is the subset whose absence must block the
	// operation and prompt for an update, instead of only hiding a feature.
	SecurityRequiredCapabilities []string `yaml:"securityRequiredCapabilities"`
	// KnownCapabilityOptions lists the option names this deployment
	// understands. A mandatory option outside this list is refused: an option
	// nobody understands must never be silently ignored.
	KnownCapabilityOptions []string `yaml:"knownCapabilityOptions"`
}

func (e *E2EE) GetConfigFileName() string {
	return OpenIMRPCE2EECfgFileName
}

// Attachment holds the configuration of the E2EE attachment RPC domain.
//
// It is deliberately separate from the legacy `third` object configuration:
// an E2EE attachment must never travel through the plaintext upload path, and
// it must never be deduplicated on a plaintext hash.
type Attachment struct {
	RPC            RPC            `yaml:"rpc"`
	Prometheus     Prometheus     `yaml:"prometheus"`
	RateLimiter    RateLimiter    `yaml:"rateLimiter"`
	CircuitBreaker CircuitBreaker `yaml:"circuitBreaker"`

	// Enabled answers whether this deployment offers E2EE attachments at all.
	// A deployment that does not must refuse the RPCs instead of quietly
	// serving them.
	Enabled bool `yaml:"enabled"`

	// ObjectKeyPrefix is prepended to every object key. It must not encode
	// anything about the attachment itself.
	ObjectKeyPrefix string `yaml:"objectKeyPrefix"`

	// Minio is the object-storage endpoint and credential the UPLOAD and the
	// DOWNLOAD path use.
	//
	// It reuses the deployment's existing MinIO configuration shape and
	// adapter, but it is a SEPARATE credential set: the legacy plaintext
	// upload path must not share one identity with the encrypted attachment
	// path, and the garbage collector keeps its own credential set in GC
	// below, because a collector needs to delete while an uploader must not
	// be able to.
	Minio Minio `yaml:"minio"`

	// GC holds the collector's object-storage endpoints and credentials.
	//
	// They live in THIS file, next to the upload and download credential, so
	// that the engine and bucket names the uploader writes and the collector
	// reads can never drift apart (ADR 0010 constraint 4). The credential
	// sets stay separate: an uploader must not be able to delete.
	GC AttachmentGCStorage `yaml:"gc"`

	// DefaultStorageTTL is the SERVER STORAGE lifetime a request gets when it
	// asks for the deployment default.
	DefaultStorageTTL time.Duration `yaml:"defaultStorageTTL"`
	// MaxStorageTTL is the deployment maximum. A sender may shorten the
	// lifetime, never extend it beyond this value.
	MaxStorageTTL time.Duration `yaml:"maxStorageTTL"`
	// UploadSessionTTL is how long an unfinished upload session stays usable.
	UploadSessionTTL time.Duration `yaml:"uploadSessionTTL"`
	// UnreferencedTTL reclaims an uploaded object no message ever referenced.
	UnreferencedTTL time.Duration `yaml:"unreferencedTTL"`
	// DownloadCredentialTTL is how long a download credential stays valid. It
	// must stay short: a signed URL cannot be withdrawn before it expires.
	DownloadCredentialTTL time.Duration `yaml:"downloadCredentialTTL"`

	// CallTimeout bounds one attachment RPC. An object storage call can
	// hang, and without a bound an attachment request would hold a goroutine
	// for as long as the provider stalls. Zero uses the reviewed default.
	CallTimeout time.Duration `yaml:"callTimeout"`

	// MaxCiphertextLength bounds one object.
	MaxCiphertextLength int64 `yaml:"maxCiphertextLength"`
	// MaxParts bounds the number of transfer parts of one upload.
	MaxParts int32 `yaml:"maxParts"`

	// MaxConcurrent bounds how many attachment calls may be in flight at
	// once. It is the domain's own resource ceiling inside the process it
	// shares with the key service, and it is never switched off: a zero value
	// uses the reviewed default instead of meaning "unlimited".
	MaxConcurrent int `yaml:"maxConcurrent"`

	// StorageTiers are the configured presets of the SERVER STORAGE lifetime.
	//
	// The protocol deliberately does not hard-code them, so a deployment can
	// add or remove one without a protocol change. An empty list accepts any
	// positive fixed lifetime, which is what a deployment that declares no
	// tiers gets. A non-empty list with AllowCustomLifetime false refuses a
	// fixed lifetime that is not one of the tiers instead of silently
	// replacing it with another lifetime.
	StorageTiers []AttachmentStorageTier `yaml:"storageTiers"`
	// AllowCustomLifetime accepts a fixed lifetime that is not a tier.
	AllowCustomLifetime bool `yaml:"allowCustomLifetime"`
}

func (a *Attachment) GetConfigFileName() string {
	return OpenIMRPCAttachmentCfgFileName
}

type Conversation struct {
	RPC            RPC            `yaml:"rpc"`
	Prometheus     Prometheus     `yaml:"prometheus"`
	RateLimiter    RateLimiter    `yaml:"rateLimiter"`
	CircuitBreaker CircuitBreaker `yaml:"circuitBreaker"`
}

type Friend struct {
	RPC            RPC            `yaml:"rpc"`
	Prometheus     Prometheus     `yaml:"prometheus"`
	RateLimiter    RateLimiter    `yaml:"rateLimiter"`
	CircuitBreaker CircuitBreaker `yaml:"circuitBreaker"`
}

type Group struct {
	RPC                        RPC            `yaml:"rpc"`
	Prometheus                 Prometheus     `yaml:"prometheus"`
	EnableHistoryForNewMembers bool           `yaml:"enableHistoryForNewMembers"`
	RateLimiter                RateLimiter    `yaml:"rateLimiter"`
	CircuitBreaker             CircuitBreaker `yaml:"circuitBreaker"`
}

type Msg struct {
	RPC            RPC            `yaml:"rpc"`
	Prometheus     Prometheus     `yaml:"prometheus"`
	FriendVerify   bool           `yaml:"friendVerify"`
	RateLimiter    RateLimiter    `yaml:"rateLimiter"`
	CircuitBreaker CircuitBreaker `yaml:"circuitBreaker"`
}

type Third struct {
	RPC        RPC        `yaml:"rpc"`
	Prometheus Prometheus `yaml:"prometheus"`
	Object     struct {
		Enable string `yaml:"enable"`
		Cos    Cos    `yaml:"cos"`
		Oss    Oss    `yaml:"oss"`
		Kodo   Kodo   `yaml:"kodo"`
		Aws    Aws    `yaml:"aws"`
		// SignExpire is how long a signed object URL stays valid; zero means it never expires.
		SignExpire time.Duration `yaml:"signExpire"`
		// SignRequiredAfter is the unix millisecond cutoff before which unsigned object URLs are allowed.
		SignRequiredAfter int64 `yaml:"signRequiredAfter"`
	} `yaml:"object"`
	RateLimiter    RateLimiter    `yaml:"rateLimiter"`
	CircuitBreaker CircuitBreaker `yaml:"circuitBreaker"`
}
type Cos struct {
	BucketURL    string `yaml:"bucketURL"`
	SecretID     string `yaml:"secretID"`
	SecretKey    string `yaml:"secretKey"`
	SessionToken string `yaml:"sessionToken"`
	PublicRead   bool   `yaml:"publicRead"`
}
type Oss struct {
	Endpoint        string `yaml:"endpoint"`
	Bucket          string `yaml:"bucket"`
	BucketURL       string `yaml:"bucketURL"`
	AccessKeyID     string `yaml:"accessKeyID"`
	AccessKeySecret string `yaml:"accessKeySecret"`
	SessionToken    string `yaml:"sessionToken"`
	PublicRead      bool   `yaml:"publicRead"`
}

type Kodo struct {
	Endpoint        string `yaml:"endpoint"`
	Bucket          string `yaml:"bucket"`
	BucketURL       string `yaml:"bucketURL"`
	AccessKeyID     string `yaml:"accessKeyID"`
	AccessKeySecret string `yaml:"accessKeySecret"`
	SessionToken    string `yaml:"sessionToken"`
	PublicRead      bool   `yaml:"publicRead"`
}

type Aws struct {
	Region          string `yaml:"region"`
	Bucket          string `yaml:"bucket"`
	AccessKeyID     string `yaml:"accessKeyID"`
	SecretAccessKey string `yaml:"secretAccessKey"`
	SessionToken    string `yaml:"sessionToken"`
	PublicRead      bool   `yaml:"publicRead"`
}

type User struct {
	RPC            RPC            `yaml:"rpc"`
	Prometheus     Prometheus     `yaml:"prometheus"`
	RateLimiter    RateLimiter    `yaml:"rateLimiter"`
	CircuitBreaker CircuitBreaker `yaml:"circuitBreaker"`
}

type RPC struct {
	RegisterIP   string `yaml:"registerIP"`
	ListenIP     string `yaml:"listenIP"`
	AutoSetPorts bool   `yaml:"autoSetPorts"`
	Ports        []int  `yaml:"ports"`
}

type Redis struct {
	Disable      bool     `yaml:"-"`
	Address      []string `yaml:"address"`
	Username     string   `yaml:"username"`
	Password     string   `yaml:"password"`
	RedisMode    string   `yaml:"redisMode"`
	DB           int      `yaml:"db"`
	MaxRetry     int      `yaml:"maxRetry"`
	PoolSize     int      `yaml:"poolSize"`
	SentinelMode Sentinel `yaml:"sentinelMode"`
}

type Sentinel struct {
	MasterName     string   `yaml:"masterName"`
	SentinelAddrs  []string `yaml:"sentinelsAddrs"`
	RouteByLatency bool     `yaml:"routeByLatency"`
	RouteRandomly  bool     `yaml:"routeRandomly"`
}

type BeforeConfig struct {
	Enable         bool    `yaml:"enable"`
	Timeout        int     `yaml:"timeout"`
	FailedContinue bool    `yaml:"failedContinue"`
	DeniedTypes    []int32 `yaml:"deniedTypes"`
}

type AfterConfig struct {
	Enable       bool     `yaml:"enable"`
	Timeout      int      `yaml:"timeout"`
	AttentionIds []string `yaml:"attentionIds"`
	DeniedTypes  []int32  `yaml:"deniedTypes"`
}

type Share struct {
	Secret string         `yaml:"secret"`
	Queue  EngineSelector `yaml:"queue"`
	// TenantID identifies this deployment. Every device trust signature is bound
	// to it, so a signature made against one deployment cannot be replayed
	// against another (ADR 0004). It is shared configuration on purpose: the
	// auth domain and the E2EE domain must agree on it, and two sources would
	// drift.
	TenantID    string `yaml:"tenantID"`
	IMAdminUser struct {
		UserIDs   []string `yaml:"userIDs"`
		Nicknames []string `yaml:"nicknames"`
	} `yaml:"imAdminUser"`
	MultiLogin     MultiLogin     `yaml:"multiLogin"`
	RPCMaxBodySize MaxRequestBody `yaml:"rpcMaxBodySize"`
	InternalRPC    InternalRPC    `yaml:"internalRpc"`
	Permissions    Permissions    `yaml:"permissions"`
}

// Permissions holds the explicit grants of fine-grained administrative
// permissions (maintainer decision 2026-12-31). Every permission is denied
// until it is granted here: holding an administrator account never implies
// a permission. An empty grant list therefore denies every permission,
// which is the default of a new deployment.
type Permissions struct {
	Grants []PermissionGrant `yaml:"grants"`
}

// PermissionGrant is one explicit grant of one permission to one account.
// Basis is the evidence recorded in the audit record, so a grant without a
// basis is refused and the service does not start.
type PermissionGrant struct {
	Permission    string `yaml:"permission"`
	GranteeUserID string `yaml:"granteeUserID"`
	GrantedBy     string `yaml:"grantedBy"`
	Basis         string `yaml:"basis"`
	GrantedAtMs   int64  `yaml:"grantedAtMs"`
	Source        string `yaml:"source"`
}

// InternalRPC configures the standalone cross-instance RPC entry
// (POST /internal/api_invoke_rpc). The entry is reachable without a token, so
// it stays disabled until an operator provisions credentials: with Enabled
// false the route is not registered and no cross-instance call leaves this
// instance.
type InternalRPC struct {
	// Enabled turns the entry on. It is false by default on purpose.
	Enabled bool `yaml:"enabled"`
	// Self names the credential this instance presents to its peers.
	Self string `yaml:"self"`
	// Credentials is the set of caller credentials this instance accepts.
	Credentials []InternalRPCCredential `yaml:"credentials"`
	// AllowSourceCIDRs restricts the transport peer addresses the entry
	// accepts. It must not be empty when the entry is enabled and a catch-all
	// prefix is refused: an unrestricted entry does not satisfy the network
	// scope condition. A forwarded header is never consulted.
	AllowSourceCIDRs []string `yaml:"allowSourceCIDRs"`
	// RateLimitPerSecond and RateLimitBurst bound the calls one credential may
	// make. Both must be positive when the entry is enabled.
	RateLimitPerSecond int `yaml:"rateLimitPerSecond"`
	RateLimitBurst     int `yaml:"rateLimitBurst"`
	// InvokeTimeoutMs bounds one relayed call. It must be positive and must
	// stay below the caller side timeout, otherwise the peer answers after the
	// caller already gave up.
	InvokeTimeoutMs int `yaml:"invokeTimeoutMs"`
}

// InternalRPCCredential is one caller identity of the cross-instance entry.
type InternalRPCCredential struct {
	ID     string `yaml:"id"`
	Secret string `yaml:"secret"`
	// AllowMethods is an explicit allowlist of full method names such as
	// /openim.msggateway.msgGateway/GetUsersOnlineStatus. Wildcards are refused.
	AllowMethods []string `yaml:"allowMethods"`
	// AllowAssertOpUserID allows the caller to assert the operating user.
	AllowAssertOpUserID bool `yaml:"allowAssertOpUserID"`
	// AllowAssertAdmin allows the caller to assert administrator authority.
	// It is false by default: the entry must not grant administrator rights.
	AllowAssertAdmin bool `yaml:"allowAssertAdmin"`
}

type MaxRequestBody struct {
	RequestMaxBodySize  int `yaml:"requestMaxBodySize"`
	ResponseMaxBodySize int `yaml:"responseMaxBodySize"`
}

type MultiLogin struct {
	Policy       int `yaml:"policy"`
	MaxNumOneEnd int `yaml:"maxNumOneEnd"`
}

type RpcService struct {
	User           string `yaml:"user"`
	Friend         string `yaml:"friend"`
	Msg            string `yaml:"msg"`
	Push           string `yaml:"push"`
	MessageGateway string `yaml:"messageGateway"`
	Group          string `yaml:"group"`
	Auth           string `yaml:"auth"`
	Conversation   string `yaml:"conversation"`
	Third          string `yaml:"third"`
	E2EE           string `yaml:"e2ee"`
}

func (r *RpcService) GetServiceNames() []string {
	return []string{
		r.User,
		r.Friend,
		r.Msg,
		r.Push,
		r.MessageGateway,
		r.Group,
		r.Auth,
		r.Conversation,
		r.Third,
		r.E2EE,
	}
}

// FullConfig stores all configurations for before and after events
type Webhooks struct {
	URL                                 string       `yaml:"url"`
	BeforeSendSingleMsg                 BeforeConfig `yaml:"beforeSendSingleMsg"`
	BeforeUpdateUserInfoEx              BeforeConfig `yaml:"beforeUpdateUserInfoEx"`
	AfterUpdateUserInfoEx               AfterConfig  `yaml:"afterUpdateUserInfoEx"`
	AfterSendSingleMsg                  AfterConfig  `yaml:"afterSendSingleMsg"`
	BeforeSendGroupMsg                  BeforeConfig `yaml:"beforeSendGroupMsg"`
	BeforeMsgModify                     BeforeConfig `yaml:"beforeMsgModify"`
	AfterSendGroupMsg                   AfterConfig  `yaml:"afterSendGroupMsg"`
	AfterMsgSaveDB                      AfterConfig  `yaml:"afterMsgSaveDB"`
	AfterUserOnline                     AfterConfig  `yaml:"afterUserOnline"`
	AfterUserOffline                    AfterConfig  `yaml:"afterUserOffline"`
	AfterUserKickOff                    AfterConfig  `yaml:"afterUserKickOff"`
	BeforeOfflinePush                   BeforeConfig `yaml:"beforeOfflinePush"`
	BeforeOnlinePush                    BeforeConfig `yaml:"beforeOnlinePush"`
	BeforeGroupOnlinePush               BeforeConfig `yaml:"beforeGroupOnlinePush"`
	BeforeAddFriend                     BeforeConfig `yaml:"beforeAddFriend"`
	BeforeUpdateUserInfo                BeforeConfig `yaml:"beforeUpdateUserInfo"`
	AfterUpdateUserInfo                 AfterConfig  `yaml:"afterUpdateUserInfo"`
	BeforeCreateGroup                   BeforeConfig `yaml:"beforeCreateGroup"`
	AfterCreateGroup                    AfterConfig  `yaml:"afterCreateGroup"`
	BeforeMemberJoinGroup               BeforeConfig `yaml:"beforeMemberJoinGroup"`
	BeforeSetGroupMemberInfo            BeforeConfig `yaml:"beforeSetGroupMemberInfo"`
	AfterSetGroupMemberInfo             AfterConfig  `yaml:"afterSetGroupMemberInfo"`
	AfterQuitGroup                      AfterConfig  `yaml:"afterQuitGroup"`
	AfterKickGroupMember                AfterConfig  `yaml:"afterKickGroupMember"`
	AfterDismissGroup                   AfterConfig  `yaml:"afterDismissGroup"`
	BeforeApplyJoinGroup                BeforeConfig `yaml:"beforeApplyJoinGroup"`
	AfterGroupMsgRead                   AfterConfig  `yaml:"afterGroupMsgRead"`
	AfterSingleMsgRead                  AfterConfig  `yaml:"afterSingleMsgRead"`
	BeforeUserRegister                  BeforeConfig `yaml:"beforeUserRegister"`
	AfterUserRegister                   AfterConfig  `yaml:"afterUserRegister"`
	AfterTransferGroupOwner             AfterConfig  `yaml:"afterTransferGroupOwner"`
	BeforeSetFriendRemark               BeforeConfig `yaml:"beforeSetFriendRemark"`
	AfterSetFriendRemark                AfterConfig  `yaml:"afterSetFriendRemark"`
	AfterGroupMsgRevoke                 AfterConfig  `yaml:"afterGroupMsgRevoke"`
	AfterJoinGroup                      AfterConfig  `yaml:"afterJoinGroup"`
	BeforeInviteUserToGroup             BeforeConfig `yaml:"beforeInviteUserToGroup"`
	AfterSetGroupInfo                   AfterConfig  `yaml:"afterSetGroupInfo"`
	BeforeSetGroupInfo                  BeforeConfig `yaml:"beforeSetGroupInfo"`
	AfterSetGroupInfoEx                 AfterConfig  `yaml:"afterSetGroupInfoEx"`
	BeforeSetGroupInfoEx                BeforeConfig `yaml:"beforeSetGroupInfoEx"`
	AfterRevokeMsg                      AfterConfig  `yaml:"afterRevokeMsg"`
	BeforeAddBlack                      BeforeConfig `yaml:"beforeAddBlack"`
	AfterAddFriend                      AfterConfig  `yaml:"afterAddFriend"`
	BeforeAddFriendAgree                BeforeConfig `yaml:"beforeAddFriendAgree"`
	AfterAddFriendAgree                 AfterConfig  `yaml:"afterAddFriendAgree"`
	AfterDeleteFriend                   AfterConfig  `yaml:"afterDeleteFriend"`
	BeforeImportFriends                 BeforeConfig `yaml:"beforeImportFriends"`
	AfterImportFriends                  AfterConfig  `yaml:"afterImportFriends"`
	AfterRemoveBlack                    AfterConfig  `yaml:"afterRemoveBlack"`
	BeforeCreateSingleChatConversations BeforeConfig `yaml:"beforeCreateSingleChatConversations"`
	AfterCreateSingleChatConversations  AfterConfig  `yaml:"afterCreateSingleChatConversations"`
	BeforeCreateGroupChatConversations  BeforeConfig `yaml:"beforeCreateGroupChatConversations"`
	AfterCreateGroupChatConversations   AfterConfig  `yaml:"afterCreateGroupChatConversations"`
}

type ZooKeeper struct {
	Schema   string   `yaml:"schema"`
	Address  []string `yaml:"address"`
	Username string   `yaml:"username"`
	Password string   `yaml:"password"`
}

type Discovery struct {
	Enable     string     `yaml:"enable"`
	Etcd       Etcd       `yaml:"etcd"`
	Kubernetes Kubernetes `yaml:"kubernetes"`
	RpcService RpcService `yaml:"rpcService"`
}

type Kubernetes struct {
	Namespace string `yaml:"namespace"`
}

type Etcd struct {
	RootDirectory string   `yaml:"rootDirectory"`
	Address       []string `yaml:"address"`
	Username      string   `yaml:"username"`
	Password      string   `yaml:"password"`
}

func (m *Mongo) Build() *mongoutil.Config {
	return &mongoutil.Config{
		Uri:         m.URI,
		Address:     m.Address,
		Database:    m.Database,
		Username:    m.Username,
		Password:    m.Password,
		AuthSource:  m.AuthSource,
		MaxPoolSize: m.MaxPoolSize,
		MaxRetry:    m.MaxRetry,
		MongoMode:   m.MongoMode,
		ReplicaSet: &mongoutil.ReplicaSetConfig{
			Name:         m.ReplicaSet.Name,
			Hosts:        m.ReplicaSet.Hosts,
			ReadConcern:  m.ReplicaSet.ReadConcern,
			MaxStaleness: m.ReplicaSet.MaxStaleness,
		},
		ReadPreference: &mongoutil.ReadPrefConfig{
			Mode:         m.ReadPreference.Mode,
			TagSets:      m.ReadPreference.TagSets,
			MaxStaleness: m.ReadPreference.MaxStaleness,
		},
		WriteConcern: &mongoutil.WriteConcernConfig{
			W:        m.WriteConcern.W,
			J:        m.WriteConcern.J,
			WTimeout: m.WriteConcern.WTimeout,
		},
	}
}

func (r *Redis) Build() *redisutil.Config {
	return &redisutil.Config{
		RedisMode: r.RedisMode,
		Address:   r.Address,
		Username:  r.Username,
		Password:  r.Password,
		DB:        r.DB,
		MaxRetry:  r.MaxRetry,
		PoolSize:  r.PoolSize,
		Sentinel: &redisutil.Sentinel{
			MasterName:     r.SentinelMode.MasterName,
			SentinelAddrs:  r.SentinelMode.SentinelAddrs,
			RouteByLatency: r.SentinelMode.RouteByLatency,
			RouteRandomly:  r.SentinelMode.RouteRandomly,
		},
	}
}

func (k *Kafka) Build() *kafka.Config {
	return &kafka.Config{
		Username:     k.Username,
		Password:     k.Password,
		ProducerAck:  k.ProducerAck,
		CompressType: k.CompressType,
		Addr:         k.Address,
		TLS: kafka.TLSConfig{
			EnableTLS:          k.Tls.EnableTLS,
			CACrt:              k.Tls.CACrt,
			ClientCrt:          k.Tls.ClientCrt,
			ClientKey:          k.Tls.ClientKey,
			ClientKeyPwd:       k.Tls.ClientKeyPwd,
			InsecureSkipVerify: k.Tls.InsecureSkipVerify,
		},
	}
}

func (m *Minio) Build() *minio.Config {
	formatEndpoint := func(address string) string {
		if strings.HasPrefix(address, "http://") || strings.HasPrefix(address, "https://") {
			return address
		}
		return "http://" + address
	}
	return &minio.Config{
		Bucket:          m.Bucket,
		AccessKeyID:     m.AccessKeyID,
		SecretAccessKey: m.SecretAccessKey,
		SessionToken:    m.SessionToken,
		PublicRead:      m.PublicRead,
		Endpoint:        formatEndpoint(m.InternalAddress),
		SignEndpoint:    formatEndpoint(m.ExternalAddress),
	}
}

func (c *Cos) Build() *cos.Config {
	return &cos.Config{
		BucketURL:    c.BucketURL,
		SecretID:     c.SecretID,
		SecretKey:    c.SecretKey,
		SessionToken: c.SessionToken,
		PublicRead:   c.PublicRead,
	}
}

func (o *Oss) Build() *oss.Config {
	return &oss.Config{
		Endpoint:        o.Endpoint,
		Bucket:          o.Bucket,
		BucketURL:       o.BucketURL,
		AccessKeyID:     o.AccessKeyID,
		AccessKeySecret: o.AccessKeySecret,
		SessionToken:    o.SessionToken,
		PublicRead:      o.PublicRead,
	}
}

func (o *Kodo) Build() *kodo.Config {
	return &kodo.Config{
		Endpoint:        o.Endpoint,
		Bucket:          o.Bucket,
		BucketURL:       o.BucketURL,
		AccessKeyID:     o.AccessKeyID,
		AccessKeySecret: o.AccessKeySecret,
		SessionToken:    o.SessionToken,
		PublicRead:      o.PublicRead,
	}
}

func (o *Aws) Build() *aws.Config {
	return &aws.Config{
		Region:          o.Region,
		Bucket:          o.Bucket,
		AccessKeyID:     o.AccessKeyID,
		SecretAccessKey: o.SecretAccessKey,
		SessionToken:    o.SessionToken,
	}
}

func (l *CacheConfig) Failed() time.Duration {
	return time.Second * time.Duration(l.FailedExpire)
}

func (l *CacheConfig) Success() time.Duration {
	return time.Second * time.Duration(l.SuccessExpire)
}

func (l *CacheConfig) Enable() bool {
	return l.Topic != "" && l.SlotNum > 0 && l.SlotSize > 0
}

func InitNotification(notification *Notification) {
	notification.GroupCreated.UnreadCount = false
	notification.GroupCreated.ReliabilityLevel = 1
	notification.GroupInfoSet.UnreadCount = false
	notification.GroupInfoSet.ReliabilityLevel = 1
	notification.JoinGroupApplication.UnreadCount = false
	notification.JoinGroupApplication.ReliabilityLevel = 1
	notification.MemberQuit.UnreadCount = false
	notification.MemberQuit.ReliabilityLevel = 1
	notification.GroupApplicationAccepted.UnreadCount = false
	notification.GroupApplicationAccepted.ReliabilityLevel = 1
	notification.GroupApplicationRejected.UnreadCount = false
	notification.GroupApplicationRejected.ReliabilityLevel = 1
	notification.GroupOwnerTransferred.UnreadCount = false
	notification.GroupOwnerTransferred.ReliabilityLevel = 1
	notification.MemberKicked.UnreadCount = false
	notification.MemberKicked.ReliabilityLevel = 1
	notification.MemberInvited.UnreadCount = false
	notification.MemberInvited.ReliabilityLevel = 1
	notification.MemberEnter.UnreadCount = false
	notification.MemberEnter.ReliabilityLevel = 1
	notification.GroupDismissed.UnreadCount = false
	notification.GroupDismissed.ReliabilityLevel = 1
	notification.GroupMuted.UnreadCount = false
	notification.GroupMuted.ReliabilityLevel = 1
	notification.GroupCancelMuted.UnreadCount = false
	notification.GroupCancelMuted.ReliabilityLevel = 1
	notification.GroupMemberMuted.UnreadCount = false
	notification.GroupMemberMuted.ReliabilityLevel = 1
	notification.GroupMemberCancelMuted.UnreadCount = false
	notification.GroupMemberCancelMuted.ReliabilityLevel = 1
	notification.GroupMemberInfoSet.UnreadCount = false
	notification.GroupMemberInfoSet.ReliabilityLevel = 1
	notification.GroupMemberSetToAdmin.UnreadCount = false
	notification.GroupMemberSetToAdmin.ReliabilityLevel = 1
	notification.GroupMemberSetToOrdinary.UnreadCount = false
	notification.GroupMemberSetToOrdinary.ReliabilityLevel = 1
	notification.GroupInfoSetAnnouncement.UnreadCount = false
	notification.GroupInfoSetAnnouncement.ReliabilityLevel = 1
	notification.GroupInfoSetName.UnreadCount = false
	notification.GroupInfoSetName.ReliabilityLevel = 1
	notification.FriendApplicationAdded.UnreadCount = false
	notification.FriendApplicationAdded.ReliabilityLevel = 1
	notification.FriendApplicationApproved.UnreadCount = false
	notification.FriendApplicationApproved.ReliabilityLevel = 1
	notification.FriendApplicationRejected.UnreadCount = false
	notification.FriendApplicationRejected.ReliabilityLevel = 1
	notification.FriendAdded.UnreadCount = false
	notification.FriendAdded.ReliabilityLevel = 1
	notification.FriendDeleted.UnreadCount = false
	notification.FriendDeleted.ReliabilityLevel = 1
	notification.FriendRemarkSet.UnreadCount = false
	notification.FriendRemarkSet.ReliabilityLevel = 1
	notification.BlackAdded.UnreadCount = false
	notification.BlackAdded.ReliabilityLevel = 1
	notification.BlackDeleted.UnreadCount = false
	notification.BlackDeleted.ReliabilityLevel = 1
	notification.FriendInfoUpdated.UnreadCount = false
	notification.FriendInfoUpdated.ReliabilityLevel = 1
	notification.UserInfoUpdated.UnreadCount = false
	notification.UserInfoUpdated.ReliabilityLevel = 1
	notification.UserStatusChanged.UnreadCount = false
	notification.UserStatusChanged.ReliabilityLevel = 1
	notification.ConversationChanged.UnreadCount = false
	notification.ConversationChanged.ReliabilityLevel = 1
	notification.ConversationSetPrivate.UnreadCount = false
	notification.ConversationSetPrivate.ReliabilityLevel = 1
}

type AllConfig struct {
	Discovery    Discovery
	Kafka        Kafka
	LocalCache   LocalCache
	Log          Log
	Minio        Minio
	Mongo        Mongo
	Notification Notification
	API          API
	CronTask     CronTask
	MsgGateway   MsgGateway
	MsgTransfer  MsgTransfer
	Push         Push
	Auth         Auth
	Conversation Conversation
	Friend       Friend
	Group        Group
	Msg          Msg
	Third        Third
	User         User
	Redis        Redis
	Share        Share
	Webhooks     Webhooks
	E2EE         E2EE
	// Attachment is the document of the E2EE attachment domain. The cron
	// domain reads it for its collector, so an entry that does not carry it
	// cannot configure the cron domain and refuses to start.
	Attachment Attachment
}

func (a *AllConfig) Name2Config(name string) any {
	switch name {
	case a.Discovery.GetConfigFileName():
		return a.Discovery
	case a.Kafka.GetConfigFileName():
		return a.Kafka
	case a.LocalCache.GetConfigFileName():
		return a.LocalCache
	case a.Log.GetConfigFileName():
		return a.Log
	case a.Minio.GetConfigFileName():
		return a.Minio
	case a.Mongo.GetConfigFileName():
		return a.Mongo
	case a.Notification.GetConfigFileName():
		return a.Notification
	case a.API.GetConfigFileName():
		return a.API
	case a.CronTask.GetConfigFileName():
		return a.CronTask
	case a.MsgGateway.GetConfigFileName():
		return a.MsgGateway
	case a.MsgTransfer.GetConfigFileName():
		return a.MsgTransfer
	case a.Push.GetConfigFileName():
		return a.Push
	case a.Auth.GetConfigFileName():
		return a.Auth
	case a.Conversation.GetConfigFileName():
		return a.Conversation
	case a.Friend.GetConfigFileName():
		return a.Friend
	case a.Group.GetConfigFileName():
		return a.Group
	case a.Msg.GetConfigFileName():
		return a.Msg
	case a.Third.GetConfigFileName():
		return a.Third
	case a.User.GetConfigFileName():
		return a.User
	case a.Redis.GetConfigFileName():
		return a.Redis
	case a.Share.GetConfigFileName():
		return a.Share
	case a.Webhooks.GetConfigFileName():
		return a.Webhooks
	case a.E2EE.GetConfigFileName():
		return a.E2EE
	case a.Attachment.GetConfigFileName():
		return a.Attachment
	default:
		return nil
	}
}

func (a *AllConfig) GetConfigNames() []string {
	return []string{
		a.Discovery.GetConfigFileName(),
		a.Kafka.GetConfigFileName(),
		a.LocalCache.GetConfigFileName(),
		a.Log.GetConfigFileName(),
		a.Minio.GetConfigFileName(),
		a.Mongo.GetConfigFileName(),
		a.Notification.GetConfigFileName(),
		a.API.GetConfigFileName(),
		a.CronTask.GetConfigFileName(),
		a.MsgGateway.GetConfigFileName(),
		a.MsgTransfer.GetConfigFileName(),
		a.Push.GetConfigFileName(),
		a.Auth.GetConfigFileName(),
		a.Conversation.GetConfigFileName(),
		a.Friend.GetConfigFileName(),
		a.Group.GetConfigFileName(),
		a.Msg.GetConfigFileName(),
		a.Third.GetConfigFileName(),
		a.User.GetConfigFileName(),
		a.Redis.GetConfigFileName(),
		a.Share.GetConfigFileName(),
		a.Webhooks.GetConfigFileName(),
		a.E2EE.GetConfigFileName(),
		a.Attachment.GetConfigFileName(),
	}
}

const (
	FileName                         = "config.yaml"
	DiscoveryConfigFilename          = "discovery.yml"
	KafkaConfigFileName              = "kafka.yml"
	LocalCacheConfigFileName         = "local-cache.yml"
	LogConfigFileName                = "log.yml"
	MinioConfigFileName              = "minio.yml"
	MongodbConfigFileName            = "mongodb.yml"
	NotificationFileName             = "notification.yml"
	OpenIMAPICfgFileName             = "openim-api.yml"
	OpenIMCronTaskCfgFileName        = "openim-crontask.yml"
	OpenIMMsgGatewayCfgFileName      = "openim-msggateway.yml"
	OpenIMMsgTransferCfgFileName     = "openim-msgtransfer.yml"
	OpenIMPushCfgFileName            = "openim-push.yml"
	OpenIMRPCAuthCfgFileName         = "openim-rpc-auth.yml"
	OpenIMRPCConversationCfgFileName = "openim-rpc-conversation.yml"
	OpenIMRPCE2EECfgFileName         = "openim-rpc-e2ee.yml"
	OpenIMRPCAttachmentCfgFileName   = "openim-attachment.yml"
	OpenIMRPCFriendCfgFileName       = "openim-rpc-friend.yml"
	OpenIMRPCGroupCfgFileName        = "openim-rpc-group.yml"
	OpenIMRPCMsgCfgFileName          = "openim-rpc-msg.yml"
	OpenIMRPCThirdCfgFileName        = "openim-rpc-third.yml"
	OpenIMRPCUserCfgFileName         = "openim-rpc-user.yml"
	RedisConfigFileName              = "redis.yml"
	ShareFileName                    = "share.yml"
	WebhooksConfigFileName           = "webhooks.yml"
)

func (d *Discovery) GetConfigFileName() string {
	return DiscoveryConfigFilename
}

func (k *Kafka) GetConfigFileName() string {
	return KafkaConfigFileName
}

func (lc *LocalCache) GetConfigFileName() string {
	return LocalCacheConfigFileName
}

func (l *Log) GetConfigFileName() string {
	return LogConfigFileName
}

func (m *Minio) GetConfigFileName() string {
	return MinioConfigFileName
}

func (m *Mongo) GetConfigFileName() string {
	return MongodbConfigFileName
}

func (n *Notification) GetConfigFileName() string {
	return NotificationFileName
}

func (a *API) GetConfigFileName() string {
	return OpenIMAPICfgFileName
}

func (ct *CronTask) GetConfigFileName() string {
	return OpenIMCronTaskCfgFileName
}

func (mg *MsgGateway) GetConfigFileName() string {
	return OpenIMMsgGatewayCfgFileName
}

func (mt *MsgTransfer) GetConfigFileName() string {
	return OpenIMMsgTransferCfgFileName
}

func (p *Push) GetConfigFileName() string {
	return OpenIMPushCfgFileName
}

func (a *Auth) GetConfigFileName() string {
	return OpenIMRPCAuthCfgFileName
}

func (c *Conversation) GetConfigFileName() string {
	return OpenIMRPCConversationCfgFileName
}

func (f *Friend) GetConfigFileName() string {
	return OpenIMRPCFriendCfgFileName
}

func (g *Group) GetConfigFileName() string {
	return OpenIMRPCGroupCfgFileName
}

func (m *Msg) GetConfigFileName() string {
	return OpenIMRPCMsgCfgFileName
}

func (t *Third) GetConfigFileName() string {
	return OpenIMRPCThirdCfgFileName
}

func (u *User) GetConfigFileName() string {
	return OpenIMRPCUserCfgFileName
}

func (r *Redis) GetConfigFileName() string {
	return RedisConfigFileName
}

func (s *Share) GetConfigFileName() string {
	return ShareFileName
}

func (w *Webhooks) GetConfigFileName() string {
	return WebhooksConfigFileName
}
