package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/viper"
	"google.golang.org/grpc"

	"github.com/openimsdk/open-im-server/v3/internal/api"
	"github.com/openimsdk/open-im-server/v3/internal/internalrpc"
	"github.com/openimsdk/open-im-server/v3/internal/msggateway"
	"github.com/openimsdk/open-im-server/v3/internal/msgtransfer"
	"github.com/openimsdk/open-im-server/v3/internal/push"
	"github.com/openimsdk/open-im-server/v3/internal/rpc/attachment"
	"github.com/openimsdk/open-im-server/v3/internal/rpc/auth"
	"github.com/openimsdk/open-im-server/v3/internal/rpc/conversation"
	"github.com/openimsdk/open-im-server/v3/internal/rpc/e2ee"
	"github.com/openimsdk/open-im-server/v3/internal/rpc/group"
	"github.com/openimsdk/open-im-server/v3/internal/rpc/msg"
	"github.com/openimsdk/open-im-server/v3/internal/rpc/relation"
	"github.com/openimsdk/open-im-server/v3/internal/rpc/third"
	"github.com/openimsdk/open-im-server/v3/internal/rpc/user"
	"github.com/openimsdk/open-im-server/v3/internal/tools/cron"
	"github.com/openimsdk/open-im-server/v3/internal/webhookupgrade"
	"github.com/openimsdk/open-im-server/v3/pkg/authverify"
	commoncmd "github.com/openimsdk/open-im-server/v3/pkg/common/cmd"
	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	"github.com/openimsdk/open-im-server/v3/pkg/common/prommetrics"
	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/cache/redis"
	"github.com/openimsdk/open-im-server/v3/pkg/dbbuild"
	"github.com/openimsdk/open-im-server/v3/version"
	"github.com/openimsdk/open-im-server/v3/pkg/common/discovery/inprocess"
	"github.com/openimsdk/tools/discovery"
	"github.com/openimsdk/tools/log"
	"github.com/openimsdk/tools/system/program"
	"github.com/openimsdk/tools/utils/datautil"
	"github.com/openimsdk/tools/utils/network"
)

func init() {
	config.SetStandalone()
	prommetrics.RegistryAll()
	inprocess.SetContextAdminFunc(authverify.IsAdmin)
}

func main() {
	var (
		configPath    string
		index         int
		preflightMode bool
	)
	flag.StringVar(&configPath, "c", "", "config path")
	flag.IntVar(&index, "i", 0, "start index")
	flag.BoolVar(&preflightMode, "preflight", false, "report what an upgrade changes for the cross-instance rpc entry and the BeforeMsgModify webhook and exit")
	flag.Parse()
	if configPath == "" {
		_, _ = fmt.Fprintln(os.Stderr, "config path is empty")
		os.Exit(1)
		return
	}
	if preflightMode {
		os.Exit(preflight(configPath, os.Stdout))
	}
	cmd := newCmds(configPath, index)
	putCmd(cmd, false, auth.Start)
	putCmd(cmd, false, conversation.Start)
	putCmd(cmd, false, relation.Start)
	putCmd(cmd, false, group.Start)
	putCmd(cmd, false, msg.Start)
	putCmd(cmd, false, third.Start)
	putCmd(cmd, false, user.Start)
	cmd.add("e2ee", false, startE2EE(cmd, inprocess.GetSvcDiscoveryRegistry(), inprocess.GetServiceRegistrar()))
	putCmd(cmd, false, push.Start)
	putCmd(cmd, true, msggateway.Start)
	putCmd(cmd, true, msgtransfer.Start)
	putCmd(cmd, true, api.Start)
	putCmd(cmd, true, cron.Start)
	putCmd(cmd, true, startRedisServerRegister)
	ctx := context.Background()
	if err := cmd.run(ctx); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "server exit %s", err)
		os.Exit(1)
		return
	}
}

// e2eeStandaloneConfig carries exactly the configuration documents the E2EE
// key domain reads. The domain's own Config also holds runtime dependencies
// (store, token kicker, push invalidator, clock, membership lookup) that no
// configuration document provides, so the standalone entry assembles the
// Config explicitly instead of asking parseConf to resolve every field.
type e2eeStandaloneConfig struct {
	RpcConfig        config.E2EE
	Discovery        config.Discovery
	Share            config.Share
	LocalCacheConfig config.LocalCache
	MongoConfig      config.Mongo
	RedisConfig      config.Redis
}

// startE2EE mounts the E2EE key domain in the single-process deployment.
//
// Without it every /device/* route and every E2EE and capability RPC of a
// standalone instance reaches an in-process registry that never registered
// them, so the whole domain answers as if the deployment did not have it.
//
// The domain decides for itself what it offers: with E2EE disabled it
// registers the status and capability services only and leaves the device
// service unregistered, so a caller receives UNIMPLEMENTED instead of a
// success that would imply a trust record was created. With E2EE enabled a
// misconfiguration refuses to start, exactly as it does in the separate
// openim-rpc-e2ee process.
//
// The attachment domain is mounted right after the key domain, and it can
// never fail this function: it needs an object storage engine and a group
// membership lookup, and a key domain that is unavailable must never be the
// reason an encrypted conversation goes down (ADR 0010). A deployment whose
// attachment configuration is incomplete therefore registers no attachment
// service, and a caller receives UNIMPLEMENTED instead of a success that
// would imply the operation happened.
func startE2EE(cmd *cmds, client discovery.SvcDiscoveryRegistry, server grpc.ServiceRegistrar) func(ctx context.Context) error {
	return func(ctx context.Context) error {
		var conf e2eeStandaloneConfig
		if err := cmd.parseConf(&conf); err != nil {
			return err
		}
		if err := e2ee.Start(ctx, &e2ee.Config{
			RpcConfig:        conf.RpcConfig,
			Discovery:        conf.Discovery,
			Share:            conf.Share,
			LocalCacheConfig: conf.LocalCacheConfig,
			MongoConfig:      conf.MongoConfig,
			RedisConfig:      conf.RedisConfig,
		}, client, server); err != nil {
			return err
		}
		var attConf attachmentStandaloneConfig
		if err := cmd.parseConf(&attConf); err != nil {
			return err
		}
		commoncmd.MountAttachment(ctx, &attachment.Config{
			RpcConfig:   attConf.RpcConfig,
			Discovery:   attConf.Discovery,
			Share:       attConf.Share,
			MongoConfig: attConf.MongoConfig,
			RedisConfig: attConf.RedisConfig,
		}, client, server)
		return nil
	}
}

// attachmentStandaloneConfig carries exactly the configuration documents the
// attachment domain reads. The domain's own Config also holds runtime
// dependencies (store, storage, manager, authorizer, group membership,
// clock) that no configuration document provides, so the standalone entry
// assembles the Config explicitly instead of asking parseConf to resolve
// every field.
type attachmentStandaloneConfig struct {
	RpcConfig   config.Attachment
	Discovery   config.Discovery
	Share       config.Share
	MongoConfig config.Mongo
	RedisConfig config.Redis
}

func newCmds(confPath string, index int) *cmds {
	return &cmds{confPath: confPath, index: index}
}

type cmdName struct {
	Name  string
	Func  func(ctx context.Context) error
	Block bool
}
type cmds struct {
	confPath string
	index    int
	cmds     []cmdName
	config   config.AllConfig
	conf     map[string]reflect.Value
}

func (x *cmds) getTypePath(typ reflect.Type) string {
	return path.Join(typ.PkgPath(), typ.Name())
}

func (x *cmds) initDiscovery() {
	x.config.Discovery.Enable = "standalone"
	vof := reflect.ValueOf(&x.config.Discovery.RpcService).Elem()
	tof := reflect.TypeOf(&x.config.Discovery.RpcService).Elem()
	num := tof.NumField()
	for i := 0; i < num; i++ {
		field := tof.Field(i)
		if !field.IsExported() {
			continue
		}
		if field.Type.Kind() != reflect.String {
			continue
		}
		vof.Field(i).SetString(field.Name)
	}
}

func (x *cmds) initAllConfig() error {
	x.conf = make(map[string]reflect.Value)
	if err := x.loadShareConfig(); err != nil {
		return err
	}
	vof := reflect.ValueOf(&x.config).Elem()
	num := vof.NumField()
	for i := 0; i < num; i++ {
		field := vof.Field(i)
		for ptr := true; ptr; {
			if field.Kind() == reflect.Ptr {
				field = field.Elem()
			} else {
				ptr = false
			}
		}
		x.conf[x.getTypePath(field.Type())] = field
		val := field.Addr().Interface()
		// Fields without a config file (e.g. Timer) are still registered above
		// for parseConf distribution, but there is nothing to load for them.
		fc, ok := val.(config.FileConfig)
		if !ok {
			continue
		}
		name := fc.GetConfigFileName()
		if name == config.ShareFileName || x.skipKafkaConfig(name) {
			continue
		}
		if err := x.loadFileConfig(name, val); err != nil {
			return err
		}
	}
	x.initDiscovery()
	x.config.Redis.Disable = false
	x.config.LocalCache = config.LocalCache{}
	config.InitNotification(&x.config.Notification)
	return nil
}

func (x *cmds) loadShareConfig() error {
	return x.loadFileConfig(config.ShareFileName, &x.config.Share)
}

func (x *cmds) skipKafkaConfig(name string) bool {
	return name == config.KafkaConfigFileName &&
		config.NormalizeQueueEngine(x.config.Share.Queue.Engine) != config.QueueEngineKafka
}

func (x *cmds) loadFileConfig(name string, val any) error {
	confData, err := os.ReadFile(filepath.Join(x.confPath, name))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	v := viper.New()
	v.SetConfigType(config.StructTagName)
	if err := v.ReadConfig(bytes.NewReader(confData)); err != nil {
		return err
	}
	return v.Unmarshal(val, config.ApplyDecoderConfig)
}

func (x *cmds) parseConf(conf any) error {
	vof := reflect.ValueOf(conf)
	for {
		if vof.Kind() == reflect.Ptr {
			vof = vof.Elem()
		} else {
			break
		}
	}
	tof := vof.Type()
	numField := vof.NumField()
	for i := 0; i < numField; i++ {
		typeField := tof.Field(i)
		if !typeField.IsExported() {
			continue
		}
		field := vof.Field(i)
		pkt := x.getTypePath(field.Type())
		val, ok := x.conf[pkt]
		if !ok {
			switch field.Interface().(type) {
			case config.Index:
				field.Set(reflect.ValueOf(config.Index(x.index)))
			case config.Path:
				field.SetString(x.confPath)
			case config.AllConfig:
				field.Set(reflect.ValueOf(x.config))
			case *config.AllConfig:
				field.Set(reflect.ValueOf(&x.config))
			default:
				return fmt.Errorf("config field %s %s not found", vof.Type().Name(), typeField.Name)
			}
			continue
		}
		field.Set(val)
	}
	return nil
}

func (x *cmds) add(name string, block bool, fn func(ctx context.Context) error) {
	x.cmds = append(x.cmds, cmdName{Name: name, Block: block, Func: fn})
}

func (x *cmds) initLog() error {
	conf := x.config.Log
	if err := log.InitLoggerFromConfig(
		"openim-service-log",
		program.GetProcessName(),
		"", "",
		conf.RemainLogLevel,
		conf.IsStdout,
		conf.IsJson,
		conf.StorageLocation,
		conf.RemainRotationCount,
		conf.RotationTime,
		strings.TrimSpace(version.Version),
		conf.IsSimplify,
	); err != nil {
		return err
	}
	return nil

}

func (x *cmds) run(ctx context.Context) error {
	if len(x.cmds) == 0 {
		return fmt.Errorf("no command to run")
	}
	if err := x.initAllConfig(); err != nil {
		return err
	}
	if err := x.initLog(); err != nil {
		return err
	}

	ctx, cancel := context.WithCancelCause(ctx)

	go func() {
		<-ctx.Done()
		log.ZError(ctx, "context server exit cause", context.Cause(ctx))
	}()

	if prometheus := x.config.API.Prometheus; prometheus.Enable {
		var (
			port int
			err  error
		)
		if !prometheus.AutoSetPorts {
			port, err = datautil.GetElemByIndex(prometheus.Ports, 0)
			if err != nil {
				return err
			}
		}
		listener, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
		if err != nil {
			return fmt.Errorf("prometheus listen %d error %w", port, err)
		}
		defer listener.Close()
		log.ZDebug(ctx, "prometheus start", "addr", listener.Addr())
		go func() {
			err := prommetrics.Start(listener)
			if err == nil {
				err = fmt.Errorf("http done")
			}
			cancel(fmt.Errorf("prometheus %w", err))
		}()
	}

	go func() {
		sigs := make(chan os.Signal, 1)
		signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT, syscall.SIGKILL)
		select {
		case <-ctx.Done():
			return
		case val := <-sigs:
			log.ZDebug(ctx, "recv signal", "signal", val.String())
			cancel(fmt.Errorf("signal %s", val.String()))
		}
	}()

	for i := range x.cmds {
		cmd := x.cmds[i]
		if cmd.Block {
			continue
		}
		if err := cmd.Func(ctx); err != nil {
			cancel(fmt.Errorf("server %s exit %w", cmd.Name, err))
			return err
		}
		go func() {
			if cmd.Block {
				cancel(fmt.Errorf("server %s exit", cmd.Name))
			}
		}()
	}

	var wait cmdManger
	for i := range x.cmds {
		cmd := x.cmds[i]
		if !cmd.Block {
			continue
		}
		wait.Start(cmd.Name)
		go func() {
			defer wait.Shutdown(cmd.Name)
			if err := cmd.Func(ctx); err != nil {
				cancel(fmt.Errorf("server %s exit %w", cmd.Name, err))
				return
			}
			cancel(fmt.Errorf("server %s exit", cmd.Name))
		}()
	}
	<-ctx.Done()
	exitCause := context.Cause(ctx)
	log.ZWarn(ctx, "notification of service closure", exitCause)
	done := wait.Wait()
	timeout := time.NewTimer(time.Second * 10)
	defer timeout.Stop()
	for {
		select {
		case <-timeout.C:
			log.ZWarn(ctx, "server exit timeout", nil, "running", wait.Running())
			return exitCause
		case _, ok := <-done:
			if ok {
				log.ZWarn(ctx, "waiting for the service to exit", nil, "running", wait.Running())
			} else {
				log.ZInfo(ctx, "all server exit done")
				return exitCause
			}
		}
	}
}

func putCmd[C any](cmd *cmds, block bool, fn func(ctx context.Context, config *C, client discovery.SvcDiscoveryRegistry, server grpc.ServiceRegistrar) error) {
	name := path.Base(runtime.FuncForPC(reflect.ValueOf(fn).Pointer()).Name())
	if index := strings.Index(name, "."); index >= 0 {
		name = name[:index]
	}
	cmd.add(name, block, func(ctx context.Context) error {
		var conf C
		if err := cmd.parseConf(&conf); err != nil {
			return err
		}
		return fn(ctx, &conf, inprocess.GetSvcDiscoveryRegistry(), inprocess.GetServiceRegistrar())
	})
}

type cmdManger struct {
	lock  sync.Mutex
	done  chan struct{}
	count int
	names map[string]struct{}
}

func (x *cmdManger) Start(name string) {
	x.lock.Lock()
	defer x.lock.Unlock()
	if x.names == nil {
		x.names = make(map[string]struct{})
	}
	if x.done == nil {
		x.done = make(chan struct{}, 1)
	}
	if _, ok := x.names[name]; ok {
		panic(fmt.Errorf("cmd %s already exists", name))
	}
	x.count++
	x.names[name] = struct{}{}
}

func (x *cmdManger) Shutdown(name string) {
	x.lock.Lock()
	defer x.lock.Unlock()
	if _, ok := x.names[name]; !ok {
		panic(fmt.Errorf("cmd %s not exists", name))
	}
	delete(x.names, name)
	x.count--
	if x.count == 0 {
		close(x.done)
	} else {
		select {
		case x.done <- struct{}{}:
		default:
		}
	}
}

func (x *cmdManger) Wait() <-chan struct{} {
	x.lock.Lock()
	defer x.lock.Unlock()
	if x.count == 0 || x.done == nil {
		tmp := make(chan struct{})
		close(tmp)
		return tmp
	}
	return x.done
}

func (x *cmdManger) Running() []string {
	x.lock.Lock()
	defer x.lock.Unlock()
	names := make([]string, 0, len(x.names))
	for name := range x.names {
		names = append(names, name)
	}
	return names
}

type serverConfig struct {
	API         config.API
	Share       config.Share
	RedisConfig config.Redis
	Index       config.Index
}

func startRedisServerRegister(ctx context.Context, cfg *serverConfig, client discovery.SvcDiscoveryRegistry, service grpc.ServiceRegistrar) error {
	// Build the guard first: an enabled but unusable configuration must stop the
	// process instead of starting an entry that cannot be authorized.
	guard, err := internalrpc.New(cfg.Share)
	if err != nil {
		return err
	}
	apiPort, err := datautil.GetElemByIndex(cfg.API.Api.Ports, int(cfg.Index))
	if err != nil {
		return err
	}
	if apiPort <= 0 {
		return errors.New("standalone api port is 0")
	}
	registerIP, err := network.GetRpcRegisterIP(cfg.API.Api.RegisterIP)
	if err != nil {
		return err
	}
	const validTime = time.Second * 10
	dbb := dbbuild.NewBuilder(nil, &cfg.RedisConfig)
	rdb, err := dbb.Redis(ctx)
	if err != nil {
		return err
	}
	gateway := redis.NewStandaloneGatewayRedis(rdb, validTime)
	selfAddr := net.JoinHostPort(registerIP, strconv.Itoa(apiPort))
	inprocess.SetLocalTarget(selfAddr)
	if guard.Enabled() {
		secret, err := guard.OutgoingSecret()
		if err != nil {
			return err
		}
		inprocess.SetBroadcastAddress(secret, func(ctx context.Context) ([]string, error) {
			address, err := gateway.GetGatewayAddrs(ctx)
			if err != nil {
				return nil, err
			}
			notSelf := make([]string, 0, len(address))
			for _, addr := range address {
				if addr != selfAddr {
					notSelf = append(notSelf, addr)
				}
			}
			return notSelf, nil
		})
	} else {
		log.ZWarn(ctx, "cross-instance rpc entry is disabled: this instance neither calls nor accepts calls from other instances and does not advertise itself as a gateway target", nil)
		// Report the upgrade impact with real numbers: the peers that are
		// registered but can no longer be reached. A failure here is not fatal,
		// the entry stays disabled either way.
		if addrs, err := gateway.GetGatewayAddrs(ctx); err != nil {
			log.ZDebug(ctx, "cross-instance rpc preflight could not read the registered gateways", "error", err)
		} else {
			others := 0
			for _, addr := range addrs {
				if addr != selfAddr {
					others++
				}
			}
			if others > 0 {
				log.ZWarn(ctx, "cross-instance fan-out is stopped while other standalone instances are registered", nil, "otherInstances", others)
			}
		}
	}
	register := func() {
		if !guard.Enabled() {
			return
		}
		ctx, cancel := context.WithTimeout(ctx, validTime/2)
		defer cancel()
		if err := gateway.RegisterGateway(ctx, selfAddr); err != nil {
			log.ZWarn(ctx, "gateway register failed", err, "address", selfAddr)
		}
	}
	timer := time.NewTicker(validTime / 2)
	defer func() {
		timer.Stop()
		if !guard.Enabled() {
			return
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		if err := gateway.UnregisterGateway(ctx, selfAddr); err != nil {
			log.ZWarn(ctx, "gateway unregister failed", err, "address", selfAddr)
		}
	}()
	register()
	for {
		select {
		case <-timer.C:
			register()
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
}

// preflight reports what an upgrade to this build changes for the
// cross-instance rpc entry and for the BeforeMsgModify webhook, without
// starting any service. It returns the process exit code: 1 when this build
// would refuse to start with the entry configuration, 0 otherwise. A warning
// does not fail the check: it reports a behaviour change or an untreated risk
// the operator decides on.
func preflight(configPath string, out io.Writer) int {
	data, err := os.ReadFile(filepath.Join(configPath, config.ShareFileName))
	if err != nil {
		fmt.Fprintf(out, "preflight: read %s: %v\n", config.ShareFileName, err)
		return 1
	}
	findings, err := internalrpc.DiagnoseDocument(data)
	if err != nil {
		fmt.Fprintf(out, "preflight: parse %s: %v\n", config.ShareFileName, err)
		return 1
	}
	findings = append(findings, webhookUpgradeFindings(configPath, out)...)
	fmt.Fprint(out, internalrpc.Report(findings))
	if internalrpc.HasBlocking(findings) {
		return 1
	}
	return 0
}

// webhookUpgradeFindings reports what an upgrade changes for the webhook
// callbacks. A missing or unparsable webhooks document is never fatal here:
// DEC-39 requires upgrade detection and a migration note, not a new start-up
// gate, and every service loads the document itself.
func webhookUpgradeFindings(configPath string, out io.Writer) []internalrpc.Finding {
	data, err := os.ReadFile(filepath.Join(configPath, config.WebhooksConfigFileName))
	if err != nil {
		return []internalrpc.Finding{{
			Severity: internalrpc.SeverityInfo,
			Code:     webhookupgrade.CodeWebhooksDocumentAbsent,
			Detail:   "no " + config.WebhooksConfigFileName + " in the configuration directory: no webhook callback is configured, so the DEC-39 field whitelist changes nothing",
		}}
	}
	findings, err := webhookupgrade.DiagnoseDocument(data)
	if err != nil {
		fmt.Fprintf(out, "preflight: parse %s: %v\n", config.WebhooksConfigFileName, err)
		return []internalrpc.Finding{{
			Severity: internalrpc.SeverityWarning,
			Code:     webhookupgrade.CodeWebhooksDocumentUnreadable,
			Detail:   "the webhook configuration could not be parsed by this build, so the BeforeMsgModify upgrade check could not run",
		}}
	}
	return findings
}
