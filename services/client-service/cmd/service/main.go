package main

import (
	"context"
	"errors"
	"flag"
	"github.com/buzzmean/veliq/core/emergency"
	"github.com/buzzmean/veliq/core/ipc"
	windowsplatform "github.com/buzzmean/veliq/platform/windows"
	clientservice "github.com/buzzmean/veliq/services/client-service"
	"log/slog"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
)

func run(ctx context.Context, path string) error { return runReady(ctx, path, nil) }
func runReady(ctx context.Context, path string, ready func()) error {
	manifest, err := clientservice.LoadManifest(path)
	if err != nil {
		return err
	}
	return withOwnerProxyCleanup(func() error {
		return clientservice.CleanupInactive(manifest)
	}, func() error {
		return runService(ctx, manifest, ready)
	})
}

func withOwnerProxyCleanup(reset func() error, run func() error) (err error) {
	defer func() {
		if fault := recover(); fault != nil {
			slog.Error("service lifecycle panic", "stack", string(debug.Stack()))
			err = errors.New("service lifecycle panic")
		}
		err = errors.Join(err, reset())
	}()
	// The initial check now belongs to routingHost.boot. A failed cleanup
	// must leave local IPC available instead of causing an SCM restart loop.
	return run()
}

func runService(ctx context.Context, manifest clientservice.Manifest, ready func()) error {
	ctx, cancelHost := context.WithCancel(ctx)
	defer cancelHost()
	token, e := os.ReadFile(manifest.TokenFile)
	if e != nil {
		return e
	}
	host := &routingHost{
		choice:  routingChoice{dir: manifest.StateDirectory, owner: manifest.OwnerSID},
		start:   func() (*serviceRun, error) { return startServiceRun(ctx, manifest) },
		cleanup: func() error { return clientservice.CleanupInactive(manifest) },
	}
	server, e := ipc.New(strings.TrimSpace(string(token)), host.handle)
	if e != nil {
		return e
	}
	server.AfterReply = func(method string, reply ipc.Response, writeError error) {
		host.observe(writeError)
		if method == "emergency.finish" && reply.OK && writeError == nil {
			cancelHost()
		}
	}
	listener, e := clientservice.ListenIPC(manifest.OwnerSID)
	if e != nil {
		return e
	}
	defer listener.Close()
	host.boot()
	defer func() {
		if err := host.close(); err != nil {
			slog.Warn("Не все сетевые настройки удалось восстановить при остановке")
		}
	}()
	if ready != nil {
		ready()
	}
	return clientservice.ServeIPC(ctx, listener, server)
}

func startServiceRun(ctx context.Context, manifest clientservice.Manifest) (run *serviceRun, result error) {
	initCtx, cancelInit := context.WithCancel(ctx)
	controller := clientservice.NewForManifest(context.WithoutCancel(ctx), manifest)
	defer func() {
		if run == nil {
			cancelInit()
			controller.Close()
		}
	}()
	var e error
	controller.ConfigureWarzone()
	controller.BrowserOwnerSID = manifest.OwnerSID
	controller.ConfigureContinuity(manifest.ContinuityHTTPSNames)
	controller.Backend = windowsplatform.NewWinDivert(manifest.Driver, controller.Engine)
	controller.ConfigurePersistentDiagnostics(manifest)
	if e = controller.SetCustomPath(manifest.StateDirectory + string(os.PathSeparator) + "profiles.json"); e != nil {
		return nil, e
	}
	if e = controller.ConfigureClub(manifest); e != nil {
		return nil, e
	}
	var managedActivation bool
	// The pipe opens before the slow stages so SCM does not wait on the network and
	// the GUI can tell "starting" from "not installed". Methods are rejected until
	// initialization finishes (see startupGate).
	var gate startupGate
	initDone := make(chan struct{})
	emergencyManager := emergency.NewManager(emergency.New(manifest.OwnerSID, windowsplatform.ReadEmergencyVerifier), func() error {
		controller.BeginEmergencyStop()
		cancelInit()
		<-initDone
		return controller.FinishEmergencyStop()
	})
	controller.ConfigureEmergencyManager(emergencyManager)
	gate.emergencyStopping = controller.EmergencyStopping
	init := func() {
		defer close(initDone)
		if initCtx.Err() != nil {
			return
		}
		// Restore listener and owned PAC before remote CP/network initialization.
		// A code-managed boot restores policy only after binding/authentication;
		// its activation worker owns that transition, never this parallel stage.
		if !managedActivation {
			if e := controller.RestoreBrowserTransport(); e != nil {
				slog.Warn("Chrome transport not restored; proxy remains fail-closed", "error", e)
			}
		}
		if manifest.ControlPlaneURL != "" && !managedActivation {
			if e := controller.ConnectRemote(initCtx, manifest); e != nil {
				slog.Warn("control plane initialization unavailable; capture remains DIRECT", "error", e)
			}
		}
		if initCtx.Err() != nil {
			return
		}
		controller.Start()
		if !managedActivation && controller.Snapshot().Settings.Automatic {
			if e := controller.StartAutomaticCapture(); e != nil {
				slog.Warn("automatic capture unavailable; networking remains DIRECT", "error", e)
			}
		}
		gate.ready.Store(true)
		slog.Info("service initialization complete")
	}
	started, closed := false, false
	var stopErr error
	return &serviceRun{
		begin: func() {
			// Publish only an admitted instance. Even a late activation
			// callback must not race a user stop during initialization.
			started = true
			managedActivation = controller.ConfigureActivation(manifest)
			go init()
		},
		handle:    gate.wrap(controller.HandleOwnerIPC),
		observe:   func(err error) { controller.ObserveDiagnosticError("IPC_REPLY", err) },
		interrupt: func() { controller.PrepareShutdown(); cancelInit() },
		close: func() error {
			if started {
				<-initDone
			}
			if closed {
				stopErr = controller.RetryHostStop(stopErr)
			} else {
				closed = true
				stopErr = errors.Join(controller.CloseForHost(initCtx), controller.VerifyStopped())
			}
			// Recheck disk after the last worker has exited. A pending cleanup
			// must stay visible and be retryable even without a live controller.
			return errors.Join(stopErr, clientservice.CleanupInactive(manifest))
		},
	}, nil
}

func main() {
	rememberEndpoints := flag.Bool("remember-owner-proxy-endpoints", false, "preserve verified owner proxy endpoints before update; no network or settings changes")
	previousLease := flag.String("previous-owner-proxy-lease", "", "optional same-installation previous lease for one compatibility listener")
	ownerProxy := flag.Bool("owner-system-proxy", false, "owner-user WinINET worker; private stdin, no service credentials")
	recovery := flag.Bool("chrome-recovery", false, "owner-scoped Chrome recovery transport; no service privileges or credentials")
	recoveryPort := flag.Uint("recovery-port", 0, "persisted IPv4 loopback recovery port")
	path := flag.String("config", "", "absolute service manifest path")
	watchdog := flag.Bool("browser-policy-watchdog", false, "independent owned policy cleanup; no capture/enroll/Internet")
	cleanup := flag.Bool("cleanup-browser-policy", false, "restore owned browser settings and local names after service stop; no capture/enrollment/network")
	console := flag.Bool("console", false, "run as an interactive service host for diagnostics")
	releaseUpdate := flag.Bool("release-update-proxy", false, "release the stopped candidate's proxy lease before restoring a previous service")
	trial := flag.String("https-trial", "", "temporary machine-wide chat HTTPS trial (admin only): start or stop")
	initPolicy := flag.Bool("initialize-update-policy", false, "Setup only: initialize missing machine update policy")
	flag.Parse()
	if *initPolicy {
		if flag.NFlag() != 1 || flag.NArg() != 0 || requireEndpointAdministrator() != nil {
			os.Exit(1)
		}
		if err := clientservice.InitializeUpdatePolicy(); err != nil {
			var errno syscall.Errno
			if errors.As(err, &errno) && errno > 0 && errno <= 65535 {
				os.Exit(int(errno))
			}
			os.Exit(65536)
		}
		return
	}
	if *trial != "" {
		if flag.NFlag() != 1 || flag.NArg() != 0 || clientservice.SendTrialCommand(*trial) != nil {
			slog.Error("HTTPS trial command not confirmed")
			os.Exit(1)
		}
		slog.Info("HTTPS trial command accepted; verify browser.native.status")
		return
	}
	if *releaseUpdate {
		if flag.NFlag() != 2 || flag.NArg() != 0 || *path == "" || requireEndpointAdministrator() != nil {
			os.Exit(1)
		}
		if err := clientservice.ReleaseUpdateProxy(*path); err != nil {
			slog.Error("update proxy release failed", "class", "OWNER_PROXY_RELEASE_FAILED")
			os.Exit(1)
		}
		return
	}
	if *rememberEndpoints {
		if err := requireEndpointAdministrator(); err != nil {
			slog.Error("owner endpoint preparation refused", "class", "OWNER_PROXY_ADMIN_REQUIRED")
			os.Exit(1)
		}
		if err := clientservice.PrepareOwnerAuthorityEndpoints(*path, *previousLease); err != nil {
			failure := err.Error()
			if !strings.HasPrefix(failure, "OWNER_PROXY_") {
				failure = "OWNER_PROXY_ENDPOINT_PREPARE_FAILED"
			}
			slog.Error("owner endpoint preparation failed", "class", failure)
			os.Exit(1)
		}
		return
	}
	if *previousLease != "" {
		slog.Error("previous lease requires endpoint preparation")
		os.Exit(1)
	}
	if *ownerProxy {
		if runOwnerSystemProxy(os.Stdin, os.Stdout) != nil {
			os.Exit(1)
		}
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		select {
		case <-signals:
			cancel()
		case <-ctx.Done():
		}
	}()
	role := "SERVICE_HOST"
	if *console {
		role = "CONSOLE_HOST"
	}
	if *watchdog {
		role = "POLICY_WATCHDOG"
	}
	if *cleanup {
		role = "POLICY_CLEANUP"
	}
	if *recovery {
		role = "OWNER_RECOVERY"
	}
	slog.Info("VELIQ process role", "role", role, "pid", os.Getpid(), "parent_pid", os.Getppid())
	if *watchdog {
		if err := clientservice.RunBrowserPolicyWatchdog(ctx, *path); err != nil {
			slog.Error("policy watchdog unavailable", "class", "WATCHDOG_FAILED")
			os.Exit(1)
		}
		return
	}
	if *cleanup {
		manifest, err := clientservice.LoadManifest(*path)
		if err == nil {
			// A crash or an already missing service can leave managed names
			// behind. Cleanup must not rely on valid application profiles.
			err = clientservice.CleanupInactive(manifest)
		}
		if err != nil {
			slog.Error("browser policy cleanup failed", "class", "BROWSER_POLICY_CLEANUP_FAILED")
			os.Exit(1)
		}
		slog.Info("owned network settings removed or absent; foreign settings preserved")
		return
	}
	if *recovery {
		if *recoveryPort > 65535 {
			os.Exit(1)
		}
		if err := runBrowserRecovery(ctx, uint16(*recoveryPort)); err != nil {
			slog.Error("Chrome recovery stopped", "class", "RECOVERY_START_FAILED")
			os.Exit(1)
		}
		return
	}
	if e := platformRun(ctx, *path, *console); e != nil {
		slog.Error("client service stopped", "error", e)
		os.Exit(1)
	}
}
