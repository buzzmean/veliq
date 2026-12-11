package main

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"path/filepath"
	"time"

	"github.com/buzzmean/veliq/core/emergency"
	clientservice "github.com/buzzmean/veliq/services/client-service"
)

func TestEmergencyWorksBeforeControlPlaneStartupAndDoesNotOpenOtherMethods(t *testing.T) {
	record,err:=emergency.Create([]byte("fixture-password"),"fixture-owner")
	if err!=nil {t.Fatal(err)}
	encoded,_:=json.Marshal(record)
	auth:=emergency.New("fixture-owner",func()([]byte,error){return append([]byte(nil),encoded...),nil})
	controller:=clientservice.New(context.Background())
	defer controller.Close()
	if err := controller.SetCustomPath(filepath.Join(t.TempDir(), "profiles.json")); err != nil { t.Fatal(err) }
	if err := controller.ConfigureClub(clientservice.Manifest{ClubImage:true}); err != nil { t.Fatal(err) }
	var gate startupGate
	gate.emergencyStopping=controller.EmergencyStopping
	ctx,cancel:=context.WithCancel(context.Background())
	defer cancel()
	done:=make(chan struct{})
	go func(){<-ctx.Done();close(done)}() // blocked CP initialization fixture
	cleanup := make(chan error,1)
	manager:=emergency.NewManager(auth,func()error{
		controller.BeginEmergencyStop()
		cancel()
		<-done
		err := controller.FinishEmergencyStop()
		cleanup <- err
		return err
	})
	controller.ConfigureEmergencyManager(manager)
	// Same chain as runReady: authenticated IPC -> startup -> owner -> controller.
	h:=gate.wrap(controller.HandleOwnerIPC)
	if _,err:=h(context.Background(),"optimize",nil);!errors.Is(err,errStarting){t.Fatal("startup gate weakened")}
	if value,err:=h(context.Background(),"emergency.status",nil);err!=nil||!value.(emergency.Status).Configured{t.Fatal("offline status blocked")}
	raw,_:=json.Marshal(map[string][]byte{"password":[]byte("fixture-password")})
	if _,err:=h(context.Background(),"emergency.stop",raw);err!=nil {t.Fatal(err)}
	// Bound cancellation independently from Windows resource cleanup.
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("blocked control plane startup was not cancelled")
	}
	select {
	case err := <-cleanup:
		if err != nil { t.Fatalf("emergency cleanup failed: %v", err) }
	case <-time.After(10*time.Second):
		t.Fatal("emergency cleanup timed out")
	}
	for deadline:=time.Now().Add(time.Second);manager.Status().State=="STOPPING"&&time.Now().Before(deadline);{time.Sleep(time.Millisecond)}
	if manager.Status().State!="STOPPED" {t.Fatal("startup emergency did not complete")}
	if _,err:=h(context.Background(),"status",nil);err!=nil {t.Fatal("watchdog status unavailable")}
	if _,err:=h(context.Background(),"emergency.finish",nil);err!=nil {t.Fatal("finish not dispatched")}
	if _,err:=h(context.Background(),"optimize",[]byte(`{"enabled":true}`));err==nil {t.Fatal("ordinary mutation allowed")}
}
