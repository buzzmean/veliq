namespace Veliq.Desktop;

public sealed partial class GameCatalogViewModel
{
    public event Action<GuiFailure>? Diagnostic;
    void RouteDiagnostic(string stage,string code,string correlation,Exception? error=null)
    {
        Diagnostic?.Invoke(new("gamecatalog.apply."+stage,error?.GetType().Name??"",DateTimeOffset.UtcNow,
            code,correlation,(error as ServiceException)?.RequestId??""));
    }
    static string RouteReason(Exception e)=>e is ServiceException s
        ? s.ReasonCode.Length>0?s.ReasonCode:s.Code.Length>0?s.Code:"IPC_"+s.Failure.ToString().ToUpperInvariant()
        :e is OperationCanceledException?"IPC_CANCELLED":"ROUTE_APPLY_FAILED";
    static string RouteFailure(Exception e)=>RouteReason(e) switch {
        "GAMEGUARD_COMPATIBILITY_DIRECT"=>GameUdpMessages.Reason("GAMEGUARD_COMPATIBILITY_DIRECT"),
        "CLUB_ADMIN_MANAGED"=>"Настройками клуба управляет администратор.",
        "PROFILE_SAVE_FAILED"=>"Не удалось записать профиль на диск. Действующий профиль не изменён.",
        "PROFILE_CAPACITY"=>"Достигнут лимит профилей службы.",
        "PROFILE_INVALID"=>"Служба отклонила параметры профиля.",
        "SERVICE_STARTING"=>"Служба ещё запускается.",
        "EMERGENCY_STOP_IN_PROGRESS"=>"Служба выполняет аварийную остановку.",
        "GAME_UDP_ANTICHEAT_COMPATIBILITY_UNVERIFIED"=>GameUdpMessages.Reason("GAME_UDP_ANTICHEAT_COMPATIBILITY_UNVERIFIED"),
        "GAME_UDP_SELECT_DIRECT_GAME_PROFILE"=>"Профиль не подходит для игрового локального режима.",
        "GAME_UDP_EXACT_EXECUTABLE_REQUIRED_OR_CAPACITY"=>"Нужен точный путь игры; также возможен лимит игровых профилей.",
        "unauthorized" or "IPC_ACCESSDENIED"=>"Нет доступа к службе.",
        _=>"Служба не выполнила команду. Код: "+RouteReason(e)+"."
    };

    static Profile ConfirmedProfile(Profile[] profiles,string id)=>profiles.SingleOrDefault(p=>p.Id==id)
        ??throw new ServiceException(ServiceFailure.Incompatible,reasonCode:"PROFILE_REPLY_MISSING");

    static void Confirm(GameCard game,Profile profile,GameUdpStatus udp)
    {
        game.Profile=profile.Copy();game.Mode=profile.Mode;game.RelayId=profile.RelayId;
        var state=udp.Profiles.FirstOrDefault(p=>p.ProfileId==profile.Id);
        if(state?.Engine.Enabled==true && profile.Mode is "DIRECT" or "AUTO")
            game.Mode=state.Engine.StunAuto&&profile.Mode=="AUTO"?"AUTO":state.Engine.LocalOnly?"DIRECT_PLUS":"AUTO";
    }

    async Task<bool> ReconcileRoute(GameCard game,string profileId,string correlation)
    {
        RouteDiagnostic("reconcile","READBACK_BEGIN",correlation);
        try {
            // Fresh bounded reads, including after cancellation of the write.
            // A timeout does not prove that the service stopped executing it.
            var profiles=await client.Call<Profile[]>("profiles");
            var udp=await client.Call<GameUdpStatus>("gameudp.status");
            var profile=profiles.SingleOrDefault(p=>p.Id==profileId);
            if(profile is not null)Confirm(game,profile,udp);
            else {game.Profile=null;game.Mode=game.Definition.DefaultMode;game.RelayId=null;}
            RouteDiagnostic("reconcile","READBACK_OBSERVED",correlation);
            return true;
        }catch(Exception e){RouteDiagnostic("reconcile",RouteReason(e),correlation,e);return false;}
    }

    public async Task ApplyAsync(GameCard game,CancellationToken ct=default)
    {
        var correlation=Guid.NewGuid().ToString("N");
        if(Busy){RouteDiagnostic("validate","UI_BUSY",correlation);return;}
        Notice="";
        void Reject(string code,string text){Notice=text;RouteDiagnostic("validate",code,correlation);}
        if(Selected!=game){Reject("ROUTE_SELECTION_REQUIRED","Сначала выберите игру.");return;}
        // All intent is immutable before the first await. The card remains confirmed state.
        var gameId=game.Id;
        var mode=DraftMode;
        var relayId=DraftRelayId;
        var profile=game.Profile?.Copy()??new Profile{Id="game-"+gameId,Name=game.Name,Executables=[..game.Definition.Executables],Custom=true};
        var profileId=profile.Id;
        var disableUdp=mode is "DIRECT" or "AUTO" && game.Definition.UdpPreset.Length>0 && game.Profile is not null;
        if(!Modes.Any(m=>m.Value==mode)){Reject("ROUTE_MODE_INVALID","Неизвестный режим маршрута.");return;}
        if(mode=="DIRECT_PLUS") {
            if(game.Definition.UdpPreset.Length==0||profile.Executables.Length!=1||!profile.Executables[0].Contains('\\')){
                Reject("LOCAL_GAME_UNVERIFIED","Локальный обход для этой игры пока не проверен, маршрут не изменён.");return;
            }
            if(profile.Mode is not ("DIRECT" or "AUTO")){
                Reject("LOCAL_PROFILE_MODE_INVALID","Сначала сохраните «Напрямую» или «Авто», потом включите «Локально».");return;
            }
        }
        Busy=true;
        var stage="validate";bool writeStarted=false,profileSaved=false;
        try {
            if(mode=="MANUAL") {
                stage="relay_check";RouteDiagnostic(stage,"REQUEST_BEGIN",correlation);
                var status=await client.Call<Snapshot>("status",cancellationToken:ct);
                // Never silently substitute a different relay for a missing selection.
                var relay=status.Routes.FirstOrDefault(r=>r.Id!="DIRECT"&&r.Id==relayId&&r.Status is "healthy" or "degraded");
                if(relay is null){Reject("RELAY_UNAVAILABLE","Выбранный сервер VELIQ недоступен, маршрут не изменён.");return;}
            }
            if(mode=="DIRECT_PLUS") {
                stage="udp_enable";RouteDiagnostic(stage,"REQUEST_BEGIN",correlation);writeStarted=true;
                var udp=await client.Call<GameUdpStatus>("gameudp.set",new{profile_id=profileId,enabled=true,local_only=true},ct);
                stage="readback";
                var profiles=await client.Call<Profile[]>("profiles",cancellationToken:ct);
                Confirm(game,ConfirmedProfile(profiles,profileId),udp);
            } else {
                profile.Mode=mode!;profile.RelayId=mode=="MANUAL"?relayId:null;
                stage="profile_set";RouteDiagnostic(stage,"REQUEST_BEGIN",correlation);writeStarted=true;
                var profiles=await client.Call<Profile[]>("profile.set",profile,ct);
                profileSaved=true;
                var confirmed=ConfirmedProfile(profiles,profileId);
                GameUdpStatus udp;
                if(disableUdp) {
                    stage="udp_disable";RouteDiagnostic(stage,"REQUEST_BEGIN",correlation);
                    udp=await client.Call<GameUdpStatus>("gameudp.set",new{profile_id=profileId,enabled=false},ct);
                } else {
                    stage="readback";
                    udp=await client.Call<GameUdpStatus>("gameudp.status",cancellationToken:ct);
                }
                Confirm(game,confirmed,udp);
            }
            Notice="Настройка маршрута сохранена. Прохождение игрового трафика ещё не проверено.";
            RouteDiagnostic("complete","ROUTE_SAVED",correlation);
            CloseSelection();
        }catch(Exception e){
            var unknown=e is OperationCanceledException || e is ServiceException {OutcomeUnknown:true};
            var partial=profileSaved&&stage=="udp_disable";
            var prefix=unknown?(partial?"Профиль сохранён; результат отключения локального режима не подтверждён. Результат не подтверждён.":"Результат не подтверждён."):partial?"Профиль сохранён; отключить локальный режим не удалось.":"Применение маршрута не завершено.";
            RouteDiagnostic(stage,RouteReason(e),correlation,e);
            bool readback=false;
            if(writeStarted)readback=await ReconcileRoute(game,profileId,correlation);
            Notice=prefix+" "+(unknown?"Ответ службы не получен или не распознан. ":RouteFailure(e)+" ")+"["+RouteReason(e)+"] "+
                (writeStarted?(readback?"Текущее состояние перечитано; запись автоматически не повторялась.":"Сверить состояние не удалось; запись автоматически не повторялась."):"");
            // Keep the failure, operation ID and failing stage as the final log entry.
            RouteDiagnostic(stage,RouteReason(e),correlation,e);
        }finally{Busy=false;}
    }
}
