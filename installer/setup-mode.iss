{ Pure policy shared by the actual wizard and the compiled inert Windows tests. }
type TVeliqVersionParts = array[0..3] of Integer;

function ParseVeliqVersion(Value: String; var Parts: TVeliqVersionParts): Boolean;
var I, Part, Digit: Integer;
begin
 Result := False;
 for I := 0 to 3 do Parts[I] := 0;
 if Value='' then Exit;
 Part := 0;
 for I := 1 to Length(Value) do begin
   if Value[I]='.' then begin
     if (I=1) or (Value[I-1]='.') or (Part=3) then Exit;
     Part := Part + 1;
   end else begin
     if (Value[I]<'0') or (Value[I]>'9') then Exit;
     Digit := Ord(Value[I]) - Ord('0');
     if Parts[Part]>6553 then Exit;
     Parts[Part] := Parts[Part]*10 + Digit;
     if Parts[Part]>65535 then Exit;
   end;
 end;
 Result := (Part>=2) and (Value[Length(Value)]<>'.');
end;

function CompareVeliqVersions(Installed, Incoming: String; var Comparison: Integer): Boolean;
var A, B: TVeliqVersionParts; I: Integer;
begin
 Comparison := 0;
 Result := ParseVeliqVersion(Installed, A) and ParseVeliqVersion(Incoming, B);
 if not Result then Exit;
 for I := 0 to 3 do begin
   if A[I]<B[I] then begin Comparison := -1; Exit; end;
   if A[I]>B[I] then begin Comparison := 1; Exit; end;
 end;
end;

function ResolveVeliqOperation(Existing: Boolean; Installed, Incoming, Requested: String): String;
var Comparison: Integer; Known: Boolean;
begin
 Requested := Uppercase(Requested);
 Result := 'INSTALL_ACTION_INVALID';
 if (Requested<>'') and (Requested<>'INSTALL') and (Requested<>'UPDATE') and (Requested<>'REINSTALL') then Exit;
 if not Existing then begin
   if (Requested='UPDATE') or (Requested='REINSTALL') then Result := 'INSTALL_EXISTING_INSTALL_REQUIRED'
   else Result := 'INSTALL';
   Exit;
 end;
 Known := CompareVeliqVersions(Installed, Incoming, Comparison);
 if Known and (Comparison>0) then begin Result := 'INSTALL_DOWNGRADE_REFUSED'; Exit; end;
 if Requested='INSTALL' then begin Result := 'INSTALL_ALREADY_PRESENT'; Exit; end;
 if Requested<>'' then begin
   if (Requested='UPDATE') and not Known then Result := 'INSTALL_VERSION_UNKNOWN'
   else Result := Requested;
   Exit;
 end;
 if Known and (Comparison<0) then Result := 'UPDATE' else Result := 'REINSTALL';
end;

function VeliqOperationCaption(Operation: String): String;
begin
 if Operation='UPDATE' then Result := 'Обновить'
 else if Operation='REINSTALL' then Result := 'Переустановить'
 else Result := 'Установить';
end;

function VeliqFailureMessage(Code: String): String;
begin
 if (Code='INSTALL_GUI_GRACEFUL_CLOSE_FAILED') or (Code='INSTALL_GUI_CLOSE_TIMEOUT') or
    (Code='INSTALL_RECOVERY_HELPER_CLOSE_TIMEOUT') then
   Result := 'Не удалось закрыть VELIQ. В меню значка возле часов выберите «Отключить и выйти» (в старых версиях «Выход»). Повторите установку.'
 else if (Code='INSTALL_FILE_IN_USE_OR_NOT_WRITABLE') or (Code='INSTALL_GUI_COPY_BUSY_OR_DENIED') then
   Result := 'Файл VELIQ занят или недоступен для записи. Если VELIQ открыт, выберите «Отключить и выйти» (в старых версиях «Выход»). Повторите установку.'
 else if Code='INSTALL_SERVICE_FILE_BUSY' then
   Result := 'Windows удерживает файл службы VELIQ. Подождите несколько секунд и повторите установку.'
 else if Code='INSTALL_SERVICE_FILE_CHANGED' then
   Result := 'Файл службы VELIQ изменился во время установки. Проверьте, завершилось ли другое обновление VELIQ.'
 else if Code='INSTALL_SERVICE_RESTORE_UNVERIFIED' then
   Result := 'Не удалось проверить прежний файл службы VELIQ. Сохраните журнал установки и обратитесь в поддержку.'
 else if Code='INSTALL_FOREIGN_UNINSTALL_KEY' then
   Result := 'В Windows для VELIQ указан другой путь установки или удаления. Проверьте, в какой папке установлен VELIQ.'
 else if Code='INSTALL_ACTIVE_UNINSTALL_PAIR_MISSING' then
   Result := 'В папке VELIQ отсутствует файл удаления или его данные. Установщик не сможет восстановить прежнюю версию при сбое.'
 else if Code='INSTALL_REBOOT_REQUIRED' then
   Result := 'Ожидающая операция Windows затрагивает VELIQ или WinDivert. Замена файлов заблокирована; перезагрузка не выполняется.'
 else if Code='INSTALL_FOREIGN_SERVICE_REFUSED' then
   Result := 'Путь зарегистрированной службы VELIQ отличается от ожидаемого. Требуется проверить существующую установку.'
 else if Code='INSTALL_REPARSE_POINT_REJECTED' then
   Result := 'В каталоге установки обнаружена файловая ссылка. Требуется проверить путь к существующей установке.'
 else if Code='INSTALL_DOWNGRADE_REFUSED' then
   Result := 'Установлена более новая версия VELIQ. Скачайте актуальный установщик с veliqapp.ru/download.'
 else if Code='INSTALL_VERSION_UNKNOWN' then
   Result := 'Не удалось определить установленную версию. Для восстановления файлов выберите «Переустановить».'
 else if Code='INSTALL_EXISTING_INSTALL_REQUIRED' then
   Result := 'VELIQ не найден. Для этого компьютера выберите «Установить».'
 else if Code='INSTALL_ALREADY_PRESENT' then
   Result := 'VELIQ уже установлен. Выберите «Обновить» или «Переустановить».'
 else if Code='INSTALL_ACTION_INVALID' then
   Result := 'Некорректный режим установщика. Запустите его обычным двойным щелчком.'
 else Result := 'Не удалось подготовить VELIQ. Подробности сохранены в журнале диагностики.';
end;

function IsVeliqErrorCode(Value: String): Boolean;
var I: Integer;
begin
 Result := False;
 if (Length(Value)<4) or (Length(Value)>80) then Exit;
 for I := 1 to Length(Value) do
   if not (((Value[I]>='A') and (Value[I]<='Z')) or
           ((Value[I]>='0') and (Value[I]<='9')) or (Value[I]='_')) then Exit;
 Result := True;
end;

function VeliqPackageFailure(Value: String; var Stage, Code: String): Boolean;
var Split: Integer; Part, Reason: String;
begin
 Result := False;
 Stage := 'PACKAGE';
 Code := 'INSTALL_PACKAGE_INCOMPLETE';
 Split := Pos('|', Value);
 if (Split<2) or (Split>33) or (Length(Value)>113) then Exit;
 Part := Copy(Value, 1, Split-1);
 Reason := Copy(Value, Split+1, Length(Value));
 if (Part<>'PACKAGE_PREFLIGHT') and (Part<>'GUI_SHUTDOWN') and
    (Part<>'SERVICE_INSTALL') and (Part<>'GUI_INSTALL') and
    (Part<>'CLUB_IMAGE_SEAL') and (Part<>'CLUB_STAGE') and
    (Part<>'VERIFY') and (Part<>'IPC_READINESS') then Exit;
 if not IsVeliqErrorCode(Reason) then Exit;
 if (Pos('INSTALL_', Reason)<>1) and (Pos('OWNER_PROXY_', Reason)<>1) and
    (Pos('SERVICE_', Reason)<>1) and (Pos('UPDATE_', Reason)<>1) and
    (Pos('JOURNAL_', Reason)<>1) and (Pos('CLUB_', Reason)<>1) then Exit;
 Stage := Part;
 Code := Reason;
 Result := True;
end;

function VeliqFailureSummary(Stage, Code: String): String;
begin
 if (Code='SERVICE_IPC_READINESS_TIMEOUT') or (Code='INSTALL_SERVICE_IPC_NOT_READY') or
    (Code='UPDATE_READINESS_TIMEOUT') then Result := 'Служба VELIQ не подтвердила готовность за отведённое время.'
 else if (Code='INSTALL_TRANSACTION_SUCCESS_INVALID') or (Code='INSTALL_TRANSACTION_SUCCESS_MISSING') then
   Result := 'Нет подтверждения, что текущая установка завершилась успешно.'
 else if Code='INSTALL_PACKAGE_HASH_MISMATCH' then
   Result := 'Файлы не прошли проверку целостности. Загрузите установщик заново с veliqapp.ru/download.'
 else if (Code='INSTALL_SERVICE_FILE_BUSY') or (Code='INSTALL_SERVICE_FILE_CHANGED') or
         (Code='INSTALL_SERVICE_RESTORE_UNVERIFIED') then Result := VeliqFailureMessage(Code)
 else if Stage='SERVICE_INSTALL' then Result := 'Не удалось установить службу VELIQ.'
 else if Stage='PACKAGE_PREFLIGHT' then Result := 'Не удалось проверить пакет VELIQ.'
 else if Stage='GUI_SHUTDOWN' then Result := 'Не удалось закрыть окно VELIQ.'
 else if Code='INSTALL_GUI_COPY_BUSY_OR_DENIED' then Result := 'Файл VELIQ.exe занят или недоступен для записи.'
 else if (Stage='GUI_INSTALL') or (Stage='ReplaceGui') then Result := 'Не удалось установить приложение VELIQ.'
 else if Stage='IPC_READINESS' then Result := 'Не удалось проверить готовность службы VELIQ.'
 else if Stage='CLUB_IMAGE_SEAL' then Result := 'Не удалось подготовить клубный образ VELIQ.'
 else if Stage='CLUB_STAGE' then Result := 'Не удалось подготовить активацию клуба.'
 else if Stage='VERIFY' then Result := 'Не удалось проверить установленные файлы и службу.'
 else if Stage='ResumeCommit' then Result := 'Не удалось завершить запуск VELIQ после установки.'
 else if Stage='Commit' then Result := 'Не удалось подтвердить установку VELIQ.'
 else Result := 'Установка VELIQ не завершена.';
 Result := Result + #13#10 + Stage + '  ' + Code;
end;
