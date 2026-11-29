# Windows-only published-process onboarding smoke on the fresh CI runner.
# Main-window navigation and tray lifecycle are covered by desktop-native tests.
# Does not claim real account/code/network acceptance.
[CmdletBinding()]
param([string]$Executable=(Join-Path $PSScriptRoot '..\..\bin\release\VELIQ.exe'))
$ErrorActionPreference='Stop'
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
$Executable=(Resolve-Path $Executable).Path
$first=$null;$second=$null
$noService=!(Get-Service VELIQ -ErrorAction SilentlyContinue)
function Get-SmokeVisibleNames($Window) {
 @($Window.FindAll([Windows.Automation.TreeScope]::Descendants,[Windows.Automation.Condition]::TrueCondition)|ForEach-Object {
  try {$v=$_.Current;$b=$v.BoundingRectangle;if(!$v.IsOffscreen -and $b.Width -gt 0 -and $b.Height -gt 0){$v.Name}}catch [Windows.Automation.ElementNotAvailableException]{}
 })
}
# Published-process smoke explicitly exercises ordinary close, independent of
# the user's persisted tray preference. Restore the original bytes in finally.
$preferencesPath=Join-Path $env:LOCALAPPDATA 'VELIQ\desktop.json'
$hadPreferences=Test-Path -LiteralPath $preferencesPath
$previousPreferences=$null
if($hadPreferences){$previousPreferences=[IO.File]::ReadAllBytes($preferencesPath)}
try {
 [void][IO.Directory]::CreateDirectory((Split-Path $preferencesPath))
 [IO.File]::WriteAllText($preferencesPath,'{"StartMinimized":false,"MinimizeToTray":false}')
 $first=Start-Process $Executable -PassThru
 if($noService){
  # An unavailable first IPC reply is not permission to display sign-in.
  # Request the existing owner's status window through the real second-instance path.
  $mutexName='Local\NeExitLag-'+[Security.Principal.WindowsIdentity]::GetCurrent().User.Value+'-'+[Diagnostics.Process]::GetCurrentProcess().SessionId
  $ownerReady=$false;$ownerDeadline=[DateTime]::UtcNow.AddSeconds(30)
  do {
   $first.Refresh();if($first.HasExited){throw 'Нативное приложение завершилось до регистрации владельца'}
   try {$ownerMutex=[Threading.Mutex]::OpenExisting($mutexName);$ownerMutex.Dispose();$ownerReady=$true}catch [Threading.WaitHandleCannotBeOpenedException]{}
   if(!$ownerReady){Start-Sleep -Milliseconds 100}
  }while(!$ownerReady -and [DateTime]::UtcNow -lt $ownerDeadline)
  if(!$ownerReady){throw 'Первый экземпляр не зарегистрировал владельца'}
  $second=Start-Process $Executable -PassThru
  if(!$second.WaitForExit(10000)){throw 'Второй экземпляр не передал активацию первому'}
 }
 $deadline=[DateTime]::UtcNow.AddSeconds(30)
 do {$first.Refresh();if($first.HasExited){throw 'Нативное приложение завершилось при запуске'};if($first.MainWindowHandle -ne 0){break};Start-Sleep -Milliseconds 200}while([DateTime]::UtcNow -lt $deadline)
 if($first.MainWindowHandle -eq 0 -or $first.MainWindowTitle -ne 'VELIQ — подключение'){throw 'Нативное окно VELIQ не открылось'}
 $window=[Windows.Automation.AutomationElement]::FromHandle($first.MainWindowHandle)
 $deadline=[DateTime]::UtcNow.AddSeconds(15)
 do {
  $names=Get-SmokeVisibleNames $window
  $expected=if($noService){@('Не удалось связаться с VELIQ','Проверить подключение')}else{@('Личный компьютер','Клубный компьютер','Электронная почта','Получить код','Создать аккаунт')}
  $missing=@($expected|Where-Object {$_ -notin $names})
  if(!$missing.Count){break};Start-Sleep -Milliseconds 200
 }while([DateTime]::UtcNow -lt $deadline)
 if($missing.Count){throw ('Отсутствуют русские элементы окна: '+($missing -join ', '))}
 if($noService -and @($names|Where-Object {$_ -in @('Личный компьютер','Клубный компьютер','Электронная почта','Получить код','Создать аккаунт')}).Count){throw 'Отсутствие службы показало форму повторного входа'}
 if(@($names|Where-Object {$_ -in @('Главная','Сервисы','Игры','Диагностика','Настройки','О программе')}).Count){throw 'Неактивированный ПК открыл управление маршрутизацией'}
 if(@($names|Where-Object {$_ -in @('Home','Applications','Routes','Statistics','Diagnostics','Settings')}).Count){throw 'Обнаружены английские элементы интерфейса'}
 # The NeExitLag.exe alias was removed by the Windows rebrand (owner's decision).
 if(Test-Path -LiteralPath (Join-Path (Split-Path $Executable) 'NeExitLag.exe')){throw 'Legacy NeExitLag.exe alias must not be built'}
 if($null -eq $second){$second=Start-Process $Executable -PassThru}
 if(!$second.WaitForExit(10000)){throw 'Второй экземпляр не передал активацию первому'}
 $first.Refresh();if($first.HasExited){throw 'Первый экземпляр завершился при активации'}
 if($noService){Write-Output 'PASS: опубликованный EXE, явное открытие русского статуса недоступной службы без ложного входа и маршрутизации; единственный экземпляр'}else{Write-Output 'PASS: опубликованный EXE, русский стартовый экран без доступа к маршрутизации и единственный экземпляр'}
 [void]$first.CloseMainWindow();if(!$first.WaitForExit(10000)){throw 'X не завершил опубликованный GUI при MinimizeToTray OFF'}
 Write-Output 'PASS: published EXE X closes GUI with MinimizeToTray OFF'
} finally {
 try {
  foreach($process in @($first,$second)){if($null -ne $process){$process.Refresh();if(!$process.HasExited){Stop-Process -Id $process.Id -Force};$process.Dispose()}}
 } finally {
  if($hadPreferences){[IO.File]::WriteAllBytes($preferencesPath,$previousPreferences)}else{Remove-Item -LiteralPath $preferencesPath -Force -ErrorAction SilentlyContinue}
 }
}
