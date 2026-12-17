# Read-only status window for a user following an in-app update. Runs in the
# interactive session, never under Setup and never elevated by VELIQ.
[CmdletBinding()]
param(
 [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{32}$')][string]$Attempt,
 [Parameter(Mandatory=$true)][ValidatePattern('^[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}$')][string]$Version
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'

function Get-VeliqUpdateView([string]$Record,[string]$Expected,[string]$Target,[int]$Elapsed) {
 $prefix=$Expected+'|'+$Target+'|'
 $phase=''
 if($Record.Length -le 96 -and $Record.StartsWith($prefix,[StringComparison]::Ordinal)){
  $phase=$Record.Substring($prefix.Length)
 }
 $done=$false
 $ok=$false
 $detail='Дождитесь завершения. Окно VELIQ временно закроется.'
 switch -CaseSensitive ($phase){
  'Committed' {$title='Обновление установлено';$detail='Установлена VELIQ '+$Target+'.';$done=$true;$ok=$true}
  'RolledBack' {$title='Вернулись к прежней версии';$detail='Установка прервалась. Проверьте подключение и свободное место перед повтором.';$done=$true}
  'Failed' {$title='Не удалось обновить VELIQ';$detail='Откройте VELIQ и проверьте состояние программы перед повторной установкой.';$done=$true}
  'Starting' {$title='Запускаем установщик'}
  'Prepare' {$title='Сохраняем настройки'}
  'ReplaceGui' {$title='Обновляем приложение'}
  'Payload' {$title='Копируем файлы'}
  'Package' {$title='Обновляем службу';$detail='Соединение с VELIQ может ненадолго прерваться.'}
  'Commit' {$title='Проверяем установку'}
  'ResumeCommit' {$title='Запускаем VELIQ'}
  'Rollback' {$title='Восстанавливаем прежнюю версию'}
  'ResumeRollback' {$title='Завершаем восстановление'}
  default {$title='Ждём ответа установщика'}
 }
 if(!$done -and $Elapsed -ge 60){$detail='Установка занимает больше времени. Не запускайте её повторно.'}
 if(!$done -and $Elapsed -ge 300){
  $title='Нет подтверждения установки'
  $detail='После запуска VELIQ проверьте версию в разделе «О программе».'
  $done=$true
 }
 return [pscustomobject]@{Title=$title;Detail=$detail;Done=$done;Success=$ok}
}

# This fixed HKLM value contains only the attempt id, release and stage.
# The displayed outcome has no bearing on the transaction or machine policy.
function Read-VeliqUpdateView {
 try {return [string][Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\VELIQ\UpdateDisplay','Attempt','')}
 catch {return ''}
}

function Show-VeliqUpdateView {
 Add-Type -AssemblyName PresentationFramework
 $xaml=@'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
 Title="Обновление VELIQ" Width="464" SizeToContent="Height" ResizeMode="CanMinimize"
 WindowStartupLocation="CenterScreen" Background="#0A0A0B" Foreground="#FFFFFF" FontFamily="Segoe UI, Arial, DejaVu Sans" FontSize="14">
 <StackPanel Margin="28">
  <TextBlock Name="Release" FontSize="14" Foreground="#C3C6CA" FontWeight="SemiBold"/>
  <TextBlock Name="Stage" Margin="0,14,0,12" FontSize="22" FontWeight="SemiBold" TextWrapping="Wrap"/>
  <ProgressBar Name="Spinner" Background="#30343B" Foreground="#F0502A" BorderThickness="0" Height="5" IsIndeterminate="True"/>
  <TextBlock Name="Note" Margin="0,14,0,0" TextWrapping="Wrap" Foreground="#C3C6CA"/>
  <Button Name="Dismiss" Content="Закрыть" HorizontalAlignment="Right" MinWidth="100" Margin="0,22,0,0" Padding="12,6" Background="#FFFFFF" Foreground="#0A0A0B"/>
 </StackPanel>
</Window>
'@
 $window=[Windows.Markup.XamlReader]::Parse($xaml)
 $window.FindName('Release').Text='VELIQ  '+$Version
 $stage=$window.FindName('Stage')
 $note=$window.FindName('Note')
 $spinner=$window.FindName('Spinner')
 $dismiss=$window.FindName('Dismiss')
 $clock=[Diagnostics.Stopwatch]::StartNew()
 $timer=New-Object Windows.Threading.DispatcherTimer
 $timer.Interval=[TimeSpan]::FromMilliseconds(400)
 $viewState=@{end=0}
 $render={
  $seconds=[math]::Floor($clock.Elapsed.TotalSeconds)
  if($viewState.end -gt 0){
   if($seconds -ge $viewState.end){$window.Close()}
   return
  }
  $view=Get-VeliqUpdateView (Read-VeliqUpdateView) $Attempt $Version $seconds
  $stage.Text=$view.Title
  $note.Text=$view.Detail
  if($view.Done){
   $spinner.Visibility='Collapsed'
   if($view.Success){$viewState.end=$seconds+6}else{$viewState.end=$seconds+120}
   $dismiss.Content='Закрыть'
  }else{$dismiss.Content='Скрыть'}
 }
 $timer.Add_Tick($render)
 $dismiss.Add_Click({$window.Close()})
 $window.Add_Closed({$timer.Stop()})
 & $render
 $timer.Start()
 try {[void]$window.ShowDialog()} finally {$timer.Stop()}
}
try { [Console]::WriteLine('VELIQ_VIEW_LOADED') } catch {}
Show-VeliqUpdateView
