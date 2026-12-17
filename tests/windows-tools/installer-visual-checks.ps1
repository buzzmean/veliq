# Инертный мастер: настоящие оформление/обработчики, без установки VELIQ.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Compiler,[switch]$AllowLocalInertFixture)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if($env:GITHUB_ACTIONS -cne 'true' -and !$AllowLocalInertFixture){throw 'EXPLICIT_INERT_VISUAL_CHECK_REQUIRED'}
$repo=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$source=Get-Content -Raw -Encoding UTF8 (Join-Path $repo 'installer/setup.iss')
$policy=Get-Content -Raw -Encoding UTF8 (Join-Path $repo 'installer/setup-mode.iss')
function Section([string]$Name){
 $m=[regex]::Match($source,'(?ms)^\['+[regex]::Escape($Name)+'\]\r?\n(.*?)(?=^\[|\z)')
 if(!$m.Success){throw ('VISUAL_SECTION_MISSING '+$Name)};return $m.Groups[1].Value
}
function Handler([string]$Start,[string]$End){
 $m=[regex]::Match($source,'(?s)'+[regex]::Escape($Start)+'.*?(?='+[regex]::Escape($End)+')')
 if(!$m.Success){throw ('VISUAL_HANDLER_MISSING '+$Start)};return $m.Value
}
$handlers=(Handler 'function RequestedVeliqOperation()' 'procedure LockNoRestartChoice;')+"`n"+
 (Handler 'procedure LockNoRestartChoice;' 'procedure InitializeWizard;')+"`n"+
 (Handler 'var CompactPath:' 'function NextButtonClick(').Replace('procedure CurPageChanged(','procedure ActualPageChanged(')+"`n"+
 (Handler 'function NextButtonClick(' 'function DiagnosticFile(').Replace('function NextButtonClick(','function ActualNextButtonClick(')
if($source -match '(?m)^(Wizard(Small)?ImageFile=|#include "setup-theme)' -or $source -notmatch '(?m)^WizardStyle=classic\s*$'){throw 'STANDARD_WIZARD_REQUIRED'}
$appearance=@((Section 'Setup') -split "`r?`n" | Where-Object {$_ -match '^(WizardStyle|WizardSizePercent|WizardImageFile|WizardSmallImageFile|WizardImageStretch|DisableWelcomePage|DisableReadyPage)='}) -join "`n"
. (Join-Path $repo 'tools/windows/release-version.ps1')
$build=(Get-VeliqReleaseVersion $repo).Version
$output=Join-Path $repo 'bin/installer-visual';$null=New-Item $output -ItemType Directory -Force
$directory=Join-Path ([IO.Path]::GetTempPath()) ('veliq-inert-design-'+[guid]::NewGuid().ToString('N'))
$null=New-Item $directory -ItemType Directory
$fixture=@'
#define AppVersion "{BUILD}"
[Setup]
AppName=VELIQ
AppVersion={#AppVersion}
DefaultDirName={tmp}\veliq-inert-visual
CreateAppDir=no
CreateUninstallRegKey=no
Uninstallable=no
UsePreviousAppDir=no
PrivilegesRequired=lowest
AlwaysRestart=no
RestartIfNeededByRun=no
CloseApplications=no
RestartApplications=no
DisableDirPage=yes
DisableProgramGroupPage=yes
OutputDir=.
OutputBaseFilename=visual
SetupIconFile={ICON}
{APPEARANCE}
[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"
[LangOptions]
{LANG}
[Messages]
{MESSAGES}
[Tasks]
Name: "desktopicon"; Description: "Создать ярлык на рабочем столе"; GroupDescription: "Ярлыки:"
[Run]
Filename: "{cmd}"; Parameters: "/d /c exit 0"; Description: "{code:LaunchDescription}"; Flags: postinstall unchecked
[Code]
var ExistingInstall, ExistingManifest, PackageCompleted: Boolean;
    InstalledVersion, SelectedOperation, InstallScanDirectory, DiagnosticPath, FailureSummary: String;
    OperationPage: TInputOptionWizardPage;
    UpdateOption, ReinstallOption, Revision, CurrentPage: Integer;
{POLICY}
procedure ReadVeliqInstallation;
begin
 ExistingInstall := ExpandConstant('{param:PRESENT|0}')='1';
 ExistingManifest := ExistingInstall;
 InstalledVersion := ExpandConstant('{param:OLD|0.3.739}');
end;
{HANDLERS}
function Stage: String;
begin
 Result := 'other';
 if CurrentPage=wpWelcome then Result := 'welcome';
 if CurrentPage=wpReady then Result := 'ready';
 if CurrentPage=wpFinished then Result := 'finished';
 if CurrentPage=wpPreparing then Result := 'preparing';
 if CurrentPage=wpInstalling then Result := 'installing';
 if OperationPage<>nil then if CurrentPage=OperationPage.ID then Result := 'operation';
end;
procedure SaveState;
var Choice: Integer; S: String;
begin
 Revision := Revision+1; Choice := -1;
 if OperationPage<>nil then Choice := OperationPage.SelectedValueIndex;
 S := '{"revision":'+IntToStr(Revision)+',"stage":"'+Stage+'"'+
   ',"window":'+IntToStr(WizardForm.Handle)+',"next":'+IntToStr(WizardForm.NextButton.Handle)+
   ',"choice":'+IntToStr(Choice)+
   ',"width":'+IntToStr(WizardForm.ClientWidth)+',"height":'+IntToStr(WizardForm.ClientHeight)+
   ',"brand_width":'+IntToStr(WizardForm.WizardBitmapImage.Width)+
   ',"brand_height":'+IntToStr(WizardForm.WizardBitmapImage.Height)+
   ',"brand_bitmap_width":'+IntToStr(WizardForm.WizardBitmapImage.Bitmap.Width)+
   ',"bitmap_background":'+IntToStr(WizardForm.WizardBitmapImage.BackColor)+
   ',"memo_background":'+IntToStr(WizardForm.ReadyMemo.Color)+'}';
 SaveStringToFile(ExpandConstant('{param:STATE}'),S,False);
end;
procedure InitializeWizard;
begin
 DiagnosticPath := 'Визуальный стенд: продукт не устанавливается';
 InitializeVeliqOperation; LockNoRestartChoice;
end;
procedure CheckActionWidth;
begin
 if (WizardForm.NextButton.Width < WizardForm.CalculateButtonWidth([WizardForm.NextButton.Caption]) + ScaleX(8))
   or (WizardForm.NextButton.Left < 0)
   or (WizardForm.NextButton.Left + WizardForm.NextButton.Width >= WizardForm.CancelButton.Left)
   or (WizardForm.BackButton.Visible and (WizardForm.BackButton.Left < 0)) then
   RaiseException('VISUAL_ACTION_CLIPPED');
end;
procedure CurPageChanged(CurPageID: Integer);
begin
 CurrentPage := CurPageID; ActualPageChanged(CurPageID);
 if CurPageID=wpReady then begin
   CheckActionWidth;
   CompactPath.Text := 'C:\Program Files\VELIQ';
   if not CompactPath.ReadOnly or (ReadyGauge.Top+ReadyGauge.Height>WizardForm.ReadyPage.Height)
      or (WizardForm.ReadyMemo.Height<ScaleY(64)) then RaiseException('VISUAL_LAYOUT_INVALID');
   if RepairChoice.Visible then begin
     RepairChoice.Checked := True;
     CheckActionWidth;
     if SelectedOperation<>'REINSTALL' then RaiseException('VISUAL_REPAIR_FAILED');
     RepairChoice.Checked := False;
     CheckActionWidth;
     if SelectedOperation<>'UPDATE' then RaiseException('VISUAL_UPDATE_FAILED');
   end;
   if ShortcutChoice.Visible then begin
     ShortcutChoice.Checked := False;
     if WizardIsTaskSelected('desktopicon') then RaiseException('VISUAL_UNCHECK_FAILED');
     ShortcutChoice.Checked := True;
     if not WizardIsTaskSelected('desktopicon') then RaiseException('VISUAL_CHECK_FAILED');
   end;
 end;
 SaveState;
end;
function NextButtonClick(CurPageID: Integer): Boolean;
begin
 Result := (CurPageID<>wpFinished) and ActualNextButtonClick(CurPageID);
end;
function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
 NeedsRestart := False; Result := '';
 if ExpandConstant('{param:SHOWERROR|0}')='1' then
   Result := VeliqFailureMessage('INSTALL_FILE_IN_USE_OR_NOT_WRITABLE');
end;
procedure CurStepChanged(CurStep: TSetupStep);
begin
 if CurStep=ssPostInstall then PackageCompleted := True;
end;
'@
$fixture=$fixture.Replace('{BUILD}',$build).Replace('{ICON}',(Join-Path $repo 'brand/icons/app-icon.ico')).Replace('{APPEARANCE}',$appearance).Replace('{LANG}',(Section 'LangOptions')).Replace('{MESSAGES}',(Section 'Messages')).Replace('{POLICY}',$policy).Replace('{HANDLERS}',$handlers)
[IO.File]::WriteAllText((Join-Path $directory 'visual.iss'),$fixture,[Text.UTF8Encoding]::new($true))
Add-Type -AssemblyName System.Drawing
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class InertWizardCapture {
 [StructLayout(LayoutKind.Sequential)] public struct Rect {public int Left,Top,Right,Bottom;}
 [StructLayout(LayoutKind.Sequential)] public struct Point {public int X,Y;}
 [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h,out Rect r);
 [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h,IntPtr dc,uint flags);
 [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h,out uint id);
 [DllImport("user32.dll")] public static extern IntPtr SendMessage(IntPtr h,uint m,IntPtr w,IntPtr l);
}
'@
$shots=New-Object 'System.Collections.Generic.List[string]'
function Read-State([string]$Path,[int]$After=0,[string[]]$Stages=@()){
 $until=[DateTime]::UtcNow.AddSeconds(30)
 do{
  if(Test-Path -LiteralPath $Path){try{$s=Get-Content -Raw -LiteralPath $Path|ConvertFrom-Json;if($s.revision -gt $After -and (!$Stages.Count -or $s.stage -in $Stages)){return $s}}catch{}}
  Start-Sleep -Milliseconds 100
 }while([DateTime]::UtcNow -lt $until)
 throw 'VISUAL_STATE_TIMEOUT'
}
function Click-Own([object]$State,[string]$Control){
 [void][InertWizardCapture]::SendMessage([IntPtr]([long]$State.$Control),0xF5,[IntPtr]::Zero,[IntPtr]::Zero)
}
function Save-Shot([object]$State,[string]$Name){
 Start-Sleep -Milliseconds 250
 $hwnd=[IntPtr]([long]$State.window)
 [uint32]$owner=0
 [void][InertWizardCapture]::GetWindowThreadProcessId($hwnd,[ref]$owner)
 if(!$owner -or $owner -ne $fixturePid){throw 'VISUAL_FOREIGN_WINDOW_REFUSED'}
 $rect=New-Object InertWizardCapture+Rect
 if(![InertWizardCapture]::GetWindowRect([IntPtr]([long]$State.window),[ref]$rect)){throw 'VISUAL_WINDOW_UNAVAILABLE'}
 # GDI не записывает alpha. RGB исключает прозрачные пропуски на настоящих снимках.
 $bitmap=New-Object Drawing.Bitmap ($rect.Right-$rect.Left),($rect.Bottom-$rect.Top),([Drawing.Imaging.PixelFormat]::Format24bppRgb)
 try{
  $graphics=[Drawing.Graphics]::FromImage($bitmap)
  # Request only this fixture window. Never copy pixels from the desktop.
  try{
   $dc=$graphics.GetHdc()
   try{if(![InertWizardCapture]::PrintWindow($hwnd,$dc,0)){throw 'VISUAL_RENDER_FAILED'}}finally{$graphics.ReleaseHdc($dc)}
  }finally{$graphics.Dispose()}
  $colors=@{}
  for($x=8;$x -lt $bitmap.Width-8;$x+=7){
   for($y=8;$y -lt $bitmap.Height-8;$y+=7){$colors[$bitmap.GetPixel($x,$y).ToArgb()]=$true}
  }
  if($colors.Count -lt 6){throw 'VISUAL_EMPTY_RENDER'}
  $path=Join-Path $output ($Name+'.png');$bitmap.Save($path,[Drawing.Imaging.ImageFormat]::Png);$shots.Add($path)
  if($env:VELIQ_INSTALLER_VISUAL_EXPORT -ceq '1' -and $Name -in @('fresh-ready-standard','update-ready-standard')){
   $encoded=[Convert]::ToBase64String([IO.File]::ReadAllBytes($path))
   for($n=0;$n -lt $encoded.Length;$n+=3000){Write-Host ('VELIQ_VISUAL_PNG raw-'+$Name+' '+[int]($n/3000)+' '+$encoded.Substring($n,[math]::Min(3000,$encoded.Length-$n)))}
  }
 }finally{$bitmap.Dispose()}
 [IO.File]::WriteAllText((Join-Path $output ($Name+'.json')),($State|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
}
function Standard-Page([object]$State,[string]$Name){
 if($State.memo_background -eq 0x0B0A0A -or $State.bitmap_background -eq 0x0B0A0A){throw 'VISUAL_CUSTOM_DARK_BACKGROUND'}
 if($State.width -le 0 -or $State.height -le 0){throw 'VISUAL_EMPTY_PAGE'}
 Save-Shot $State ($Name+'-standard')
 return $State
}
try{
 & $Compiler '/Q' (Join-Path $directory 'visual.iss');if($LASTEXITCODE){throw 'VISUAL_FIXTURE_COMPILE_FAILED'}
 foreach($case in @(@{name='fresh';present=0;error=0},@{name='update';present=1;error=0},@{name='repair';present=1;error=0},@{name='error';present=1;error=1})){
  $stateFile=Join-Path $directory ($case.name+'.json');$fixturePid=0
  $old=if($case.name -eq 'repair'){$build}else{'0.3.739'}
  $p=Start-Process -FilePath (Join-Path $directory 'visual.exe') -ArgumentList @('/SP-','/NORESTART',('/STATE="'+$stateFile+'"'),('/OLD='+$old),('/PRESENT='+$case.present),('/SHOWERROR='+$case.error)) -PassThru
  try{
   $s=Read-State $stateFile;[uint32]$windowPid=0;[void][InertWizardCapture]::GetWindowThreadProcessId([IntPtr]([long]$s.window),[ref]$windowPid)
   $processInfo=Get-CimInstance Win32_Process -Filter ('ProcessId='+$windowPid)
   if($windowPid -eq 0 -or ($windowPid -ne $p.Id -and $processInfo.ParentProcessId -ne $p.Id)){throw 'VISUAL_FOREIGN_WINDOW_REFUSED'}
   $fixturePid=$windowPid
   if($s.stage -cne 'ready'){throw 'VISUAL_READY_NOT_REACHED'}
   $s=Standard-Page $s ($case.name+'-ready')
   Click-Own $s 'next'
   if($case.error){$s=Read-State $stateFile $s.revision @('preparing');Start-Sleep -Milliseconds 400;$null=Standard-Page $s 'failure'}
   else{$s=Read-State $stateFile $s.revision @('finished');$null=Standard-Page $s ($case.name+'-finished')}
  }finally{
   if($fixturePid -ne 0 -and $fixturePid -ne $p.Id){$child=Get-Process -Id $fixturePid -ErrorAction SilentlyContinue;if($child){$child.Kill();$child.WaitForExit();$child.Dispose()}}
   if(!$p.HasExited){$p.Kill();$p.WaitForExit()};$p.Dispose()
  }
 }
 if($env:VELIQ_INSTALLER_VISUAL_EXPORT -ceq '1'){
  foreach($flavor in @('standard')){
   $chosen=@('fresh-ready','update-ready','repair-ready','update-finished','failure')
   $tileWidth=620;$tileHeight=500;$sheet=New-Object Drawing.Bitmap ($tileWidth*2),($tileHeight*3)
   try{
    $g=[Drawing.Graphics]::FromImage($sheet);$g.Clear([Drawing.Color]::FromArgb(34,37,42));$font=New-Object Drawing.Font 'Segoe UI',10
    try{
     for($i=0;$i -lt $chosen.Count;$i++){
      $img=[Drawing.Image]::FromFile((Join-Path $output ($chosen[$i]+'-'+$flavor+'.png')))
      try{$x=($i%2)*$tileWidth;$y=[math]::Floor($i/2)*$tileHeight;$g.DrawString(('Инертный стенд: '+$chosen[$i]),$font,[Drawing.Brushes]::White,[single]($x+8),[single]($y+4));$ratio=[math]::Min(($tileWidth-16)/$img.Width,($tileHeight-30)/$img.Height);$g.DrawImage($img,[single]($x+8),[single]($y+26),[single]($img.Width*$ratio),[single]($img.Height*$ratio));$g.Flush([Drawing.Drawing2D.FlushIntention]::Sync)}finally{$img.Dispose()}
     }
    }finally{$font.Dispose();$g.Dispose()}
    $sheetFile=Join-Path $output ('contact-'+$flavor+'.png');$sheet.Save($sheetFile,[Drawing.Imaging.ImageFormat]::Png)
    $encoded=[Convert]::ToBase64String([IO.File]::ReadAllBytes($sheetFile));for($n=0;$n -lt $encoded.Length;$n+=3000){Write-Output ('VELIQ_VISUAL_PNG '+$flavor+' '+[int]($n/3000)+' '+$encoded.Substring($n,[math]::Min(3000,$encoded.Length-$n)))}
   }finally{$sheet.Dispose()}
  }
 }
 Write-Output ('INSTALLER_VISUAL_PASS screenshots='+$shots.Count+' production_install=false')
}finally{Remove-Item -LiteralPath $directory -Recurse -Force}
