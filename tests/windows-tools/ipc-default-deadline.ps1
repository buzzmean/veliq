# Exercise the default DateTime.MaxValue on Windows PowerShell with a private pipe.
$ErrorActionPreference='Stop'
$common=(Resolve-Path (Join-Path $PSScriptRoot '..\..\tools\windows\common.ps1')).Path
. $common
$pipeName='veliq-ipc-test-'+[Guid]::NewGuid().ToString('N')
$tokenFile=[IO.Path]::GetTempFileName()
$server=[IO.Pipes.NamedPipeServerStream]::new($pipeName,'InOut',1,'Byte','Asynchronous')
$worker=[PowerShell]::Create()
try {
 [IO.File]::WriteAllText($tokenFile,'fixture-token')
 [void]$worker.AddScript({
  param($pipe,$common)
  $ErrorActionPreference='Stop'
  . $common
  $connect=$pipe.BeginWaitForConnection($null,$null)
  if(!$connect.AsyncWaitHandle.WaitOne(5000)){throw 'Fixture connection timed out'}
  $pipe.EndWaitForConnection($connect)
  $deadline=[DateTime]::UtcNow.AddSeconds(5)
  $header=Read-Exact $pipe 4 $deadline
  [Array]::Reverse($header)
  $request=[Text.Encoding]::UTF8.GetString((Read-Exact $pipe ([BitConverter]::ToInt32($header,0)) $deadline))|ConvertFrom-Json
  $reply=@{version=1;id=$request.id;ok=$true;data=$request.method}|ConvertTo-Json -Compress
  $bytes=[Text.Encoding]::UTF8.GetBytes($reply)
  $header=[BitConverter]::GetBytes($bytes.Length)
  [Array]::Reverse($header)
  $pipe.Write($header,0,4)
  $pipe.Write($bytes,0,$bytes.Length)
 }).AddArgument($server).AddArgument($common)
 $task=$worker.BeginInvoke()
 $reply=Invoke-ServiceIPCOnce -Method 'fixture.status' -TokenFile $tokenFile -PipeName $pipeName
 [void]$worker.EndInvoke($task)
 if($reply -cne 'fixture.status'){throw 'Unexpected IPC response'}
 Write-Output 'PASS Invoke-ServiceIPCOnce with default Deadline'
} finally {
 $server.Dispose()
 $worker.Dispose()
 Remove-Item -LiteralPath $tokenFile
}
