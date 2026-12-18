# unload.ps1 —— 停止并移除 PacketSpyMin 内核服务
$svc = 'PacketSpyMin'
sc.exe stop $svc
Start-Sleep -Milliseconds 500
sc.exe delete $svc
Write-Host '[unload] 已停止并删除服务（.sys 文件仍保留）。' -ForegroundColor Green
