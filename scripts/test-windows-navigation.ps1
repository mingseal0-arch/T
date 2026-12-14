# Run against a built executable in an interactive Windows session.
param([Parameter(Mandatory=$true)][string]$Executable, [switch]$LargeList)
$ErrorActionPreference = 'Stop'
$exe = (Resolve-Path $Executable).Path
if (Get-Process -Name T -ErrorAction SilentlyContinue) {
    throw "T is already running. The isolated regression test needs its own instance."
}
Add-Type -AssemblyName UIAutomationClient
Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class OrbsiPointer {
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr window);
  [DllImport("user32.dll")] public static extern IntPtr SetThreadDpiAwarenessContext(IntPtr value);
  [DllImport("user32.dll")] public static extern void mouse_event(uint flags,int x,int y,int data,UIntPtr extra);
}
'@
function Control([string]$name) {
    $byName = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, $name)
    for ($i = 0; $i -lt 30; $i++) {
        $app.Refresh()
        if ($app.HasExited) { throw "T exited while looking for $name" }
        if ($app.MainWindowHandle -ne [IntPtr]::Zero) {
            $root = [System.Windows.Automation.AutomationElement]::FromHandle($app.MainWindowHandle)
            $element = $root.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $byName)
            if ($element) { return $element }
        }
        Start-Sleep -Milliseconds 150
    }
    throw "Control missing: $name"
}
function Click([string]$name) {
    $element = Control $name
    [void][OrbsiPointer]::SetForegroundWindow($app.MainWindowHandle)
    $box = $element.Current.BoundingRectangle
    [void][OrbsiPointer]::SetCursorPos([int]($box.X + $box.Width/2), [int]($box.Y + $box.Height/2))
    Start-Sleep -Milliseconds 250
    [OrbsiPointer]::mouse_event(2,0,0,0,[UIntPtr]::Zero)
    [OrbsiPointer]::mouse_event(4,0,0,0,[UIntPtr]::Zero)
    Start-Sleep -Milliseconds 200
}

function Visible-TestRows {
    $root = [System.Windows.Automation.AutomationElement]::FromHandle($app.MainWindowHandle)
    $buttons = New-Object System.Windows.Automation.PropertyCondition(
        [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
        [System.Windows.Automation.ControlType]::Button)
    $root.FindAll([System.Windows.Automation.TreeScope]::Descendants, $buttons) |
        Where-Object { $_.Current.Name -like 'QA-*' -and !$_.Current.IsOffscreen -and !$_.Current.BoundingRectangle.IsEmpty } |
        ForEach-Object { $_.Current.Name } | Sort-Object
}

$previous = $env:T_DATA_DIR
$fixture = Join-Path ([IO.Path]::GetTempPath()) ("t-navigation-" + [Guid]::NewGuid())
$app = $null
try {
    [void](New-Item -ItemType Directory $fixture)
    $env:T_DATA_DIR = $fixture
    '{"disclaimer_accepted":true,"onboarding_done":true,"auto_check_updates":false}' | Set-Content "$fixture/settings.json" -Encoding Ascii
    if ($LargeList) {
        $profiles = New-Item -ItemType Directory (Join-Path $fixture 'profiles')
        $rows = 0..2499 | ForEach-Object {
            '  - {{name: QA-{0:D4}, type: trojan, server: 127.0.0.1, port: 9, password: test}}' -f $_
        }
        @('proxies:') + $rows | Set-Content "$profiles/bench.yaml" -Encoding Ascii
        '[{"id":"bench","name":"QA","source":{"kind":"local_file","original_path":"bench.yaml"},"node_count":2500,"primary_group":"PROXY","updated_at_secs":0}]' | Set-Content "$profiles/index.json" -Encoding Ascii
        $prefs = Get-Content "$fixture/settings.json" -Raw | ConvertFrom-Json
        $prefs | Add-Member -NotePropertyMembers @{active_profile_id='bench'; selected_node='QA-2499'}
        $prefs | ConvertTo-Json | Set-Content "$fixture/settings.json" -Encoding Ascii
    }
    [void][OrbsiPointer]::SetThreadDpiAwarenessContext([IntPtr](-4))
    $app = Start-Process -FilePath $exe -WorkingDirectory (Split-Path $exe) -PassThru
    if ($LargeList) {
        [void](Control '规则')
        if ('QA-2499' -notin (Visible-TestRows)) { throw 'The selected row is outside the initial viewport' }
        $row = (Control 'QA-2498').Current.BoundingRectangle
        [void][OrbsiPointer]::SetForegroundWindow($app.MainWindowHandle)
        [void][OrbsiPointer]::SetCursorPos([int]($row.X + $row.Width/2), [int]($row.Y + $row.Height/2))
        for ($i = 0; $i -lt 24; $i++) { [OrbsiPointer]::mouse_event(0x800,0,0,120,[UIntPtr]::Zero); Start-Sleep -Milliseconds 30 }
        Start-Sleep -Milliseconds 400
        $before = @(Visible-TestRows)
        if (!$before.Count -or 'QA-2499' -in $before) { throw 'The wheel did not move the list' }
        Click '设置'
        [void](Control '覆写 DNS')
        if (@(Visible-TestRows).Count) { throw 'Hidden node buttons are still accessible' }
        Click '返回节点'
        if (($before -join ',') -ne ((Visible-TestRows) -join ',')) { throw 'Returning from settings lost the scroll position' }
        Click '订阅'
        [void](Control '配置导入与管理')
        Click '返回节点'
        if ('QA-2499' -notin (Visible-TestRows)) { throw 'Remounting the list lost the selected row' }
        'Windows large-list navigation passed'
        return
    }
    for ($i = 0; $i -lt 5; $i++) {
        Click '设置'
        [void](Control '覆写 DNS')
        Click '设置'
        [void](Control '导入订阅链接')
    }
    Click '订阅'
    [void](Control '配置导入与管理')
    Click '设置'
    Click '覆写 DNS'
    if (!(Get-Content "$fixture/settings.json" | ConvertFrom-Json).override_dns) { throw "Settings did not persist" }
    Click '连接'
    [void](Control '实时连接监控')
    'Windows pointer navigation passed'
} finally {
    if ($app -and !$app.HasExited) {
        Start-Process -FilePath $exe -ArgumentList "--quit" -WorkingDirectory (Split-Path $exe) -Wait
        if (!$app.WaitForExit(5000)) { $app.Kill(); $app.WaitForExit() }
    }
    $env:T_DATA_DIR = $previous
    Remove-Item -LiteralPath $fixture -Recurse -Force
}
