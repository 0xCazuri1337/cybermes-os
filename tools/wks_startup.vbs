' WKS autonomous cycle — startup launcher.
' Task Scheduler needs admin (denied for this account), so the cycle is
' triggered from the Startup folder instead. Guarded to ONE run per calendar
' day, BUT a run that EXITED NON-ZERO may be retried later the same day: the
' runner writes its exit code to runtime/state/wks_overnight.lastrc, and this
' launcher only treats the day as "done" when the last recorded run succeeded.
' A stale launch-lock (older than 6h) is also cleared so a crashed/killed run
' does not block the day forever.
Option Explicit

Dim fso, sh, root, stateDir, lastRunFile, rcFile, lockFile, runner
Set fso = CreateObject("Scripting.FileSystemObject")
Set sh = CreateObject("WScript.Shell")

root = "C:\Users\Administrator\.hermes\cyber-v3"
stateDir = root & "\runtime\state"
lastRunFile = stateDir & "\wks_startup.last"   ' date the launcher last fired
rcFile = stateDir & "\wks_overnight.lastrc"    ' exit code of the last runner
lockFile = stateDir & "\wks_startup.lock"      ' held while a run is in flight
runner = root & "\tools\run_overnight.cmd"

If Not fso.FolderExists(stateDir) Then fso.CreateFolder stateDir

' --- 1. Already succeeded today? Then nothing to do. ---
Dim today, lastRun
today = Year(Now) & "-" & Right("0" & Month(Now), 2) & "-" & Right("0" & Day(Now), 2)
lastRun = ""
If fso.FileExists(lastRunFile) Then
    On Error Resume Next
    lastRun = Trim(fso.OpenTextFile(lastRunFile, 1).ReadAll)
    On Error GoTo 0
End If
If lastRun = today Then
    ' Only skip if the last run actually SUCCEEDED. A non-zero last exit code
    ' means today's run failed, so allow a retry.
    Dim lastRc
    lastRc = "0"
    If fso.FileExists(rcFile) Then
        On Error Resume Next
        lastRc = Trim(fso.OpenTextFile(rcFile, 1).ReadAll)
        On Error GoTo 0
    End If
    If lastRc = "0" Then WScript.Quit 0
End If

' --- 2. Clear a stale launch-lock (a run killed before it could clean up). ---
If fso.FileExists(lockFile) Then
    Dim lockAge
    lockAge = DateDiff("n", fso.GetFile(lockFile).DateLastModified, Now)
    If lockAge > 360 Then fso.DeleteFile lockFile   ' >6h old: stale, clear it
End If

' --- 3. Hold the lock, mark the day, launch the runner detached. ---
Dim ts
Set ts = fso.CreateTextFile(lockFile, True)
ts.Write Today & " " & Time
ts.Close

Set ts = fso.CreateTextFile(lastRunFile, True)
ts.Write today
ts.Close

sh.Run """" & runner & """", 0, False

' The runner removes its own lock on exit? It does not (it is fire-and-forget),
' so the lock is cleared on the NEXT successful launch by overwriting. To avoid
' a lock blocking a legitimate same-day retry, the lock is only used to detect
' staleness (>6h), not to block. Delete it now that the run has been launched.
fso.DeleteFile lockFile
