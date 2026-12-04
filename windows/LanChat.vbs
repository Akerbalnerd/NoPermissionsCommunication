' LanChat.vbs - double-click to start LanChat in your web browser (no console window).
' It runs chat.ps1 (from the same folder) hidden in web mode; the page opens automatically.
' Use the "Quit LanChat" button on the page to stop it (or close the page: it stops after ~3 minutes).
Option Explicit
Dim fso, ps, cmd
Set fso = CreateObject("Scripting.FileSystemObject")
ps = fso.GetParentFolderName(WScript.ScriptFullName) & "\chat.ps1"
If Not fso.FileExists(ps) Then
    MsgBox "Cannot find " & ps & vbCrLf & "Keep LanChat.vbs in the same folder as chat.ps1.", vbCritical, "LanChat"
    WScript.Quit 1
End If
cmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command ""& ([scriptblock]::Create([IO.File]::ReadAllText('" & Replace(ps, "'", "''") & "'))) -Web -ErrorBox"""
CreateObject("WScript.Shell").Run cmd, 0, False
