' ============================================================
'   LawPro - Silent launcher (no black cmd window)
'   Double-click this file to start the server in the background
'   and open the browser automatically.
' ============================================================

Dim shell, fso, scriptDir, nodeExe, serverDir, cmdLine

Set shell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")

' This script's own folder = the lawpro/ root
scriptDir = fso.GetParentFolderName(WScript.ScriptFullName)
serverDir = scriptDir & "\server"
nodeExe   = scriptDir & "\node\node.exe"

' Fall back to system Node if the portable one isn't there
If Not fso.FileExists(nodeExe) Then
  nodeExe = "node"
End If

' Quote the paths in case there are spaces in the folder name
cmdLine = "cmd /c """"" & nodeExe & """ index.js"""

' Launch the server in the background
'   "" = title
'   0  = window hidden (no flash!)
'   False = don't wait for it to finish
shell.CurrentDirectory = serverDir
shell.Run cmdLine, 0, False

' Give the server 2 seconds to start, then open the browser
WScript.Sleep 2000
shell.Run "http://localhost:3000", 1, False

Set shell = Nothing
Set fso = Nothing
