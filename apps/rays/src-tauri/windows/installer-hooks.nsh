!define RAYS_ICON_SOURCE "${__FILEDIR__}\..\icons\icon.ico"
Var RaysIconPath

; Keep existing shortcut identities and pins while changing their icon source.
!macro RaysSetShortcutIcon shortcut
  !insertmacro IsShortcutTarget "${shortcut}" "$INSTDIR\${MAINBINARYNAME}.exe"
  Pop $0
  ${If} $0 = 1
    !insertmacro ComHlpr_CreateInProcInstance ${CLSID_ShellLink} ${IID_IShellLink} r0 ""
    ${If} $0 P<> 0
      ${IUnknown::QueryInterface} $0 '("${IID_IPersistFile}",.r1)'
      ${If} $1 P<> 0
        ${IPersistFile::Load} $1 '("${shortcut}", ${STGM_READWRITE})'
        ${IShellLink::SetIconLocation} $0 '(w "$RaysIconPath", 0)'
        ${IPersistFile::Save} $1 '("${shortcut}",1)'
        ${IUnknown::Release} $1 ""
      ${EndIf}
      ${IUnknown::Release} $0 ""
    ${EndIf}
    ; Ask the shell to re-read this shortcut rather than reuse its old icon.
    System::Call 'shell32::SHChangeNotify(i 0x00002000, i 0x1005, w "${shortcut}", p 0)'
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTINSTALL
  StrCpy $RaysIconPath "$INSTDIR\rays-connect-icon.ico"
  ; Shell icon readers may not have the user's EFS key. When AppData inherits
  ; encryption, install a separate copy of this public branding asset under
  ; the user profile, like the Windows helper. Never decrypt private app data.
  System::Call 'kernel32::GetFileAttributesW(w "$RaysIconPath") i.r0'
  IntOp $0 $0 & 0x4000
  ${If} $0 <> 0
    SetOutPath "$PROFILE\.rays-connect\branding"
    File /oname=${BUNDLEID}.ico "${RAYS_ICON_SOURCE}"
    StrCpy $RaysIconPath "$PROFILE\.rays-connect\branding\${BUNDLEID}.ico"
    SetOutPath "$INSTDIR"
  ${EndIf}

  !if "${STARTMENUFOLDER}" != ""
    !insertmacro RaysSetShortcutIcon "$SMPROGRAMS\$AppStartMenuFolder\${PRODUCTNAME}.lnk"
  !else
    !insertmacro RaysSetShortcutIcon "$SMPROGRAMS\${PRODUCTNAME}.lnk"
  !endif
  !insertmacro RaysSetShortcutIcon "$DESKTOP\${PRODUCTNAME}.lnk"
  WriteRegStr SHCTX "${UNINSTKEY}" "DisplayIcon" '$\"$RaysIconPath$\",0'
  System::Call 'shell32::SHChangeNotify(i 0x08000000, i 0, p 0, p 0)'
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  Delete "$PROFILE\.rays-connect\branding\${BUNDLEID}.ico"
  RMDir "$PROFILE\.rays-connect\branding"
!macroend
