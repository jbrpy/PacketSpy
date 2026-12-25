; PacketSpy uninstall-time system proxy cleanup.
; electron-builder loads build/installer.nsh automatically and inserts
; customUnInstall into the uninstall section (before installed files are removed).
;
; All detection / baseline restore logic lives in the bundled Node script
; (it reuses proxy-settings.js), so this hook only launches it and asks
; WinINET to refresh. We deliberately avoid NSIS string functions here:
; electron-builder's StrContains is an install-section function and cannot
; be Call-ed from the uninstall section ("un." prefix requirement).

!macro customUnInstall
  Push $R0

  ClearErrors
  IfFileExists "$INSTDIR\resources\app.asar.unpacked\src\core\uninstall-cleanup.cjs" ps_run_ps_cleanup ps_ps_cleanup_done

  ps_run_ps_cleanup:
    ; Run as pure Node (no Electron window), synchronously, then clear the var.
    System::Call 'kernel32::SetEnvironmentVariableW(w "ELECTRON_RUN_AS_NODE", w "1")'
    ExecWait '"$INSTDIR\${APP_EXECUTABLE_FILENAME}" "$INSTDIR\resources\app.asar.unpacked\src\core\uninstall-cleanup.cjs"' $R0
    System::Call 'kernel32::SetEnvironmentVariableW(w "ELECTRON_RUN_AS_NODE", p 0)'

  ps_ps_cleanup_done:
  ; Notify WinINET in the current session that proxy settings changed.
  ClearErrors
  System::Call 'wininet::InternetSetOption(i 0, i 39, p 0, i 0)'
  System::Call 'wininet::InternetSetOption(i 0, i 37, p 0, i 0)'

  Pop $R0
!macroend
