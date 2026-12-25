@echo off
rem =====================================================================
rem  PermsGuard RCON hardening (Windows) - RUN AS ADMINISTRATOR
rem =====================================================================
rem 1) Blocks inbound TCP 25575 (the REAL RCON port) from all external
rem    hosts. Loopback traffic is NOT filtered by Windows Firewall, so the
rem    local proxy keeps working. External clients can only reach the
rem    proxy on 25576.
netsh advfirewall firewall delete rule name="PermsGuard-RCON-25575-block" >nul 2>&1
netsh advfirewall firewall add rule name="PermsGuard-RCON-25575-block" dir=in action=block protocol=TCP localport=25575 profile=any

rem 2) Explicitly allows the proxy port from the LAN subnet only.
rem    (Windows Firewall already denies unsolicited inbound by default;
rem    this rule documents the intent and works if policy is permissive.)
set LAN=192.168.8.0/24
netsh advfirewall firewall delete rule name="PermsGuard-RCON-25576-proxy" >nul 2>&1
netsh advfirewall firewall add rule name="PermsGuard-RCON-25576-proxy" dir=in action=allow protocol=TCP localport=25576 remoteip=%LAN% profile=any

echo.
echo Done:
echo   - TCP 25575 (real RCON): inbound BLOCKED from external hosts
echo   - TCP 25576 (proxy):     allowed from %LAN% only
echo   - loopback untouched: local proxy -^> server still works
echo.
rem Linux equivalent (server-side):
rem   sudo ufw deny in 25575/tcp
rem   sudo ufw allow from 192.168.8.0/24 to any port 25576 proto tcp
pause
