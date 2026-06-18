# Suspicious-Parent-Child-Relationship-4
A suspicious process with an uncommon parent-child relationship was detected in your environment. <br>
NOTE: The alert is real and it generated from (Tryhackme)

**ALERT** <br>
* datasource: sysmon
* timestamp: 06/18/2026 08:40:45.772
* event.code: 1
* host.name: win-3459
* process.name: svchost.exe
* process.pid: 3842
* process.parent.pid: 3700
* process.parent.name: services.exe
* process.command_line: C:\Windows\system32\svchost.exe -k wsappx -p
* process.working_directory: C:\Windows\system32\
* event.action: Process Create (rule: ProcessCreate)

  **STEP 1: SHOW ALL THE ACTIVITY IN THE TERGETED HOST. I RAN:** <br>
index=main win-3459 <br>
| table _time host.name process.name process.parent.name process.command_line process.working_directory
<img width="960" height="343" alt="image" src="https://github.com/user-attachments/assets/263557aa-5f4e-49d2-ac30-1192f435a468" />

The above shows: <br>
**(1)** At timestamp 2026-06-18 07:17:00.772. HOST.NAME=3459. A PROCESS.NAME=TSTheme.exe was started. Spawned by null/unknown PROCESS.PARENT.NAME. PROCESS.COMMAND_LINE=C:\Windows\system32\TSTheme.exe -Embedding. PRCESS.WORKING_DIRECTORY=C:\Windows\system32\

* This is a nornmal TSTheme for windows themes, eventhough it was Spawned by unknown process.parent. <br>
* The command_line was normal because it indicated that the process.name=tstheme.exe was done in windows/system32/ <br>
* The -Embedding indicated that TSTheme is working underground in a normal file path.

  This is a normal windows activity likely doing some underground theme updates.


 **(2)** * At timestamp 07:19:17.772. same host.name. A process.name=TrustedInstaller.exe was started. Spawned by PROCESS.PARENT.NAME=services.exe. <br>
 Normal way to sprawn TrustedInstaller.exe
 
* The command_line was normal because it indicated normal windows service starting/spawned TrustedInstaller.exe. <BR>
* File path is normal windows path.

  This is sa normal windows activity. likely windows/system doing update on installation.

 **(3)** * At 2026-06-18 07:40:32.772. Same host.name. A process.name=svchost.exe was started. Spawned by PROCESS.PARENT.NAME=service.exe. <br>
 Normal way to spawn svchost.exe.

 * The command_line was normal because it indicated normal windows service. <br>
 * process.working_directory is in the rightful path.

   This is a normal service process.name sprawned by windows service. Likely windows updating it sercices/programs

**(4)** * At timstamp 2026-06-18 07:44:26.772. Same host.name. A PROCESS.NAME=IEXPLORE.EXE was started. Spawned by null/unknown PARENT.NAME. <BR>
Suspicious because the process.parent was not revielled.

 * The command_line was also null/unknown. <br>
 Also suspicious because the command_line was not revielled.

* Process.working_directory: null/unknown. <br>
  Also suspicious because the path was not reveilled.

  **TO INVESTIGATE THE PARTICULAR SUSPICIOUS EVENT FUTHER. I RAN**<BR>
 index=main win-3459 IEXPLORE.EXE
<img width="772" height="258" alt="image" src="https://github.com/user-attachments/assets/5ea3dd75-dac0-4c9d-a9c4-767c8f3e9432" />
The event screenshot above clearly look suspicious because the file.path indicated that: <br>
*forceupdate.ps1 powershell script was created, <br>
* injected inside Users:michelle.smith downloads folder.

  This could be likely an indication of malware, c2, phishing.<br>

  **(5)** * At timestamp 7:49:12.772. Same HOST.NAME. A process.name: LogonUI.exe was started. Spawned by process.parent.name: winlogon.exe. <br>
  This is normal.

  * Command_line is normal because thats is the default way window generate the command_line for LogonUI. <BR>
  * Process.working_directory: Normal windows/system path.
 
    **(6)** * At 7:50:26.772 AM. Same host.name. A process.name: sethc.exe was started. Spawned by process.parent.name: AtBroker.exe <br>
    This is a normal way window spawned sethc.exe.

    * Command_line: Is also normal <br>
    * Process.working_directory: right path for windows/system
   
      **FINAL SUMMARY**<BR>
      The alert investigated above indicates that: <br>
    TSTheme.exe for windows theme, <br>
    TrustedInstaller.exe for window installation, <br>
    svchost.exe for window services, <br>
    LogonUI.exe for login, <br>
    sethc.exe for keyboard key/shortcuts.

   * This are all normal beacuse they are all Spawned/lauched by a normal window process.parents. The command_line are also normal. The working_directory are also at windows normal path. <br>
 Only IEXPLORE.EXE is suspicious because when investigated, it shows a suspicious powershell script inside a downloads folder.<BR>
  That is suspicious becasue IEXPLORE.EXE doesnt create powershell script.<BR>
  It could be likely a malware injected inside user downlaods, or either I.T doings or for training purposes.

**EVERITY LEVEL:** <BR>
Low

**RECOMMENDATION:** <BR>
Proper and further investigation need to be carried out to verify wether the file created is harmful, malware, treat, nI.T work, or training.

 


