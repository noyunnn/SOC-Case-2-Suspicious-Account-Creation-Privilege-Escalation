# SOC Incident Report — Suspicious Account Creation & Privilege Escalation

# Отчёт SOC — Подозрительное создание учётной записи и повышение привилегий

## 1. Incident Information / Информация об инциденте

| Field | Details |
|---|---|
| Incident ID | SOC-2026-031 |
| Incident Date | December 5, 2026 |
| Host | WS-023 |
| Department | Accounting |
| Primary Account | a.petrov |
| Suspicious Account | backup_sync |
| Severity | HIGH |
| Investigation Status | Completed — Escalation to SOC L2 Recommended |

## 2. Executive Summary / Краткое описание

### English

The investigation identified a sequence of suspicious activities on workstation WS-023.

The activity included the creation of a new local account named `backup_sync`, addition of this account to the local Administrators group, assignment of special privileges, modification of file permissions, and creation of multiple persistence mechanisms.

The suspicious account subsequently accessed three business-related Excel files. Shortly afterward, the executable `sync.exe` established outbound connections to an external IP address over TCP port 443.

The combination of account manipulation, privilege escalation indicators, persistence mechanisms, access to business files, and outbound network activity indicates a potentially serious security incident.

No direct evidence of successful data exfiltration or confirmed malware execution has been established.

### Русский

В ходе расследования на рабочей станции WS-023 была выявлена последовательность подозрительных действий.

Активность включала создание новой локальной учётной записи `backup_sync`, добавление её в локальную группу Administrators, назначение специальных привилегий, изменение разрешений доступа к файлам и создание нескольких механизмов закрепления в системе.

Впоследствии подозрительная учётная запись получила доступ к трём рабочим файлам Excel. Вскоре после этого исполняемый файл `sync.exe` установил исходящие соединения с внешним IP-адресом по TCP-порту 443.

Совокупность действий с учётными записями, признаков повышения привилегий, механизмов закрепления, доступа к рабочим файлам и сетевой активности указывает на потенциально серьёзный инцидент информационной безопасности.

Прямых доказательств успешной эксфильтрации данных или подтверждённого выполнения вредоносного кода не установлено.

## 3. Investigation Scope / Область расследования

The investigation covered the following areas:

- Windows Security Event Logs.
- Account creation and group membership changes.
- Process creation and command-line activity.
- User privileges and file permission modifications.
- Scheduled tasks, Windows services, and Registry Run entries.
- File metadata and digital signature status.
- File access events.
- Outbound network connections.

Расследование охватывало следующие направления:

- Журналы безопасности Windows.
- Создание учётных записей и изменение членства в группах.
- Запуск процессов и анализ командной строки.
- Пользовательские привилегии и изменение разрешений доступа к файлам.
- Запланированные задачи, службы Windows и записи Registry Run.
- Метаданные файлов и статус цифровой подписи.
- События доступа к файлам.
- Исходящие сетевые соединения.

## 4. Key Findings / Основные результаты

| Evidence | Finding | Assessment |
|---|---|---|
| Event ID 4720 | Account `backup_sync` created | Suspicious |
| Event ID 4732 | `backup_sync` added to local Administrators | High Risk |
| Event ID 4672 | Special privileges assigned to the account's logon session | High Risk |
| Event ID 4670 | Permissions modified on Company Reports directory | Suspicious |
| Event ID 4698 | Scheduled task configured to run as SYSTEM | High Risk |
| Event ID 7045 | Automatic service created under LocalSystem | High Risk |
| Event ID 4688 | Registry Run modification command executed through reg.exe | Suspicious |
| Event ID 4663 | Three Excel files accessed by `backup_sync` | Requires Further Investigation |
| Network Logs | Two outbound connections to 185.XX.XX.24 over TCP 443 | Requires Further Investigation |

## 5. Technical Analysis / Технический анализ

### 5.1 Account Creation and Privilege Escalation

The account `backup_sync` was created through a command executed by `net.exe`.

The account was subsequently added to the local Administrators group.

Event ID 4672 recorded special privileges in the account's logon session, including:

- SeDebugPrivilege
- SeBackupPrivilege
- SeRestorePrivilege

These privileges can provide extensive access to system resources.

**Assessment:** The creation of an additional administrative account and assignment of powerful privileges represent a significant security concern.

### 5.2 Process Analysis

The investigation identified the execution of:

- `net.exe`
- `powershell.exe`
- `reg.exe`

PowerShell was launched with the following parameters:

- `-NoProfile`
- `-ExecutionPolicy Bypass`

These parameters may be used in legitimate administrative scripts, but in this context they require additional investigation.

### 5.3 Persistence Mechanisms

Three persistence mechanisms were identified:

1. Scheduled Task:
   - Name: `\Microsoft\Windows\BackupSync`
   - Trigger: System startup
   - Action: `sync.exe`
   - Run As: SYSTEM

2. Windows Service:
   - Name: `BackupSyncService`
   - Start Type: Automatic
   - Executable: `sync.exe`
   - Account: LocalSystem

3. Registry Run:
   - Value Name: `BackupSync`
   - Executable: `sync.exe`
   - Location: HKLM Run

The presence of multiple persistence mechanisms increases the risk of continued unauthorized execution.

### 5.4 File Analysis

The executable was identified at:

`C:\ProgramData\Company\backup\sync.exe`

Observed properties:

- Size: 286 KB
- Digital Signature: Unsigned
- SHA-256: `8f2a...91c4` (truncated)
- Owner: Administrators

The absence of a digital signature does not independently establish that the file is malicious.

The complete file hash and further static and dynamic analysis are required.

### 5.5 File Access and Network Activity

Event ID 4663 recorded ReadData access by `backup_sync` to:

- `Reports\January.xlsx`
- `Reports\February.xlsx`
- `Reports\March.xlsx`

Two outbound connections from `sync.exe` to `185.XX.XX.24` over TCP port 443 were also observed.

The temporal proximity between file access and network connections is noteworthy.

However, the available evidence does not establish that the files were copied or transmitted externally.

TCP port 443 alone does not confirm the use of HTTPS or prove malicious communication.

## 6. Risk Assessment / Оценка риска

**Severity: HIGH**

The incident is classified as HIGH due to the combination of:

- Unauthorized or unexplained account creation.
- Addition of the account to the local Administrators group.
- Assignment of special privileges.
- Modification of file access permissions.
- Multiple persistence mechanisms.
- Access to business-related files.
- Outbound network connections to an external IP address.

The combined indicators suggest possible unauthorized control of the workstation and potential exposure of business information.

## 7. Evidence Limitations / Ограничения доказательной базы

The following limitations must be considered:

- The complete SHA-256 hash of `sync.exe` is unavailable.
- The reputation and ownership of the external IP address have not been verified.
- DNS, TLS, proxy, and firewall details are unavailable.
- Network traffic volume and transferred data are unknown.
- Event ID 4663 confirms access rights used but does not prove file exfiltration.
- Task and service configuration events do not independently confirm successful execution.
- The available evidence does not establish who physically operated the account `a.petrov`.
- The timestamp ordering between Event ID 4672 and the corresponding Event ID 4624 requires validation against original logs.

## 8. Escalation Decision / Решение об эскалации

**Escalation to SOC L2 is recommended.**

The incident requires further investigation beyond the scope of initial SOC L1 triage.

SOC L2 should validate the persistence mechanisms, investigate the executable, analyze outbound traffic, verify the external IP address, and determine whether sensitive information was exposed.

## 9. Conclusion / Заключение

### English

The investigation identified a coordinated sequence of suspicious activities involving account creation, administrative privilege assignment, file permission modification, persistence configuration, business file access, and outbound network communication.

The combined evidence supports classifying the incident as HIGH severity and recommending escalation to SOC L2.

Although the available evidence does not conclusively prove malware execution or data exfiltration, the observed activity requires immediate attention and further forensic investigation.

### Русский

В ходе расследования была выявлена последовательность взаимосвязанных подозрительных действий: создание учётной записи, назначение административных привилегий, изменение разрешений доступа к файлам, настройка механизмов закрепления, обращение к рабочим файлам и исходящие сетевые соединения.

Совокупность доказательств позволяет классифицировать инцидент как HIGH и рекомендовать его передачу на уровень SOC L2.

Несмотря на отсутствие окончательных доказательств выполнения вредоносного кода или эксфильтрации данных, выявленная активность требует оперативного внимания и дальнейшего расследования.

---

**Disclaimer:** This is a simulated SOC investigation based on fictional evidence created for educational and portfolio purposes.
