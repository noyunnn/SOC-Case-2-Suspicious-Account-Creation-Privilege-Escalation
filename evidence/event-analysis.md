# Event Analysis — SOC Case 02
# Анализ событий Windows — SOC Кейс 02

## 1. Overview | Общая информация

**EN:**

This document provides a detailed analysis of Windows Security Events and process activity identified during the investigation of suspicious account creation and privilege escalation on workstation `WS-023`.

The analysis focuses on authentication events, account management, group membership changes, privilege assignment, process execution, permission modifications, persistence mechanisms, and file access.

**RU:**

В данном документе представлен подробный анализ событий безопасности Windows и активности процессов, выявленных в ходе расследования подозрительного создания учётной записи и повышения привилегий на рабочей станции `WS-023`.

Анализ охватывает события аутентификации, управление учётными записями, изменение членства в группах, назначение привилегий, запуск процессов, изменение разрешений, механизмы закрепления и доступ к файлам.

---

## 2. Authentication Events | События аутентификации

### Event ID 4624 — An Account Was Successfully Logged On

**Time:** 14:31:04  
**Account:** `a.petrov`  
**Logon Type:** 2  
**Logon ID:** `0x7A21`

**EN:**

A successful interactive logon was recorded for the account `a.petrov` on workstation `WS-023`.

Logon Type 2 indicates an interactive logon, typically performed locally at the computer.

**RU:**

Зафиксирован успешный интерактивный вход пользователя `a.petrov` на рабочую станцию `WS-023`.

Тип входа 2 (Logon Type 2) указывает на интерактивную авторизацию, обычно выполняемую непосредственно за компьютером.

**SOC Analysis:**

This event establishes the initial user session associated with the subsequent account management activity.

Данное событие фиксирует первоначальную пользовательскую сессию, с которой связаны последующие действия по управлению учётными записями.

---

### Event ID 4624 — Successful Logon by the New Account

**Time:** 14:41:11  
**Account:** `backup_sync`  
**Logon Type:** 2  
**Logon ID:** `0x7B10`

**EN:**

A successful interactive logon was recorded for the newly created account `backup_sync`.

**RU:**

Зафиксирован успешный интерактивный вход новой учётной записи `backup_sync`.

**SOC Analysis:**

The event confirms that the newly created account was used to establish a user session on the workstation.

Событие подтверждает, что созданная учётная запись использовалась для установления пользовательской сессии на рабочей станции.

---

## 3. Account Management Events | События управления учётными записями

### Event ID 4720 — A User Account Was Created

**Time:** 14:35:12  
**Subject Account:** `a.petrov`  
**Target Account:** `backup_sync`  
**Target SID:** `S-1-5-21-…-1014`  
**Logon ID:** `0x7A21`

**EN:**

A new local user account named `backup_sync` was created.

The Subject field identifies `a.petrov` as the account under whose security context the action was recorded.

**RU:**

Была создана новая локальная учётная запись с именем `backup_sync`.

Поле Subject указывает на `a.petrov` как на учётную запись, в контексте безопасности которой было зарегистрировано данное действие.

**SOC Analysis:**

The creation of an additional account by a user belonging to the Accounting department requires verification of authorization and business justification.

Создание дополнительной учётной записи пользователем из отдела бухгалтерии требует проверки наличия разрешения и деловой необходимости.

---

### Event ID 4732 — A Member Was Added to a Security-Enabled Local Group

**Time:** 14:36:08  
**Subject Account:** `a.petrov`  
**Target Account:** `backup_sync`  
**Target Group:** Local Administrators  
**Logon ID:** `0x7A21`

**EN:**

The newly created account `backup_sync` was added to the local Administrators group.

Membership in this group provides extensive administrative permissions on the workstation.

**RU:**

Новая учётная запись `backup_sync` была добавлена в локальную группу «Администраторы».

Членство в данной группе предоставляет широкие административные полномочия на рабочей станции.

**SOC Analysis:**

This is a significant privilege change. The legitimacy of the group membership modification must be verified.

Это существенное изменение уровня доступа. Необходимо проверить, было ли добавление учётной записи в группу администраторов санкционировано.

---

## 4. Special Privileges | Специальные привилегии

### Event ID 4672 — Special Privileges Assigned to New Logon

**Time:** 14:36:45  
**Account:** `backup_sync`  
**Logon ID:** `0x7B10`

**Privileges identified:**

- `SeDebugPrivilege`
- `SeBackupPrivilege`
- `SeRestorePrivilege`

**EN:**

The event records the assignment of special privileges to the logon session associated with `backup_sync`.

- **SeDebugPrivilege** — allows debugging and inspection of processes, subject to Windows security controls.
- **SeBackupPrivilege** — allows bypassing certain file and directory permissions for backup operations.
- **SeRestorePrivilege** — allows bypassing certain permissions when restoring files and directories.

**RU:**

Событие фиксирует назначение специальных привилегий сессии входа, связанной с учётной записью `backup_sync`.

- **SeDebugPrivilege** — предоставляет возможность отладки и проверки процессов с учётом механизмов безопасности Windows.
- **SeBackupPrivilege** — позволяет обходить определённые ограничения доступа к файлам и каталогам при выполнении операций резервного копирования.
- **SeRestorePrivilege** — позволяет обходить определённые ограничения доступа при восстановлении файлов и каталогов.

**SOC Analysis:**

These privileges can provide extensive access to system resources. Their assignment to a newly created account requires further investigation.

Назначенные привилегии могут предоставлять расширенный доступ к системным ресурсам. Их наличие у недавно созданной учётной записи требует дополнительного расследования.

**Important Note:**

Event ID 4672 does not independently prove that privilege escalation occurred at the exact time of the event. It records special privileges associated with a logon session.

Event ID 4672 сам по себе не доказывает, что повышение привилегий произошло непосредственно в момент регистрации события. Он фиксирует специальные привилегии, связанные с сессией входа.

---

## 5. Process Execution | Анализ запуска процессов

### Event ID 4688 — A New Process Has Been Created

**Time:** 14:34:58  
**Process:** `net.exe`  
**Parent Process:** `cmd.exe`  
**Parent PID:** `0x10A4`  
**Process PID:** `0x1700`  
**User:** `WS-023\a.petrov`

**Command Line:**

```cmd
net user backup_sync P@ssw0rd! /add
```

**EN:**

The `net.exe` process was launched from `cmd.exe` to create a new local user account named `backup_sync`.

**RU:**

Процесс `net.exe` был запущен из `cmd.exe` для создания новой локальной учётной записи `backup_sync`.

**SOC Analysis:**

The command line directly demonstrates the use of the Windows `net user` command to create an account.

Командная строка непосредственно демонстрирует использование команды Windows `net user` для создания учётной записи.

---

### Event ID 4688 — Addition to the Administrators Group

**Time:** 14:35:03  
**Process:** `net.exe`  
**Parent Process:** `cmd.exe`  
**Parent PID:** `0x10A4`  
**Process PID:** `0x1724`  
**User:** `WS-023\a.petrov`

**Command Line:**

```cmd
net localgroup Administrators backup_sync /add
```

**EN:**

The command was used to add `backup_sync` to the local Administrators group.

**RU:**

Команда использовалась для добавления учётной записи `backup_sync` в локальную группу администраторов.

**SOC Analysis:**

The process evidence supports the account and group management events recorded under Event IDs 4720 and 4732.

Данные о процессе подтверждают связь с событиями управления учётными записями и группами, зарегистрированными под Event ID 4720 и 4732.

---

### Event ID 4688 — PowerShell Execution

**Time:** 14:38:17  
**Process:** `powershell.exe`  
**Process PID:** `0x1840`  
**Parent Process:** `cmd.exe`  
**Parent PID:** `0x10A4`  
**User:** `WS-023\a.petrov`

**Command Line:**

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass
```

**EN:**

PowerShell was launched with the following parameters:

- `-NoProfile` — starts PowerShell without loading the user's profile.
- `-ExecutionPolicy Bypass` — bypasses the configured PowerShell execution policy restrictions for the process.

**RU:**

PowerShell был запущен со следующими параметрами:

- `-NoProfile` — запускает PowerShell без загрузки пользовательского профиля.
- `-ExecutionPolicy Bypass` — обходит ограничения настроенной политики выполнения PowerShell для данного процесса.

**SOC Analysis:**

The use of `ExecutionPolicy Bypass` is worth investigating, particularly in combination with account creation and privilege changes.

Использование `ExecutionPolicy Bypass` требует проверки, особенно в сочетании с созданием учётной записи и изменением привилегий.

---

## 6. Permission Modification | Изменение разрешений

### Event ID 4670 — Permissions on an Object Were Changed

**Time:** 14:40:03  
**Subject Account:** `a.petrov`  
**Object:** `C:\ProgramData\Company\Reports`  
**Target Account:** `backup_sync`

**Permission Details:**

| **Principal** | **Permission** |
|---|---|
| SYSTEM | Full Control |
| Administrators | Full Control |
| Users | Read & Execute |
| `backup_sync` | Modify (Allow) |

**Additional Information:**

- Access Control Type: Allow
- Inheritance: Disabled for the new ACE

**EN:**

The permissions of the `Reports` directory were modified. An additional Allow ACE granting `Modify` permissions was assigned to `backup_sync`.

The Modify permission allows reading, creating, changing, and deleting files and folders within the scope of the applicable permissions.

**RU:**

Разрешения каталога `Reports` были изменены. Для учётной записи `backup_sync` была добавлена дополнительная разрешающая запись ACE с правом `Modify`.

Право Modify позволяет читать, создавать, изменять и удалять файлы и каталоги в пределах действия соответствующих разрешений.

**SOC Analysis:**

Granting Modify permissions to a newly created administrative account over a business-related directory is suspicious and requires authorization verification.

Предоставление права Modify недавно созданной учётной записи с административными полномочиями на рабочий каталог является подозрительным и требует проверки обоснованности изменений.

---

## 7. Persistence Events | События закрепления в системе

### Event ID 4698 — A Scheduled Task Was Created

**Time:** 14:42:03  
**Task Name:** `\Microsoft\Windows\BackupSync`  
**Author:** `WS-023\backup_sync`  
**Action:** `C:\ProgramData\Company\backup\sync.exe`  
**Trigger:** At system startup  
**Run As:** SYSTEM

**EN:**

A scheduled task named `BackupSync` was created.

The task is configured to execute `sync.exe` at system startup under the SYSTEM account.

**RU:**

Была создана задача планировщика заданий с именем `BackupSync`.

Задача настроена на запуск файла `sync.exe` при старте системы от имени учётной записи SYSTEM.

**SOC Analysis:**

A scheduled task configured to execute an unfamiliar file with SYSTEM privileges can represent a persistence mechanism.

Задача планировщика, настроенная на запуск неизвестного файла с привилегиями SYSTEM, может представлять собой механизм закрепления в системе.

---

### Event ID 7045 — A Service Was Installed

**Time:** 14:42:09  
**Service Name:** `BackupSyncService`  
**Image Path:** `C:\ProgramData\Company\backup\sync.exe`  
**Start Type:** Automatic  
**Service Account:** LocalSystem

**EN:**

A new Windows service named `BackupSyncService` was installed.

The service is configured for automatic startup and runs under the LocalSystem account.

**RU:**

Была установлена новая служба Windows с именем `BackupSyncService`.

Служба настроена на автоматический запуск и работает от имени учётной записи LocalSystem.

**SOC Analysis:**

The installation of a new automatically starting service associated with the same executable used by the scheduled task represents an additional persistence indicator.

Установка новой автоматически запускаемой службы, связанной с тем же исполняемым файлом, который используется в задаче планировщика, является дополнительным признаком закрепления в системе.

---

### Registry Run Modification — Process Evidence

**Time:** 14:42:14  
**Process:** `reg.exe`  
**User:** `WS-023\a.petrov`

**Command Line:**

```cmd
reg add HKLM\Software\Microsoft\Windows\CurrentVersion\Run /v BackupSync /t REG_SZ /d "C:\ProgramData\Company\backup\sync.exe" /f
```

**EN:**

The `reg.exe` command was used to create a Registry Run entry named `BackupSync`.

The entry references the executable `sync.exe` and is configured to launch when a user logs on.

**RU:**

Команда `reg.exe` использовалась для создания записи автозапуска `BackupSync` в разделе Registry Run.

Запись содержит путь к исполняемому файлу `sync.exe` и настроена на его запуск при входе пользователя в систему.

**SOC Analysis:**

The Registry Run entry represents a third persistence mechanism associated with the same executable.

Запись Registry Run представляет собой третий механизм закрепления, связанный с тем же исполняемым файлом.

**Important Note:**

The process command line provides evidence of the registry modification command. It is not a separate Windows Event ID confirming the registry change.

Командная строка процесса подтверждает выполнение команды изменения реестра. Она не является отдельным Event ID, подтверждающим изменение реестра.

---

## 8. File Access Events | События доступа к файлам

### Event ID 4663 — An Attempt Was Made to Access an Object

**Account:** `backup_sync`  
**Access Type:** `ReadData`  
**Access Mask:** `0x1`  
**Result:** Audit Success

| **Time** | **Accessed File** |
|---|---|
| 14:43:18 | `Reports\January.xlsx` |
| 14:43:25 | `Reports\February.xlsx` |
| 14:43:31 | `Reports\March.xlsx` |

**EN:**

The account `backup_sync` accessed three Excel files located in the `Reports` directory.

The recorded access right was `ReadData`.

**RU:**

Учётная запись `backup_sync` обращалась к трём Excel-файлам, расположенным в каталоге `Reports`.

Зафиксированное право доступа — `ReadData` (чтение данных).

**SOC Analysis:**

The events confirm that the account used its access rights to interact with the specified files.

However, Event ID 4663 does not independently prove that the files were copied, transferred, or exfiltrated.

События подтверждают использование учётной записью прав доступа к указанным файлам.

Однако Event ID 4663 сам по себе не доказывает, что файлы были скопированы, переданы или выведены за пределы организации.

---

## 9. Event Analysis Summary | Сводка анализа событий

| **Event ID / Evidence** | **Meaning / Значение** | **Assessment / Оценка** |
|---|---|---|
| 4624 | Successful logon / Успешный вход | Initial and new account sessions |
| 4720 | Account created / Создание учётной записи | Suspicious account creation |
| 4732 | Local group membership changed / Изменение членства в локальной группе | Administrative access granted |
| 4672 | Special privileges assigned / Назначение специальных привилегий | Elevated capabilities in logon session |
| 4688 | Process creation / Создание процесса | Account and persistence-related commands |
| 4670 | Permissions changed / Изменение разрешений | Additional Modify permission |
| 4698 | Scheduled task created / Создание задачи | Persistence indicator |
| 7045 | Service installed / Установка службы | Automatic service startup |
| 4663 | Object access / Доступ к объекту | Read access to three Excel files |
| Network logs | Outbound connections / Исходящие соединения | External communication requiring investigation |

---

## 10. Investigation Limitations | Ограничения расследования

**EN:**

The available evidence does not establish:

- Whether the account creation was authorized.
- Whether `sync.exe` is malicious.
- Whether the scheduled task or service successfully executed the file.
- Whether the accessed Excel files were copied.
- Whether data was transmitted to the external IP address.

Additional evidence is required before making definitive conclusions.

**RU:**

Имеющиеся доказательства не позволяют однозначно установить:

- Было ли создание учётной записи санкционировано.
- Является ли файл `sync.exe` вредоносным.
- Выполнялись ли задача планировщика и служба фактически.
- Были ли скопированы открытые Excel-файлы.
- Передавались ли данные на внешний IP-адрес.

Для окончательных выводов требуется дополнительная информация.

---

## 11. Conclusion | Заключение

**EN:**

The analyzed events demonstrate a sequence of suspicious account management operations, administrative group membership changes, special privilege assignment, permission modifications, persistence configuration, file access, and outbound network activity.

The combination of these indicators supports a **HIGH risk assessment** and justifies escalation to SOC Level 2.

**RU:**

Проанализированные события демонстрируют последовательность подозрительных действий по управлению учётными записями, изменению членства в административных группах, назначению специальных привилегий, изменению разрешений, настройке механизмов закрепления, доступу к файлам и сетевой активности.

Совокупность данных признаков обосновывает **ВЫСОКИЙ уровень риска** и необходимость передачи инцидента специалистам SOC Level 2.

---

**Disclaimer:** This document is based on a simulated educational investigation. All data is fictional or sanitized.

**Примечание:** Данный документ составлен на основе учебной симуляции. Все данные являются вымышленными или обезличенными.
