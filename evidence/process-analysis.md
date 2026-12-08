# Process Analysis — SOC Case 02
# Анализ процессов — SOC Кейс 02

---

## 1. Overview | Общая информация

**EN:**

This document provides an analysis of process execution identified during the investigation on workstation `WS-023`.

The investigation focuses on process relationships, parent and child processes, command-line arguments, account management commands, PowerShell execution, and registry modification activity.

**RU:**

В данном документе представлен анализ запуска процессов, выявленных в ходе расследования на рабочей станции `WS-023`.

Расследование охватывает взаимосвязи процессов, родительские и дочерние процессы, аргументы командной строки, команды управления учётными записями, запуск PowerShell и изменение реестра Windows.

---

## 2. Process Execution Overview | Обзор запущенных процессов

The following processes were identified during the investigation.

В ходе расследования были обнаружены следующие процессы:

| **Process** | **PID** | **Parent Process** | **User** | **Purpose / Назначение** |
|---|---|---|---|---|
| `cmd.exe` | `0x10A4` | Not provided | `a.petrov` | Command interpreter / Командная оболочка |
| `net.exe` | `0x1700` | `cmd.exe` | `a.petrov` | Local account creation / Создание локальной учётной записи |
| `net.exe` | `0x1724` | `cmd.exe` | `a.petrov` | Administrators group modification / Изменение состава группы администраторов |
| `powershell.exe` | `0x1840` | `cmd.exe` | `a.petrov` | PowerShell execution / Запуск PowerShell |
| `reg.exe` | Not provided | Not provided | `a.petrov` | Registry modification / Изменение реестра |

---

## 3. Process Tree | Дерево процессов

**EN:**

The process information shows that `cmd.exe` (PID `0x10A4`) launched two separate `net.exe` processes and one `powershell.exe` process.

**RU:**

Сведения о процессах показывают, что `cmd.exe` (PID `0x10A4`) запустил два отдельных процесса `net.exe` и один процесс `powershell.exe`.

**Process Structure:**

```text
cmd.exe (PID 0x10A4)
|
|-- net.exe (PID 0x1700)
|   `-- Create local account: backup_sync
|
|-- net.exe (PID 0x1724)
|   `-- Add backup_sync to Administrators
|
`-- powershell.exe (PID 0x1840)
    `-- ExecutionPolicy Bypass
```

**SOC Analysis:**

The process tree demonstrates that the account creation command, group membership modification command, and PowerShell process were launched by the same parent process.

The available evidence does not establish that one `net.exe` process launched another or that `net.exe` launched PowerShell.

**Анализ SOC:**

Дерево процессов показывает, что команда создания учётной записи, команда изменения членства в группе и процесс PowerShell были запущены одним родительским процессом.

Имеющиеся доказательства не подтверждают, что один процесс `net.exe` запускал другой или что `net.exe` запускал PowerShell.

---

## 4. Account Creation Process | Процесс создания учётной записи

### Process: `net.exe`

**Time:** 14:34:58  
**PID:** `0x1700`  
**Parent Process:** `cmd.exe`  
**Parent PID:** `0x10A4`  
**User:** `WS-023\a.petrov`

**Command Line:**

```cmd
net user backup_sync [REDACTED] /add
```

**EN:**

The Windows `net user` command was executed to create a new local account named `backup_sync`.

The `/add` parameter instructs Windows to create the specified user account.

**RU:**

Была выполнена команда Windows `net user` для создания новой локальной учётной записи `backup_sync`.

Параметр `/add` указывает системе создать указанную учётную запись.

**SOC Analysis:**

The process execution is consistent with Event ID `4720`, which confirms the creation of the new account.

The command was executed under the security context of `a.petrov`.

**Анализ SOC:**

Запуск процесса соответствует событию Event ID `4720`, подтверждающему создание новой учётной записи.

Команда была выполнена в контексте безопасности пользователя `a.petrov`.

---

## 5. Administrative Group Modification | Изменение состава группы администраторов

### Process: `net.exe`

**Time:** 14:35:03  
**PID:** `0x1724`  
**Parent Process:** `cmd.exe`  
**Parent PID:** `0x10A4`  
**User:** `WS-023\a.petrov`

**Command Line:**

```cmd
net localgroup Administrators backup_sync /add
```

**EN:**

The command was executed to add the newly created account `backup_sync` to the local Administrators group.

The `/add` parameter adds the specified account to the selected local group.

**RU:**

Команда была выполнена для добавления созданной учётной записи `backup_sync` в локальную группу «Администраторы».

Параметр `/add` добавляет указанную учётную запись в выбранную локальную группу.

**SOC Analysis:**

The process execution is consistent with Event ID `4732`.

Adding a newly created account to the Administrators group significantly increases its access privileges and requires authorization verification.

**Анализ SOC:**

Запуск процесса соответствует событию Event ID `4732`.

Добавление недавно созданной учётной записи в группу администраторов существенно расширяет её полномочия и требует проверки обоснованности данного действия.

---

## 6. PowerShell Execution | Запуск PowerShell

### Process: `powershell.exe`

**Time:** 14:38:17  
**PID:** `0x1840`  
**Parent Process:** `cmd.exe`  
**Parent PID:** `0x10A4`  
**User:** `WS-023\a.petrov`

**Command Line:**

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass
```

**Parameters Analysis | Анализ параметров**

| **Parameter** | **Meaning / Значение** |
|---|---|
| `-NoProfile` | Starts PowerShell without loading the user's profile / Запускает PowerShell без загрузки пользовательского профиля |
| `-ExecutionPolicy Bypass` | Bypasses configured PowerShell execution policy restrictions for the process / Обходит ограничения настроенной политики выполнения PowerShell для данного процесса |

**EN:**

PowerShell was launched with parameters that prevent profile loading and bypass the configured execution policy restrictions.

These parameters can be used in legitimate administrative operations, but they may also appear in suspicious activity.

**RU:**

PowerShell был запущен с параметрами, отключающими загрузку пользовательского профиля и обходящими ограничения настроенной политики выполнения.

Эти параметры могут использоваться при легитимном администрировании, но также могут встречаться в подозрительной активности.

**SOC Analysis:**

The use of `ExecutionPolicy Bypass` should be investigated in the context of the preceding account creation and administrative group modification.

The available evidence does not establish what commands were subsequently executed inside the PowerShell session.

**Анализ SOC:**

Использование `ExecutionPolicy Bypass` необходимо рассматривать в контексте предшествующего создания учётной записи и изменения состава административной группы.

Имеющиеся доказательства не позволяют установить, какие именно команды впоследствии выполнялись внутри сессии PowerShell.

---

## 7. Registry Modification Process | Процесс изменения реестра

### Process: `reg.exe`

**Time:** 14:42:14  
**User:** `WS-023\a.petrov`

**Command Line:**

```cmd
reg add HKLM\Software\Microsoft\Windows\CurrentVersion\Run /v BackupSync /t REG_SZ /d "C:\ProgramData\Company\backup\sync.exe" /f
```

**EN:**

The `reg.exe` utility was used to create a new value named `BackupSync` in the Windows Registry Run key.

The value references the executable:

`C:\ProgramData\Company\backup\sync.exe`

The Registry Run mechanism allows the specified program to start when a user logs on.

**RU:**

Утилита `reg.exe` использовалась для создания нового параметра `BackupSync` в разделе автозапуска Windows Registry Run.

В качестве значения указан путь к исполняемому файлу:

`C:\ProgramData\Company\backup\sync.exe`

Механизм Registry Run позволяет запускать указанный файл при входе пользователя в систему.

**SOC Analysis:**

The command represents an additional persistence configuration associated with `sync.exe`.

The available process evidence confirms execution of the registry modification command, but does not independently confirm subsequent execution of the referenced file.

**Анализ SOC:**

Команда представляет собой дополнительную настройку механизма закрепления, связанную с файлом `sync.exe`.

Имеющиеся данные подтверждают выполнение команды изменения реестра, но не доказывают последующий запуск указанного файла.

---

## 8. Process Relationships and Security Context | Взаимосвязи процессов и контекст безопасности

**EN:**

The identified process activity is associated with the account `a.petrov`.

The same parent process, `cmd.exe`, launched the commands responsible for creating the new account, modifying local group membership, and starting PowerShell.

The `reg.exe` command was also executed under the security context of `a.petrov`.

**RU:**

Обнаруженная активность процессов связана с учётной записью `a.petrov`.

Один и тот же родительский процесс `cmd.exe` запускал команды, отвечающие за создание новой учётной записи, изменение членства в локальной группе и запуск PowerShell.

Команда `reg.exe` также была выполнена в контексте безопасности `a.petrov`.

**Important Note | Важное замечание:**

The account recorded as the process user identifies the security context in which the process executed. It does not independently establish which physical person initiated the activity.

Учётная запись, указанная в данных процесса, определяет контекст безопасности, в котором он выполнялся. Она сама по себе не устанавливает, какое физическое лицо инициировало действие.

---

## 9. SOC Findings | Результаты анализа процессов

| **Finding / Обнаруженный признак** | **Security Significance / Значение для ИБ** |
|---|---|
| `net.exe` used to create `backup_sync` | Creation of an additional local account / Создание дополнительной локальной учётной записи |
| `net.exe` used to modify Administrators membership | Administrative privileges granted / Предоставление административных полномочий |
| PowerShell launched with `ExecutionPolicy Bypass` | Requires command-line and session investigation / Требует проверки командной строки и сессии |
| `reg.exe` modified Registry Run | Additional persistence configuration / Дополнительная настройка автозапуска |
| Multiple actions associated with `a.petrov` | Requires verification of account authorization / Требует проверки полномочий учётной записи |

---

## 10. Investigation Limitations | Ограничения расследования

**EN:**

The available process evidence does not establish:

- The complete command history inside the PowerShell session.
- The full parent process information for `reg.exe`.
- The exact process creation event for `sync.exe`.
- Whether `sync.exe` was successfully executed by the scheduled task or Windows service.
- Whether the activity was authorized by the organization.

Additional process telemetry, PowerShell logs, Sysmon events (if available), and endpoint security records may help clarify these questions.

**RU:**

Имеющиеся данные о процессах не позволяют установить:

- Полную историю команд внутри сессии PowerShell.
- Полную информацию о родительском процессе `reg.exe`.
- Точное событие создания процесса `sync.exe`.
- Был ли `sync.exe` фактически запущен задачей планировщика или службой Windows.
- Была ли активность санкционирована организацией.

Для уточнения этих вопросов могут потребоваться дополнительные данные телеметрии процессов, журналы PowerShell, события Sysmon (если он установлен) и записи средств защиты конечных устройств.

---

## 11. Conclusion | Заключение

**EN:**

The process analysis identified a sequence of account management commands, administrative group modification, PowerShell execution, and Registry Run modification.

The observed activity is consistent with the account creation, privilege assignment, and persistence indicators identified in other investigation stages.

The combination of these actions supports a **HIGH risk assessment** and requires escalation to SOC Level 2.

**RU:**

В ходе анализа процессов была выявлена последовательность команд управления учётными записями, изменения состава административной группы, запуска PowerShell и изменения записи Registry Run.

Обнаруженная активность согласуется с признаками создания учётной записи, назначения привилегий и закрепления в системе, выявленными на других этапах расследования.

Совокупность данных действий обосновывает **ВЫСОКИЙ уровень риска** и необходимость передачи инцидента специалистам SOC Level 2.

---

**Disclaimer:** This document is based on a simulated educational investigation. All data is fictional or sanitized.

**Примечание:** Данный документ составлен на основе учебной симуляции. Все данные являются вымышленными или обезличенными.
