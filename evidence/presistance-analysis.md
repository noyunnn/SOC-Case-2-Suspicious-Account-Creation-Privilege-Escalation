# Persistence Analysis — SOC Case 02
# Анализ механизмов закрепления в системе — SOC Кейс 02

---

## 1. Overview | Общая информация

**EN:**

This document examines persistence mechanisms identified during the investigation on workstation `WS-023`.

The investigation focuses on three Windows persistence mechanisms associated with the executable `sync.exe`:

- Scheduled Task
- Windows Service
- Registry Run

**RU:**

В данном документе рассматриваются механизмы закрепления в системе, обнаруженные в ходе расследования на рабочей станции `WS-023`.

Анализ охватывает три механизма автозапуска Windows, связанные с исполняемым файлом `sync.exe`:

- Scheduled Task — задача планировщика заданий
- Windows Service — служба Windows
- Registry Run — запись автозапуска в реестре

---

## 2. Executable File Information | Информация об исполняемом файле

The following executable was associated with all three persistence mechanisms.

Со всеми тремя механизмами закрепления был связан следующий исполняемый файл:

| **Parameter / Параметр** | **Value / Значение** |
|---|---|
| File Name / Имя файла | `sync.exe` |
| File Path / Путь | `C:\ProgramData\Company\backup\sync.exe` |
| Creation Time / Время создания | December 5, 2026 — 14:39:42 |
| Modification Time / Время изменения | December 5, 2026 — 14:39:42 |
| File Size / Размер | 286 KB |
| Digital Signature / Цифровая подпись | Not Signed / Отсутствует |
| SHA-256 | `8f2a...91c4` |
| Owner / Владелец | Administrators |

**EN:**

The executable was created shortly before the persistence mechanisms were configured.

The file does not have a digital signature. Its SHA-256 hash is available only in truncated form in the investigation data.

**RU:**

Исполняемый файл был создан незадолго до настройки механизмов закрепления в системе.

У файла отсутствует цифровая подпись. SHA-256-хеш представлен в материалах расследования только в сокращённом виде.

**SOC Analysis:**

The file's creation time, location, and association with multiple persistence mechanisms require further investigation.

The absence of a digital signature is a reason for additional verification, but it does not independently prove that the file is malicious.

**Анализ SOC:**

Время создания файла, его расположение и связь с несколькими механизмами закрепления требуют дополнительной проверки.

Отсутствие цифровой подписи является основанием для дальнейшего анализа, но само по себе не доказывает вредоносность файла.

---

## 3. Scheduled Task | Задача планировщика заданий

### Event ID 4698 — A Scheduled Task Was Created

**Event Time:** 14:42:03

| **Parameter / Параметр** | **Value / Значение** |
|---|---|
| Task Name / Имя задачи | `\Microsoft\Windows\BackupSync` |
| Author / Автор | `WS-023\backup_sync` |
| Action / Действие | `C:\ProgramData\Company\backup\sync.exe` |
| Trigger / Условие запуска | At system startup / При запуске системы |
| Run As / Контекст запуска | SYSTEM |

**EN:**

A scheduled task named `BackupSync` was created on workstation `WS-023`.

The task is configured to execute `sync.exe` when the operating system starts.

The task is configured to run under the SYSTEM account.

**RU:**

На рабочей станции `WS-023` была создана задача планировщика заданий с именем `BackupSync`.

Задача настроена на запуск файла `sync.exe` при старте операционной системы.

В качестве контекста выполнения указана учётная запись SYSTEM.

**SOC Analysis:**

Scheduled tasks can be used for legitimate administrative automation. However, an unfamiliar task that launches an executable from `C:\ProgramData` with SYSTEM privileges requires investigation.

The task is associated with the same executable referenced by the Windows service and Registry Run entry.

**Анализ SOC:**

Задачи планировщика могут использоваться для легитимной административной автоматизации. Однако неизвестная задача, запускающая исполняемый файл из `C:\ProgramData` с привилегиями SYSTEM, требует проверки.

Данная задача связана с тем же исполняемым файлом, который указан в настройках службы Windows и записи Registry Run.

---

## 4. Windows Service | Служба Windows

### Event ID 7045 — A Service Was Installed

**Event Time:** 14:42:09

| **Parameter / Параметр** | **Value / Значение** |
|---|---|
| Service Name / Имя службы | `BackupSyncService` |
| Image Path / Путь к файлу | `C:\ProgramData\Company\backup\sync.exe` |
| Start Type / Тип запуска | Automatic |
| Service Account / Учётная запись службы | LocalSystem |

**EN:**

A new Windows service named `BackupSyncService` was installed.

The service is configured with the Automatic startup type and runs under the `LocalSystem` account.

Automatic startup means that Windows is configured to start the service during system startup.

**RU:**

Была установлена новая служба Windows с именем `BackupSyncService`.

Для службы установлен тип запуска Automatic (автоматический), а в качестве учётной записи указана `LocalSystem`.

Автоматический тип запуска означает, что Windows настроена запускать службу при старте системы.

**SOC Analysis:**

The installation of an unfamiliar service with automatic startup and LocalSystem privileges is a significant persistence indicator.

The service references the same executable used by the scheduled task.

Event ID 7045 confirms service installation and configuration, but does not independently prove that the service successfully executed.

**Анализ SOC:**

Установка неизвестной службы с автоматическим запуском и привилегиями LocalSystem является значимым признаком возможного закрепления в системе.

Служба ссылается на тот же исполняемый файл, который используется в задаче планировщика.

Event ID 7045 подтверждает установку и настройку службы, но сам по себе не доказывает, что служба успешно выполнилась.

---

## 5. Registry Run | Автозапуск через реестр Windows

### Registry Modification — Process Evidence

**Event Time:** 14:42:14

**Process:** `reg.exe`

**User:** `WS-023\a.petrov`

**Registry Path:**

```text
HKLM\Software\Microsoft\Windows\CurrentVersion\Run
```

**Registry Value:**

```text
Name: BackupSync
Type: REG_SZ
Data: C:\ProgramData\Company\backup\sync.exe
```

**Command Line:**

```cmd
reg add HKLM\Software\Microsoft\Windows\CurrentVersion\Run /v BackupSync /t REG_SZ /d "C:\ProgramData\Company\backup\sync.exe" /f
```

**EN:**

The `reg.exe` utility was used to create a new value named `BackupSync` in the Windows Registry Run key.

The value references the executable `sync.exe`.

The HKLM Run mechanism is configured to launch the specified program when a user logs on.

**RU:**

Утилита `reg.exe` использовалась для создания нового параметра `BackupSync` в разделе автозапуска Windows Registry Run.

В качестве значения указан путь к исполняемому файлу `sync.exe`.

Механизм HKLM Run настроен на запуск указанной программы при входе пользователя в систему.

**SOC Analysis:**

The Registry Run entry represents an additional persistence configuration associated with `sync.exe`.

The process command line confirms execution of the registry modification command. It does not independently confirm that the executable was subsequently launched.

**Анализ SOC:**

Запись Registry Run представляет собой дополнительную настройку механизма закрепления, связанную с файлом `sync.exe`.

Командная строка процесса подтверждает выполнение команды изменения реестра, но не доказывает, что исполняемый файл впоследствии был запущен.

---

## 6. Persistence Mechanisms Comparison | Сравнение механизмов закрепления

| **Mechanism / Механизм** | **Configuration / Настройка** | **Execution Context / Контекст запуска** |
|---|---|---|
| Scheduled Task | At system startup / При старте системы | SYSTEM |
| Windows Service | Automatic startup / Автоматический запуск | LocalSystem |
| Registry Run | At user logon / При входе пользователя | User logon context / Контекст входа пользователя |

**EN:**

All three mechanisms reference the same executable:

`C:\ProgramData\Company\backup\sync.exe`

This indicates that multiple independent Windows autostart mechanisms were configured for the same file.

**RU:**

Все три механизма ссылаются на один и тот же исполняемый файл:

`C:\ProgramData\Company\backup\sync.exe`

Это указывает на настройку нескольких независимых механизмов автозапуска Windows для одного файла.

---

## 7. Persistence Timeline | Хронология настройки закрепления

| **Time** | **Event** | **Description / Описание** |
|---|---|---|
| 14:39:42 | File created | Creation of `sync.exe` / Создание файла `sync.exe` |
| 14:42:03 | Event ID 4698 | Scheduled task created / Создание задачи планировщика |
| 14:42:09 | Event ID 7045 | Windows service installed / Установка службы Windows |
| 14:42:14 | Process evidence | Registry Run entry configured / Настройка записи автозапуска в реестре |

**EN:**

The timeline shows that the executable was created before the three persistence mechanisms were configured.

The mechanisms were configured within a short time interval and all reference the same file.

**RU:**

Хронология показывает, что исполняемый файл был создан до настройки трёх механизмов закрепления.

Все механизмы были настроены за короткий промежуток времени и ссылаются на один и тот же файл.

---

## 8. Security Significance | Значение для информационной безопасности

**EN:**

The presence of multiple persistence mechanisms associated with one executable may indicate an attempt to maintain access to the workstation.

The use of SYSTEM and LocalSystem execution contexts increases the potential impact if the executable is malicious.

However, the available evidence does not establish whether the mechanisms were successfully triggered or whether the executable is malicious.

**RU:**

Наличие нескольких механизмов закрепления, связанных с одним исполняемым файлом, может указывать на попытку сохранить доступ к рабочей станции.

Использование контекстов SYSTEM и LocalSystem повышает потенциальный уровень воздействия в случае, если исполняемый файл является вредоносным.

Однако имеющиеся доказательства не позволяют установить, были ли механизмы фактически активированы и является ли исполняемый файл вредоносным.

---

## 9. Recommended Investigation Steps | Рекомендации по дальнейшему расследованию

**EN:**

1. Obtain the complete SHA-256 hash of `sync.exe`.
2. Calculate and verify the file hash using trusted analysis tools.
3. Examine the executable's metadata, origin, and digital signature status.
4. Perform static and dynamic analysis in an isolated environment, if authorized.
5. Review the complete scheduled task configuration and execution history.
6. Examine the Windows service configuration and service-related events.
7. Verify the Registry Run entry and its current state.
8. Search other endpoints for the same file hash, service name, task name, and registry value.
9. Review endpoint telemetry to determine whether `sync.exe` was actually executed.

**RU:**

1. Получить полный SHA-256-хеш файла `sync.exe`.
2. Рассчитать и проверить хеш с использованием доверенных инструментов анализа.
3. Изучить метаданные файла, его происхождение и наличие цифровой подписи.
4. При наличии разрешения провести статический и динамический анализ в изолированной среде.
5. Проверить полную конфигурацию задачи планировщика и историю её выполнения.
6. Изучить конфигурацию службы Windows и связанные с ней события.
7. Проверить наличие и текущее состояние записи Registry Run.
8. Проверить другие рабочие станции на наличие такого же хеша, имени службы, задачи и записи реестра.
9. Изучить телеметрию конечной точки, чтобы установить, выполнялся ли `sync.exe` фактически.

---

## 10. Investigation Limitations | Ограничения расследования

**EN:**

The available evidence confirms that three persistence mechanisms were configured to reference the same executable.

However, it does not independently confirm:

- Successful execution of `sync.exe` through any of the three mechanisms.
- Whether the executable is malicious.
- Whether the scheduled task and service were triggered after system startup.
- Whether the Registry Run entry was triggered by a subsequent user logon.
- Whether the activity was authorized.

Additional endpoint telemetry and forensic evidence are required.

**RU:**

Имеющиеся доказательства подтверждают, что три механизма закрепления были настроены на использование одного исполняемого файла.

Однако они не подтверждают однозначно:

- Успешный запуск `sync.exe` через любой из трёх механизмов.
- Вредоносность исполняемого файла.
- Выполнялись ли задача планировщика и служба после запуска системы.
- Сработала ли запись Registry Run при последующем входе пользователя.
- Была ли данная активность санкционирована.

Для дальнейших выводов необходимы дополнительные данные телеметрии конечной точки и цифровые доказательства.

---

## 11. Conclusion | Заключение

**EN:**

The investigation identified three persistence mechanisms associated with the executable `sync.exe`: a scheduled task, an automatically starting Windows service, and a Registry Run entry.

All three mechanisms reference the same executable, which increases the significance of the finding.

The combination of these configurations, account privilege changes, and subsequent file and network activity supports a **HIGH risk assessment** and justifies escalation to SOC Level 2.

**RU:**

В ходе расследования были обнаружены три механизма закрепления, связанные с исполняемым файлом `sync.exe`: задача планировщика, автоматически запускаемая служба Windows и запись Registry Run.

Все три механизма ссылаются на один исполняемый файл, что повышает значимость данного обнаружения.

Совокупность этих настроек, изменений привилегий учётной записи и последующей файловой и сетевой активности обосновывает **ВЫСОКИЙ уровень риска** и необходимость передачи инцидента специалистам SOC Level 2.

---

**Disclaimer:** This document is based on a simulated educational investigation. All data is fictional or sanitized.

**Примечание:** Данный документ составлен на основе учебной симуляции. Все данные являются вымышленными или обезличенными.
