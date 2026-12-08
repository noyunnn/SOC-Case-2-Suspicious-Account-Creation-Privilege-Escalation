# Incident Timeline — SOC Case 02
# Хронология инцидента — SOC Кейс 02

## Incident Information | Информация об инциденте

| **Parameter / Параметр** | **Value / Значение** |
|---|---|
| Incident ID | `SOC-2026-031` |
| Date / Дата | December 5, 2026 / 5 декабря 2026 |
| Affected Host / Компьютер | `WS-023` |
| Primary Account / Основная учётная запись | `a.petrov` |
| Suspicious Account / Подозрительная учётная запись | `backup_sync` |
| Risk Level / Уровень риска | **HIGH / ВЫСОКИЙ** |

## Event Timeline | Хронология событий

The following timeline summarizes the events identified during the investigation.

В таблице представлена последовательность событий, обнаруженных в ходе расследования.

| **Time** | **Event ID** | **Activity / Событие** | **Analysis / Анализ** |
|---|---|---|---|
| 14:31:04 | 4624 | Successful logon by `a.petrov` | Успешный вход основной учётной записи. Logon Type 2 — интерактивный вход. |
| 14:34:58 | 4688 | `net.exe` executed with `net user backup_sync ... /add` | Выполнена команда создания новой локальной учётной записи. |
| 14:35:00 | 4688 | `net.exe` process terminated | Процесс завершил работу. |
| 14:35:03 | 4688 | `net.exe` executed with `net localgroup Administrators backup_sync /add` | Выполнена команда добавления новой учётной записи в группу администраторов. |
| 14:35:12 | 4720 | New account `backup_sync` created | Подтверждено создание новой учётной записи. |
| 14:36:08 | 4732 | `backup_sync` added to local Administrators group | Учётная запись добавлена в локальную группу администраторов. |
| 14:36:45 | 4672 | Special privileges assigned to `backup_sync` | Для сессии учётной записи назначены специальные привилегии. |
| 14:38:17 | 4688 | PowerShell process started | Запущен PowerShell с параметрами `-NoProfile` и `-ExecutionPolicy Bypass`. |
| 14:40:03 | 4670 | Permissions modified for `C:\ProgramData\Company\Reports` | Изменены разрешения каталога. Учётной записи `backup_sync` предоставлено право Modify. |
| 14:41:11 | 4624 | Successful logon by `backup_sync` | Зафиксирован успешный интерактивный вход новой учётной записи. |
| 14:42:03 | 4698 | Scheduled task `Microsoft\Windows\BackupSync` created | Создана задача планировщика с запуском при старте системы от имени SYSTEM. |
| 14:42:09 | 7045 | New service `BackupSyncService` installed | Установлена служба с автоматическим запуском от имени LocalSystem. |
| 14:42:14 | 4688 | `reg.exe` executed to modify Registry Run key | Добавлена запись автозапуска `BackupSync` в реестр Windows. |
| 14:43:18 | 4663 | Read access to `Reports\January.xlsx` | Зафиксировано использование права ReadData. |
| 14:43:25 | 4663 | Read access to `Reports\February.xlsx` | Зафиксировано использование права ReadData. |
| 14:43:31 | 4663 | Read access to `Reports\March.xlsx` | Зафиксировано использование права ReadData. |
| 14:43:40 | Network | Outbound connection to external IP over TCP 443 | Зафиксировано исходящее сетевое соединение процесса `sync.exe`. |
| 14:43:52 | Network | Second outbound connection to external IP over TCP 443 | Зафиксировано ещё одно исходящее соединение процесса `sync.exe`. |

## Key Observations | Основные наблюдения

### 1. Account Creation and Privilege Assignment | Создание учётной записи и назначение привилегий

**EN:**

The account `backup_sync` was created under the security context of `a.petrov` and subsequently added to the local Administrators group.

Special privileges were also assigned to the new account's logon session.

**RU:**

Учётная запись `backup_sync` была создана в контексте безопасности `a.petrov`, после чего её добавили в локальную группу администраторов.

Для сессии новой учётной записи также были назначены специальные привилегии.

### 2. Persistence Mechanisms | Механизмы закрепления

**EN:**

Three persistence mechanisms were identified:

- Scheduled Task configured to run at system startup.
- Windows Service configured for automatic startup under `LocalSystem`.
- Registry Run entry configured to launch `sync.exe` at user logon.

**RU:**

Были обнаружены три механизма закрепления:

- Задача планировщика, настроенная на запуск при старте системы.
- Служба Windows с автоматическим запуском от имени `LocalSystem`.
- Запись Registry Run для запуска `sync.exe` при входе пользователя в систему.

### 3. File Access | Доступ к файлам

**EN:**

The account `backup_sync` accessed three Excel files using the `ReadData` permission.

The available events confirm file access but do not independently prove file copying or data exfiltration.

**RU:**

Учётная запись `backup_sync` обращалась к трём Excel-файлам с использованием права `ReadData`.

Имеющиеся события подтверждают доступ к файлам, но сами по себе не доказывают их копирование или передачу за пределы организации.

### 4. Network Activity | Сетевая активность

**EN:**

The executable `sync.exe` established two outbound connections to an external IP address over TCP port 443.

Further investigation is required to determine the destination's reputation, connection purpose, and whether any data was transmitted.

**RU:**

Исполняемый файл `sync.exe` установил два исходящих соединения с внешним IP-адресом по TCP-порту 443.

Для определения репутации адреса, назначения соединений и факта возможной передачи данных требуется дополнительное расследование.

## Timeline Anomaly | Особенность временной последовательности

**EN:**

The Event ID 4672 record is timestamped at 14:36:45 and references Logon ID `0x7B10`, while the corresponding successful logon event (4624) for `backup_sync` is timestamped at 14:41:11.

This timestamp sequence is unusual and requires verification against the original event logs. The events should not be reordered or interpreted as a confirmed chronological sequence without further validation.

**RU:**

Событие 4672 зафиксировано в 14:36:45 и содержит Logon ID `0x7B10`, тогда как соответствующее событие успешного входа (4624) для `backup_sync` имеет время 14:41:11.

Такая последовательность времени необычна и требует проверки по исходным журналам событий. До дополнительной проверки нельзя считать хронологию полностью подтверждённой или самостоятельно менять порядок событий.

## Timeline Conclusion | Вывод по хронологии

**EN:**

The timeline shows a sequence of potentially unauthorized account creation, privilege assignment, persistence configuration, file access, and outbound network activity.

The combination of these events indicates a potentially serious security incident requiring further investigation by SOC Level 2.

**RU:**

Хронология демонстрирует последовательность потенциально несанкционированных действий: создание учётной записи, назначение привилегий, настройку механизмов закрепления, доступ к файлам и исходящие сетевые соединения.

Совокупность событий указывает на потенциально серьёзный инцидент информационной безопасности, требующий дальнейшего расследования специалистами SOC Level 2.

**Disclaimer:** This timeline is based on a simulated educational investigation. All data is fictional or sanitized.

**Примечание:** Хронология составлена на основе учебной симуляции. Все данные являются вымышленными или обезличенными.
