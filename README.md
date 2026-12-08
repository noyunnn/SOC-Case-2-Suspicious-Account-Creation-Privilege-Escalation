# SOC-Case-2-Suspicious-Account-Creation-Privilege-Escalation
# SOC Кейс 02 — Подозрительное создание учётной записи и повышение привилегий

## Project Overview | Обзор проекта

**EN:**

This project presents a simulated **SOC Level 1 investigation** of suspicious account creation and privilege escalation activity on a Windows workstation.

The investigation focuses on identifying unauthorized account changes, analyzing Windows Security Events, examining persistence mechanisms, and assessing potentially suspicious file and network activity.

**RU:**

Данный проект представляет собой учебное расследование уровня **SOC Analyst L1**, посвящённое подозрительному созданию учётной записи и повышению привилегий на рабочей станции Windows.

Расследование направлено на выявление несанкционированных изменений учётных записей, анализ событий безопасности Windows, изучение механизмов закрепления в системе и оценку подозрительной файловой и сетевой активности.

### Incident Details | Информация об инциденте

| **Parameter / Параметр** | **Value / Значение** |
|---|---|
| Incident ID | `SOC-2026-031` |
| Incident Date / Дата инцидента | December 5, 2026 / 5 декабря 2026 |
| Affected Host / Затронутый компьютер | `WS-023` |
| Primary Account / Основная учётная запись | `a.petrov` |
| Suspicious Account / Подозрительная учётная запись | `backup_sync` |
| Severity / Уровень риска | **HIGH / ВЫСОКИЙ** |
| Investigation Status / Статус расследования | Completed — Escalation to SOC L2 recommended / Завершено — рекомендуется эскалация в SOC L2 |

## Investigation Objective | Цель расследования

**EN:**

The objective was to determine whether the observed activity could indicate unauthorized account creation, privilege escalation, persistence, or potential data exfiltration.

The investigation included:

- Windows account and group membership analysis
- Windows Security Event Log analysis
- Process and command-line investigation
- NTFS permission and ACL analysis
- Persistence mechanism identification
- File access and network activity analysis
- Incident risk assessment and escalation recommendations

**RU:**

Цель расследования — определить, могут ли обнаруженные действия свидетельствовать о несанкционированном создании учётной записи, повышении привилегий, закреплении в системе или потенциальной утечке данных.

В ходе расследования проводился анализ:

- Учётных записей Windows и членства в группах
- Журналов событий безопасности Windows
- Процессов и командных строк
- Разрешений NTFS и списков ACL
- Механизмов закрепления в системе (Persistence)
- Доступа к файлам и сетевой активности
- Уровня риска инцидента и необходимости эскалации

## Tools and Technologies | Инструменты и технологии

- **Windows Event Viewer** — просмотр журналов событий Windows
- **Windows Security Logs** — журналы безопасности Windows
- **PowerShell** — командная оболочка и средство автоматизации
- **Windows Command Prompt (CMD)** — командная строка Windows
- **Windows Task Scheduler** — планировщик заданий Windows
- **Windows Services** — службы Windows
- **Windows Registry** — реестр Windows
- **NTFS Access Control Lists (ACLs)** — списки контроля доступа NTFS
- **TCP/IP** — основы анализа сетевого взаимодействия

## Incident Summary | Краткое описание инцидента

**EN:**

A new local account named `backup_sync` was created on workstation `WS-023` under the security context of the existing account `a.petrov`, belonging to the Accounting department.

The new account was subsequently added to the local **Administrators** group and received special privileges.

Further investigation identified several persistence mechanisms associated with the same executable file:

1. **Scheduled Task** — configured to run at system startup.
2. **Windows Service** — configured for automatic startup under the `LocalSystem` account.
3. **Registry Run Entry** — configured to launch the executable when a user logs on.

The account also accessed three Excel files with `ReadData` permissions. The executable `sync.exe` established outbound connections to an external IP address over **TCP port 443**.

**RU:**

На рабочей станции `WS-023` была создана новая локальная учётная запись `backup_sync` в контексте безопасности существующей учётной записи `a.petrov`, принадлежащей сотруднику отдела бухгалтерии.

Впоследствии новая учётная запись была добавлена в локальную группу **«Администраторы»** и получила специальные привилегии.

В ходе дальнейшего расследования были обнаружены три механизма закрепления в системе, связанные с одним исполняемым файлом:

1. **Scheduled Task (Планировщик заданий)** — задача настроена на запуск при старте системы.
2. **Windows Service (Служба Windows)** — служба настроена на автоматический запуск от имени учётной записи `LocalSystem`.
3. **Registry Run Entry (Автозапуск через реестр)** — настроен запуск исполняемого файла при входе пользователя в систему.

Также новая учётная запись обращалась к трём Excel-файлам с правом `ReadData` (чтение данных). Исполняемый файл `sync.exe` устанавливал исходящие соединения с внешним IP-адресом по **TCP-порту 443**.

## Key Findings | Основные результаты расследования

| **Finding / Обнаруженное действие** | **Evidence / Доказательство** |
|---|---|
| Local account creation / Создание локальной учётной записи | Event ID `4720` |
| Addition to Administrators group / Добавление в группу администраторов | Event ID `4732` |
| Special privileges assigned / Назначение специальных привилегий | Event ID `4672` |
| Suspicious process execution / Запуск подозрительных процессов | Event ID `4688` |
| File permissions modified / Изменение разрешений файла или каталога | Event ID `4670` |
| Scheduled task created / Создание задачи планировщика | Event ID `4698` |
| Windows service installed / Установка службы Windows | Event ID `7045` |
| Registry Run entry modified / Изменение записи автозапуска в реестре | Process command-line evidence / Данные командной строки процесса |
| Access to three Excel files / Доступ к трём Excel-файлам | Event ID `4663` |
| Outbound network connections / Исходящие сетевые соединения | Network activity logs / Сетевые журналы |

## Risk Assessment | Оценка уровня риска

**Risk Level: HIGH / Уровень риска: ВЫСОКИЙ**

**EN:**

The combination of account creation, administrative group membership, special privileges, multiple persistence mechanisms, access to business-related files, and outbound network connections represents a significant security concern.

However, the available evidence does **not independently confirm malware execution or successful data exfiltration**.

The executable's origin, destination IP reputation, network traffic details, and legitimacy of the account creation require further investigation.

**RU:**

Совокупность следующих действий представляет серьёзную угрозу информационной безопасности:

- Создание новой учётной записи
- Добавление её в группу администраторов
- Назначение специальных привилегий
- Создание нескольких механизмов закрепления в системе
- Доступ к рабочим документам организации
- Установка исходящих сетевых соединений

Однако имеющиеся доказательства **не подтверждают однозначно заражение системы вредоносным ПО или успешную передачу данных за пределы организации**.

Для дальнейшего расследования необходимо установить происхождение исполняемого файла, проверить репутацию внешнего IP-адреса, изучить сетевой трафик и выяснить, было ли создание учётной записи санкционировано.

## Recommended Actions | Рекомендации по реагированию

**EN:**

1. Escalate the incident to **SOC Level 2**.
2. Validate whether the account creation and privilege changes were authorized.
3. Investigate the executable `sync.exe` and verify its SHA-256 hash.
4. Review the scheduled task, Windows service, and Registry Run entry.
5. Investigate the external IP address and associated network traffic.
6. Review DNS, proxy, firewall, and TLS-related logs.
7. Determine whether similar indicators are present on other endpoints.
8. Preserve relevant logs and forensic evidence.

**RU:**

1. Передать инцидент на дальнейшее расследование специалистам **SOC Level 2**.
2. Проверить, были ли создание учётной записи и изменение привилегий санкционированы.
3. Исследовать исполняемый файл `sync.exe` и проверить его SHA-256-хеш.
4. Проверить созданную задачу планировщика, службу Windows и запись автозапуска в реестре.
5. Исследовать внешний IP-адрес и связанный с ним сетевой трафик.
6. Проверить DNS-, Proxy-, Firewall- и TLS-журналы.
7. Установить, присутствуют ли аналогичные индикаторы на других рабочих станциях.
8. Сохранить соответствующие журналы событий и цифровые доказательства.

## Conclusion | Заключение

**EN:**

The investigation identified multiple indicators of potentially unauthorized activity, including suspicious account creation, privilege assignment, persistence configuration, file access, and outbound network connections.

The combined findings justify a **HIGH risk assessment** and **immediate escalation to SOC Level 2** for further investigation.

No definitive conclusion about malware infection or data exfiltration can be made from the available evidence alone.

**RU:**

В ходе расследования были выявлены многочисленные признаки потенциально несанкционированной активности, включая подозрительное создание учётной записи, назначение привилегий, настройку механизмов закрепления в системе, доступ к файлам и исходящие сетевые соединения.

Совокупность обнаруженных признаков обосновывает присвоение инциденту **ВЫСОКОГО уровня риска** и необходимость **немедленной передачи на дальнейшее расследование в SOC Level 2**.

На основании имеющихся доказательств нельзя однозначно утверждать, что система заражена вредоносным ПО или что произошла утечка данных.

## Disclaimer | Примечание

**EN:**

This is a simulated educational investigation. All hosts, accounts, events, IP addresses, and incident details are fictional or sanitized. No real organizational data is included.

**RU:**

Данное расследование является учебной симуляцией. Все компьютеры, учётные записи, события, IP-адреса и детали инцидента являются вымышленными или обезличенными. Реальные данные организаций не используются.
