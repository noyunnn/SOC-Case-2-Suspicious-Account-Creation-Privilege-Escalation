# Incident Response Recommendations

# Рекомендации по реагированию на инцидент

## 1. Objective / Цель

### English

This document defines recommended response actions following the investigation of incident SOC-2026-031.

The primary objectives are to contain potentially unauthorized activity, preserve digital evidence, investigate the suspicious executable, and determine whether company data or other systems were affected.

All actions must follow the organization's incident response procedures and authorization requirements.

### Русский

Документ содержит рекомендации по реагированию на инцидент SOC-2026-031.

Основные цели:

- Ограничить потенциально несанкционированную активность.
- Сохранить цифровые доказательства.
- Исследовать подозрительный исполняемый файл.
- Определить, были ли затронуты корпоративные данные или другие системы.

Все действия должны выполняться в соответствии с процедурами реагирования организации и установленными полномочиями.

## 2. Immediate Response Actions / Первоначальные меры реагирования

### 2.1 Host Isolation / Изоляция рабочей станции

**Recommended action:**

Consider isolating workstation `WS-023` from the corporate network to prevent further unauthorized communication.

Before isolation, coordinate with the incident response team and preserve volatile evidence when operationally possible.

**Рекомендация:**

Рассмотреть возможность изоляции рабочей станции `WS-023` от корпоративной сети для предотвращения дальнейших несанкционированных соединений.

Перед изоляцией необходимо согласовать действия с командой реагирования и по возможности сохранить энергозависимые доказательства.

### 2.2 Account Containment / Ограничение учётных записей

**Recommended action:**

- Verify whether account `backup_sync` was authorized.
- Consider disabling the account if unauthorized activity is confirmed or sufficiently suspected.
- Review the privileges of account `a.petrov`.
- Check for additional unauthorized local accounts.
- Review membership of the local Administrators group.

**Рекомендация:**

- Проверить, было ли создание учётной записи `backup_sync` согласовано.
- Рассмотреть отключение учётной записи при подтверждении или обоснованном подозрении на несанкционированную активность.
- Проверить привилегии учётной записи `a.petrov`.
- Найти другие потенциально несанкционированные локальные учётные записи.
- Проверить состав локальной группы Administrators.

### 2.3 Network Containment / Ограничение сетевой активности

**Recommended action:**

Investigate the external IP address `185.XX.XX.24`.

If malicious activity is confirmed, consider blocking the destination through approved firewall or network security controls.

Do not block the address solely because it is external or uses TCP port 443.

**Рекомендация:**

Исследовать внешний IP-адрес `185.XX.XX.24`.

Если вредоносная активность будет подтверждена, рассмотреть блокировку адреса с помощью утверждённых средств сетевой защиты или межсетевого экрана.

Не следует блокировать адрес только на основании того, что он является внешним или использует TCP-порт 443.

## 3. Persistence Removal / Устранение механизмов закрепления

The following persistence mechanisms require validation and investigation:

| Mechanism | Identified Object | Recommended Action |
|---|---|---|
| Scheduled Task | `\Microsoft\Windows\BackupSync` | Verify legitimacy and execution history |
| Windows Service | `BackupSyncService` | Examine service configuration and binary |
| Registry Run | `BackupSync` | Validate registry entry and startup behavior |

### English

If the mechanisms are confirmed to be unauthorized, remove or disable them according to the organization's incident response procedures.

Before making changes, preserve relevant registry data, task configuration, service configuration, and associated logs.

### Русский

Если механизмы будут признаны несанкционированными, необходимо удалить или отключить их в соответствии с процедурами реагирования организации.

Перед внесением изменений следует сохранить соответствующие данные реестра, конфигурацию задачи, параметры службы и связанные журналы.

## 4. File Investigation / Исследование файла

The executable requires additional analysis:

`C:\ProgramData\Company\backup\sync.exe`

Recommended actions:

1. Calculate the complete SHA-256 hash.
2. Verify the digital signature and file metadata.
3. Check the hash against trusted threat intelligence sources.
4. Review the file's creation and modification timestamps.
5. Perform static analysis in a controlled environment.
6. If necessary, conduct dynamic analysis in an isolated sandbox.

### Русский

Необходимо провести дополнительное исследование исполняемого файла:

`C:\ProgramData\Company\backup\sync.exe`

Рекомендуемые действия:

1. Рассчитать полный SHA-256 хеш.
2. Проверить цифровую подпись и метаданные файла.
3. Сопоставить хеш с доверенными источниками Threat Intelligence.
4. Проверить время создания и изменения файла.
5. Выполнить статический анализ в контролируемой среде.
6. При необходимости провести динамический анализ в изолированной песочнице.

**Important:** An unsigned executable is not automatically malicious. Its classification must be based on additional evidence.

**Важно:** Отсутствие цифровой подписи само по себе не доказывает вредоносность файла. Для классификации необходимы дополнительные доказательства.

## 5. Network Investigation / Сетевое расследование

The observed outbound connections require further investigation.

| Investigation Area | Required Checks |
|---|---|
| IP Reputation | Determine whether the destination is associated with malicious activity |
| IP Ownership | Identify the owner, ASN, and hosting provider |
| DNS | Review DNS queries associated with the executable |
| TLS | Examine TLS handshake and certificate metadata, if available |
| Firewall Logs | Identify connection results and traffic details |
| Proxy Logs | Check whether the connections passed through a corporate proxy |
| Traffic Volume | Determine the amount of data transmitted and received |
| Endpoint Telemetry | Correlate network connections with process execution |

### Русский

Наблюдавшиеся исходящие соединения требуют дополнительного исследования.

| Направление | Что необходимо проверить |
|---|---|
| Репутация IP | Определить, связан ли адрес с вредоносной активностью |
| Владелец IP | Установить владельца, ASN и хостинг-провайдера |
| DNS | Проверить DNS-запросы, связанные с исполняемым файлом |
| TLS | Изучить TLS handshake и метаданные сертификата, если доступны |
| Firewall Logs | Проверить результат соединений и сетевые данные |
| Proxy Logs | Установить, проходили ли соединения через корпоративный прокси |
| Объём трафика | Определить объём переданных и полученных данных |
| Endpoint Telemetry | Сопоставить сетевые соединения с запуском процессов |

## 6. Data Exposure Assessment / Оценка возможной утечки данных

Event ID 4663 recorded ReadData access to three Excel files.

Recommended actions:

- Verify whether the files contain confidential or sensitive business information.
- Review access permissions and ownership.
- Check for file copy, archive creation, or transfer activity.
- Correlate file access timestamps with network telemetry.
- Review DLP, proxy, firewall, and endpoint logs where available.

### Русский

Событие Event ID 4663 зафиксировало доступ с правом ReadData к трём файлам Excel.

Рекомендуется:

- Проверить, содержат ли файлы конфиденциальную или чувствительную корпоративную информацию.
- Проверить разрешения доступа и владельцев файлов.
- Найти признаки копирования файлов, создания архивов или передачи данных.
- Сопоставить время доступа к файлам с сетевой активностью.
- Изучить журналы DLP, Proxy, Firewall и Endpoint Security, если они доступны.

**Important:** File access does not prove that data was copied or exfiltrated.

**Важно:** Сам факт доступа к файлам не доказывает их копирование или эксфильтрацию.

## 7. Additional Investigation / Дополнительное расследование

SOC L2 should perform the following checks:

1. Review the complete Windows Security and System logs.
2. Validate the unusual timestamp ordering between Event ID 4672 and Event ID 4624.
3. Investigate the origin of the `net.exe`, `powershell.exe`, and `reg.exe` processes.
4. Review the complete command-line arguments and parent-child process relationships.
5. Determine whether `sync.exe` was successfully executed.
6. Search other workstations for the same account, executable, service, scheduled task, registry entry, and network indicators.
7. Determine whether similar activity occurred on other systems.

### Русский

Специалистам SOC L2 рекомендуется выполнить следующие проверки:

1. Изучить полные журналы Windows Security и System.
2. Проверить необычную последовательность временных меток Event ID 4672 и Event ID 4624.
3. Исследовать происхождение процессов `net.exe`, `powershell.exe` и `reg.exe`.
4. Проверить полные аргументы командной строки и связи родительских и дочерних процессов.
5. Установить, запускался ли `sync.exe` фактически.
6. Проверить другие рабочие станции на наличие аналогичной учётной записи, исполняемого файла, службы, задачи, записи реестра и сетевых индикаторов.
7. Определить, происходила ли аналогичная активность на других системах.

## 8. Evidence Preservation / Сохранение доказательств

Before removing suspicious objects or modifying the affected system, preserve:

- Windows Security logs.
- Windows System logs.
- Relevant PowerShell logs.
- Process execution telemetry.
- Scheduled Task configuration and history.
- Windows Service configuration.
- Relevant Registry entries.
- The executable `sync.exe`.
- File metadata and complete cryptographic hashes.
- Firewall, proxy, and network logs.

All collected evidence should be stored securely with timestamps and documented chain of custody.

### Русский

Перед удалением подозрительных объектов или изменением системы необходимо сохранить:

- Журналы Windows Security.
- Журналы Windows System.
- Соответствующие журналы PowerShell.
- Данные о запуске процессов.
- Конфигурацию и историю запланированных задач.
- Конфигурацию служб Windows.
- Соответствующие записи реестра.
- Исполняемый файл `sync.exe`.
- Метаданные файлов и полные криптографические хеши.
- Журналы Firewall, Proxy и сетевой активности.

Все собранные доказательства необходимо хранить в защищённом месте, фиксируя временные метки и соблюдая процедуру документирования цепочки сохранности доказательств (Chain of Custody).

## 9. Recovery and Monitoring / Восстановление и мониторинг

After the incident is contained and the affected system is verified as safe:

- Restore legitimate account permissions.
- Remove confirmed unauthorized accounts and persistence mechanisms.
- Restore appropriate file permissions.
- Reset credentials where compromise is suspected.
- Verify endpoint security controls.
- Monitor the workstation for repeated suspicious activity.
- Continue monitoring relevant network indicators.

### Русский

После локализации инцидента и подтверждения безопасности системы необходимо:

- Восстановить корректные права доступа учётных записей.
- Удалить подтверждённые несанкционированные учётные записи и механизмы закрепления.
- Восстановить правильные разрешения доступа к файлам.
- Сбросить учётные данные, если есть основания подозревать их компрометацию.
- Проверить работу средств защиты конечной точки.
- Контролировать рабочую станцию на предмет повторной подозрительной активности.
- Продолжить мониторинг соответствующих сетевых индикаторов.

## 10. Final Recommendation / Итоговая рекомендация

### English

The incident should remain classified as HIGH until the suspicious activity is fully investigated.

Immediate coordination with SOC L2 and the incident response team is recommended.

The investigation should prioritize evidence preservation, validation of persistence mechanisms, analysis of `sync.exe`, and determination of whether sensitive information was transmitted externally.

### Русский

Инцидент рекомендуется сохранять в категории HIGH до завершения расследования подозрительной активности.

Необходимо организовать взаимодействие с SOC L2 и командой реагирования на инциденты.

Приоритетными направлениями должны стать сохранение доказательств, проверка механизмов закрепления, анализ `sync.exe` и установление факта возможной передачи конфиденциальной информации за пределы организации.

---

**Disclaimer:** This document describes recommended actions for a simulated SOC investigation. No containment, removal, or recovery actions are claimed to have been performed.
