# Network Analysis — SOC Case 02
# Анализ сетевой активности — SOC Кейс 02

---

## 1. Overview | Общая информация

**EN:**

This document provides an analysis of outbound network activity identified during the investigation on workstation `WS-023`.

The investigation focuses on external connections initiated by the executable `sync.exe`, destination IP information, TCP port 443, and additional network evidence required to determine whether data exfiltration may have occurred.

**RU:**

В данном документе представлен анализ исходящей сетевой активности, выявленной в ходе расследования на рабочей станции `WS-023`.

Анализ охватывает внешние соединения, инициированные исполняемым файлом `sync.exe`, информацию об IP-адресе назначения, TCP-порт 443 и дополнительные сетевые доказательства, необходимые для определения возможной утечки данных.

---

## 2. Network Activity Overview | Общая информация о сетевой активности

The investigation identified two outbound connections associated with the executable `sync.exe`.

В ходе расследования были обнаружены два исходящих соединения, связанные с исполняемым файлом `sync.exe`.

| **Parameter / Параметр** | **Value / Значение** |
|---|---|
| Affected Host / Компьютер | `WS-023` |
| Process / Процесс | `sync.exe` |
| Executable Path / Путь к файлу | `C:\ProgramData\Company\backup\sync.exe` |
| Destination IP / IP-адрес назначения | `185.XX.XX.24` |
| Destination Port / Порт назначения | `443` |
| Protocol / Протокол | TCP |
| Connection Direction / Направление | Outbound / Исходящее |
| Number of Connections / Количество соединений | 2 |

---

## 3. Connection Timeline | Хронология соединений

| **Time** | **Process** | **Destination IP** | **Port** | **Activity** |
|---|---|---|---|---|
| 14:43:40 | `sync.exe` | `185.XX.XX.24` | TCP 443 | First outbound connection |
| 14:43:52 | `sync.exe` | `185.XX.XX.24` | TCP 443 | Second outbound connection |

**EN:**

Two outbound connections to the same external IP address were recorded within a short time interval.

Both connections were associated with the executable `sync.exe`.

**RU:**

В течение короткого промежутка времени были зафиксированы два исходящих соединения с одним и тем же внешним IP-адресом.

Оба соединения связаны с исполняемым файлом `sync.exe`.

**SOC Analysis:**

The repeated connections require further investigation, particularly because the same executable is associated with multiple persistence mechanisms and access to business-related files.

Повторные соединения требуют дополнительного расследования, особенно учитывая, что тот же исполняемый файл связан с несколькими механизмами закрепления и доступом к рабочим документам организации.

---

## 4. TCP Port 443 Analysis | Анализ TCP-порта 443

**EN:**

TCP port 443 is commonly used for HTTPS communication.

HTTPS generally uses TLS encryption to protect data transmitted between a client and a server.

However, the use of TCP port 443 does not automatically establish that the connection used HTTPS or that the transmitted traffic was legitimate.

**RU:**

TCP-порт 443 обычно используется для HTTPS-соединений.

HTTPS, как правило, использует шифрование TLS для защиты данных, передаваемых между клиентом и сервером.

Однако использование TCP-порта 443 автоматически не подтверждает, что соединение действительно использовало HTTPS или что передаваемый трафик был легитимным.

**SOC Analysis:**

The destination and purpose of the connections must be verified using additional network telemetry.

Необходимо проверить назначение соединений и адрес назначения с использованием дополнительных сетевых данных.

---

## 5. Relationship Between File Access and Network Activity | Связь доступа к файлам и сетевой активности

**Previously Identified File Access Events:**

| **Time** | **Event ID** | **Account** | **File** | **Access Type** |
|---|---|---|---|---|
| 14:43:18 | 4663 | `backup_sync` | `Reports\January.xlsx` | ReadData |
| 14:43:25 | 4663 | `backup_sync` | `Reports\February.xlsx` | ReadData |
| 14:43:31 | 4663 | `backup_sync` | `Reports\March.xlsx` | ReadData |

**Network Activity:**

| **Time** | **Process** | **Destination** |
|---|---|---|
| 14:43:40 | `sync.exe` | `185.XX.XX.24:443` |
| 14:43:52 | `sync.exe` | `185.XX.XX.24:443` |

**EN:**

File access activity occurred shortly before the outbound network connections.

This temporal relationship is noteworthy and requires further investigation.

However, the available evidence does not establish that the accessed Excel files were transmitted to the external destination.

**RU:**

Доступ к файлам был зафиксирован незадолго до исходящих сетевых соединений.

Такая временная последовательность заслуживает внимания и требует дополнительного расследования.

Однако имеющиеся доказательства не подтверждают, что открытые Excel-файлы были переданы на внешний адрес.

**SOC Analysis:**

The correlation between file access and outbound connections increases the investigative significance of the activity.

Further analysis of network traffic, data volume, and endpoint telemetry is required to determine whether data transfer occurred.

**Анализ SOC:**

Связь между доступом к файлам и последующими исходящими соединениями повышает значимость обнаруженной активности.

Для определения факта передачи данных необходим дополнительный анализ сетевого трафика, объёма переданных данных и телеметрии конечной точки.

---

## 6. Network Investigation Recommendations | Рекомендации по сетевому расследованию

The following checks are recommended for SOC Level 2.

Для дальнейшего расследования специалистами SOC Level 2 рекомендуется выполнить следующие проверки.

### 6.1 IP Reputation Analysis | Проверка репутации IP-адреса

**EN:**

Investigate the destination IP address `185.XX.XX.24` using trusted threat intelligence sources.

Determine:

- IP reputation.
- Associated organization and ASN.
- Hosting provider.
- Geographic registration information.
- Known malicious activity associated with the address.

**RU:**

Проверить репутацию IP-адреса `185.XX.XX.24` с использованием доверенных источников Threat Intelligence.

Необходимо установить:

- Репутацию IP-адреса.
- Связанную организацию и ASN.
- Хостинг-провайдера.
- Географическую регистрацию адреса.
- Наличие известных вредоносных действий, связанных с данным адресом.

### 6.2 DNS Analysis | Анализ DNS

**EN:**

Review DNS logs to identify domain names associated with the destination IP address.

Check whether the workstation resolved suspicious or previously unknown domains shortly before the connections.

**RU:**

Изучить DNS-журналы, чтобы определить доменные имена, связанные с IP-адресом назначения.

Проверить, обращалась ли рабочая станция к подозрительным или ранее неизвестным доменам непосредственно перед установлением соединений.

### 6.3 Firewall and Proxy Logs | Анализ журналов Firewall и Proxy

**EN:**

Review firewall and proxy logs to identify:

- Connection timestamps.
- Source and destination IP addresses.
- Destination ports and protocols.
- Connection status.
- Amount of transmitted and received data.
- Repeated communication patterns.

**RU:**

Изучить журналы Firewall и Proxy для определения:

- Времени установления соединений.
- IP-адресов источника и назначения.
- Портов назначения и используемых протоколов.
- Статуса соединений.
- Объёма отправленных и полученных данных.
- Повторяющихся шаблонов сетевой активности.

### 6.4 TLS Analysis | Анализ TLS

**EN:**

If the connections used TLS, examine available TLS metadata, including:

- Server Name Indication (SNI), if available.
- TLS certificate information.
- Certificate issuer and validity.
- TLS version.
- Connection characteristics.

**RU:**

Если соединения использовали TLS, необходимо изучить доступные метаданные, включая:

- Server Name Indication (SNI), если доступно.
- Информацию о TLS-сертификате.
- Издателя и срок действия сертификата.
- Версию TLS.
- Характеристики соединения.

### 6.5 Data Transfer Analysis | Анализ объёма переданных данных

**EN:**

Determine whether any significant amount of data was transmitted to the external destination.

Compare outbound traffic volume with normal workstation activity.

**RU:**

Необходимо установить, передавался ли значительный объём данных на внешний адрес.

Следует сравнить объём исходящего трафика с обычной сетевой активностью рабочей станции.

---

## 7. Security Assessment | Оценка с точки зрения ИБ

**EN:**

The identified network activity is suspicious due to the following circumstances:

1. Connections were initiated by the executable `sync.exe`.
2. The executable is associated with three persistence mechanisms.
3. The account `backup_sync` accessed three business-related Excel files shortly before the network connections.
4. Two outbound connections to the same external IP address were recorded.

These indicators justify further investigation.

However, the available evidence does not confirm malicious communication or successful data exfiltration.

**RU:**

Обнаруженная сетевая активность вызывает подозрения по следующим причинам:

1. Соединения инициированы исполняемым файлом `sync.exe`.
2. Данный файл связан с тремя механизмами закрепления в системе.
3. Учётная запись `backup_sync` обращалась к трём рабочим Excel-файлам незадолго до сетевых соединений.
4. Были зафиксированы два исходящих соединения с одним внешним IP-адресом.

Указанные признаки обосновывают необходимость дальнейшего расследования.

Однако имеющиеся доказательства не подтверждают вредоносный характер соединений или успешную утечку данных.

---

## 8. Investigation Limitations | Ограничения расследования

**EN:**

The available network evidence does not establish:

- The exact domain associated with the destination IP.
- The owner or reputation of the destination IP.
- Whether the connections used HTTPS and TLS.
- The amount of transmitted data.
- Whether the connections were successful.
- Whether any files were transferred.
- Whether the destination was authorized by the organization.

Additional network logs and endpoint telemetry are required.

**RU:**

Имеющиеся сетевые доказательства не позволяют установить:

- Точный домен, связанный с IP-адресом назначения.
- Владельца и репутацию IP-адреса.
- Использовались ли HTTPS и TLS.
- Объём переданных данных.
- Были ли соединения успешно установлены.
- Передавались ли какие-либо файлы.
- Был ли внешний адрес разрешён организацией.

Для получения дополнительных сведений необходимы сетевые журналы и телеметрия конечной точки.

---

## 9. Conclusion | Заключение

**EN:**

The investigation identified two outbound network connections initiated by `sync.exe` to an external IP address over TCP port 443.

The connections occurred shortly after the account `backup_sync` accessed three business-related Excel files.

Combined with the previously identified account creation, privilege assignment, and three persistence mechanisms, this activity represents a significant security concern.

The available evidence supports a **HIGH risk assessment** and justifies immediate escalation to SOC Level 2.

No definitive conclusion about data exfiltration can be made without additional network evidence.

**RU:**

В ходе расследования были обнаружены два исходящих сетевых соединения, инициированных процессом `sync.exe` с внешним IP-адресом по TCP-порту 443.

Соединения были установлены вскоре после того, как учётная запись `backup_sync` обращалась к трём рабочим Excel-файлам.

В совокупности с ранее выявленными созданием учётной записи, назначением привилегий и тремя механизмами закрепления данная активность представляет серьёзную угрозу информационной безопасности.

Имеющиеся доказательства обосновывают **ВЫСОКИЙ уровень риска** и необходимость немедленной передачи инцидента специалистам SOC Level 2.

Без дополнительных сетевых доказательств невозможно сделать окончательный вывод об утечке данных.

---

**Disclaimer:** This document is based on a simulated educational investigation. All data is fictional or sanitized.

**Примечание:** Данный документ составлен на основе учебной симуляции. Все данные являются вымышленными или обезличенными.
