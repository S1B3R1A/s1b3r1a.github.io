---
title: "MALOPS: PeakyBlinders"
date: 2026-12-09 00:00:00
categories:
  - Labs
  - MALOPS
tags:
  - AppDomainManager
  - SmartScreen
  - dotnet
pin: false
math: false
mermaid: false
media_subpath: /assets/img/posts/2026-12-09-PeakyBlinders
---
Лаба из сборника [malops.io](https://malops.io/challenges/peakyblinders), предлагается разобрать один из стейджей реальной кампании (обфусцированный .NET‑лоадер).

По информации DIE имеем дело с обфускатором:
![](Pasted%20image%2020261204145930.png)

Открыл для себя новый инструмент - [CAPA](https://mandiant.github.io/capa/). Он позволяет прикинуть, на что способен файл. Ключами `-v/-vv` можно детально посмотреть, на что именно сработало правило:
```
┌─────────────┬────────────────────────────────────────────────────────────────────────────────────┐
│ md5         │ 5cbe81d6f302f75ed9aadb376590a0b5                                                   │
│ sha1        │ 75760a182077be13a46c45e6b80051262b511c40                                           │
│ sha256      │ 64cdbac35641e956372f315088d9d6d89cebe9916894ef24c359b699fba29f24                   │
│ analysis    │ static                                                                             │
│ os          │ any                                                                                │
│ format      │ dotnet                                                                             │
│ arch        │ any                                                                                │
│ path        │ C:/Users/user/Desktop/challenge-peakyblinders/challenge                            │
└─────────────┴────────────────────────────────────────────────────────────────────────────────────┘
┌───────────────────────────────┬──────────────────────────────────────────────────────────────────┐
│ ATT&CK Tactic                 │ ATT&CK Technique                                                 │
├───────────────────────────────┼──────────────────────────────────────────────────────────────────┤
│ DEFENSE EVASION               │ Deobfuscate/Decode Files or Information [T1140]                  │
│                               │ Obfuscated Files or Information [T1027]                          │
│                               │ Reflective Code Loading [T1620]                                  │
│ DISCOVERY                     │ Account Discovery [T1087]                                        │
│                               │ File and Directory Discovery [T1083]                             │
│                               │ Process Discovery [T1057]                                        │
│                               │ Query Registry [T1012]                                           │
│                               │ Software Discovery [T1518]                                       │
│                               │ System Information Discovery [T1082]                             │
│                               │ System Network Configuration Discovery [T1016]                   │
│                               │ System Owner/User Discovery [T1033]                              │
│ EXECUTION                     │ Windows Management Instrumentation [T1047]                       │
│ PERSISTENCE                   │ Hijack Execution Flow [T1574]                                    │
└───────────────────────────────┴──────────────────────────────────────────────────────────────────┘
┌──────────────────────┬────────────────────────────────────────────────────────────────────────────┐
│ MBC Objective        │ MBC Behavior                                                               │
├──────────────────────┼────────────────────────────────────────────────────────────────────────────┤
│ COMMAND AND CONTROL  │ C2 Communication::Receive Data [B0030.002]                                 │
│                      │ C2 Communication::Send Data [B0030.001]                                    │
│ COMMUNICATION        │ HTTP Communication::Get Response [C0002.017]                               │
│                      │ HTTP Communication::Read Header [C0002.014]                                │
│ CRYPTOGRAPHY         │ Cryptographic Hash::MD5 [C0029.001]                                        │
│                      │ Cryptographic Hash::SHA256 [C0029.003]                                     │
│ DATA                 │ Decode Data::Base64 [C0053.001]                                            │
│                      │ Encode Data::Base64 [C0026.001]                                            │
│ DEFENSE EVASION      │ Obfuscated Files or Information::Encoding-Standard Algorithm [E1027.m02]   │
│                      │ Obfuscated Files or Information::Encryption-Standard Algorithm [E1027.m05] │
│ DISCOVERY            │ File and Directory Discovery [E1083]                                       │
│                      │ System Information Discovery [E1082]                                       │
│ FILE SYSTEM          │ Read File [C0051]                                                          │
│                      │ Writes File [C0052]                                                        │
│ OPERATING SYSTEM     │ Registry::Query Registry Key [C0036.005]                                   │
│                      │ Registry::Query Registry Value [C0036.006]                                 │
│                      │ Registry::Set Registry Key [C0036.001]                                     │
│ PERSISTENCE          │ Hijack Execution Flow [F0015]                                              │
│ PROCESS              │ Suspend Thread [C0055]                                                     │
└──────────────────────┴────────────────────────────────────────────────────────────────────────────┘
┌──────────────────────────────────────────────────────┬───────────────────────────────────────────┐
│ Capability                                           │ Namespace                                 │
├──────────────────────────────────────────────────────┼───────────────────────────────────────────┤
│ receive data (7 matches)                             │ communication                             │
│ send data (3 matches)                                │ communication                             │
│ get system web proxy (4 matches)                     │ communication/http                        │
│ read HTTP header (7 matches)                         │ communication/http                        │
│ decode data using Base64 in .NET (2 matches)         │ data-manipulation/encoding/base64         │
│ encode data using Base64 (3 matches)                 │ data-manipulation/encoding/base64         │
│ decrypt data using AES via .NET (2 matches)          │ data-manipulation/encryption/aes          │
│ hash data with MD5                                   │ data-manipulation/hashing/md5             │
│ hash data using SHA256 (2 matches)                   │ data-manipulation/hashing/sha256          │
│ find data using regex in .NET (4 matches)            │ data-manipulation/regex                   │
│ query environment variable (2 matches)               │ host-interaction/environment-variable     │
│ enumerate drives                                     │ host-interaction/file-system              │
│ get common file path                                 │ host-interaction/file-system              │
│ check if file exists (2 matches)                     │ host-interaction/file-system/exists       │
│ read file in .NET                                    │ host-interaction/file-system/read         │
│ write file in .NET                                   │ host-interaction/file-system/write        │
│ get number of processors                             │ host-interaction/hardware/cpu             │
│ get disk information                                 │ host-interaction/hardware/storage         │
│ get disk size                                        │ host-interaction/hardware/storage         │
│ create new application domain in .NET                │ host-interaction/memory                   │
│ get domain information (3 matches)                   │ host-interaction/network/domain           │
│ get hostname (3 matches)                             │ host-interaction/os/hostname              │
│ get process image filename                           │ host-interaction/process                  │
│ enumerate processes (2 matches)                      │ host-interaction/process/list             │
│ find process by PID                                  │ host-interaction/process/list             │
│ query or enumerate registry key (2 matches)          │ host-interaction/registry                 │
│ query or enumerate registry value (2 matches)        │ host-interaction/registry                 │
│ set registry value                                   │ host-interaction/registry/create          │
│ get session user name (3 matches)                    │ host-interaction/session                  │
│ suspend thread (3 matches)                           │ host-interaction/thread/suspend           │
│ access WMI data in .NET (5 matches)                  │ host-interaction/wmi                      │
│ invoke .NET assembly method                          │ load-code/dotnet                          │
│ load .NET assembly                                   │ load-code/dotnet                          │
│ compiled to the .NET platform                        │ runtime/dotnet                            │
└──────────────────────────────────────────────────────┴───────────────────────────────────────────┘
```

### Обфускация

Для работы с .NET могут быть полезны:
- [Обфускаторы и деобфускаторы](https://github.com/NotPrab?tab=repositories) - относительно свежий список обфускаторов и деобфускаторов к ним
- [DnSpyEx](https://github.com/dnSpyEx) - поддерживаемый форк декомпилятора DnSpy
- [de4dotEx](https://github.com/GDATAAdvancedAnalytics/de4dotEx) - поддерживаемый форк деобфускатора de4dot

По идее весь челлендж заключался в том, чтобы распаковать с помощью de4dot, понять, как работает софт, и ответить на вопросы. Я как-то забыл проверить новые версии de4dot и использовал старую версию шестилетней давности без поддержки Obfuscar, поэтому деобфусцировал вручную.

Код логически поделён на три части:
- массив обфусцированных строк и код работы с ними
- предполагаемая точка входа
- основной код лоадера
![](Pasted%20image%2020261204153152.png)

Обфускация строк реализована следующим образом. В статическом конструкторе класса расположен массив байт (`4`), он будет дешифрован при первом обращении к любому члену класса:
```
static 2209CFE7-0EA6-4E89-9F88-808EBBE4FE7D()
{
	2209CFE7-0EA6-4E89-9F88-808EBBE4FE7D.5 = new string[158];
	2209CFE7-0EA6-4E89-9F88-808EBBE4FE7D.4 = new byte[]
	{
		236, 202, 220, 200, 194, 143, 201, 213, 193, 198,
		208, 213, 207, 200, 202, 246, 245, 253, 236, 238,
		...
		219, 211, 254, 215, 223, 224, 224, 235, 227, 250,
		241, 223, 195, 244, 244, 245, 225, 235, 238, 205,
	};
	
	for (int i = 0; i < 2209CFE7-0EA6-4E89-9F88-808EBBE4FE7D.4.Length; i++)
	{
		2209CFE7-0EA6-4E89-9F88-808EBBE4FE7D.4[i] = (byte)((int)2209CFE7-0EA6-4E89-9F88-808EBBE4FE7D.4[i] ^ i ^ 170);
	}
}
```

Далее в этом же классе расположено множество методов, каждый из которых возвращает отдельную расшифрованную строку. Оператор `??` осуществляет проверку на `null`, по сути проверяя, не была ли строка уже расшифрована ранее (массив `5` содержит все 158 строк). Метод `6` возвращает подстроку из дешифрованного массива и сохраняет её в массив `5`:
```
private static string 6(int A_0, int A_1, int A_2)
{
	string @string = Encoding.UTF8.GetString(2209CFE7-0EA6-4E89-9F88-808EBBE4FE7D.4, A_1, A_2);
	2209CFE7-0EA6-4E89-9F88-808EBBE4FE7D.5[A_0] = @string;
	return @string;
}
public static string \u00A0()
{
	return 2209CFE7-0EA6-4E89-9F88-808EBBE4FE7D.5[0] ?? 2209CFE7-0EA6-4E89-9F88-808EBBE4FE7D.6(0, 0, 15);
}
public static string \u1680()
{
	return 2209CFE7-0EA6-4E89-9F88-808EBBE4FE7D.5[1] ?? 2209CFE7-0EA6-4E89-9F88-808EBBE4FE7D.6(1, 15, 45);
}
```

В коде обфусцированные строки выглядят так:
```
internal static string \u1680()
{
	try
	{
	using (Process currentProcess = Process.GetCurrentProcess())
	{
		using (Process process = global::\u00A0.\u2001.\u00A0(currentProcess.Id))
		{
			if (process != null && process.ProcessName.ToLower().Contains(2209CFE7-0EA6-4E89-9F88-808EBBE4FE7D.\u206B()))
			{
				return 2209CFE7-0EA6-4E89-9F88-808EBBE4FE7D.\u206C() + process.ProcessName;
			}
		}
	}
	}
	catch (Exception ex)
	{
		return 2209CFE7-0EA6-4E89-9F88-808EBBE4FE7D.\u206D() + ex.Message;
	}
	return 2209CFE7-0EA6-4E89-9F88-808EBBE4FE7D.\u206E();
}
```

То есть:
- Все строки заменены на вызовы методов вида `\uXXXX()`
- При самом первом вызове любого метода неявно вызывается статический конструктор класса, который расшифровывает массив байт
- После чего метод вернёт дешифрованную строку

Статический конструктор (static constructor, в IL это `.cctor`) - это метод, который среда CLR выполняет один раз на тип для инициализации статического состояния. Его нельзя вызвать вручную, и у него нет параметров.

Каждый метод, возвращающий строку, начинается с обращения к статическому полю (`5[0] ?? 6(...)`). Первое такое обращение запускает статический конструктор. Он расшифровывает массив байт, и после этого метод `6` достаёт нужную подстроку.

В de4dot есть функционал ручной дешифровки строк. Идея в том, что обычно дешифрование строк реализует одна и та же функция. Поэтому можно загрузить сборку в память, вызвать эту функцию для каждой строки и в месте вызова подставить эту строку.
![](Pasted%20image%2020261204160200.png)

Но проблема в том, что в нашем коде 158 строк, поэтому нужно было бы вызывать 158 методов. Можно поступить иначе - вызвать метод дешифровки `6`, а потом уже заменить инструкции вызова методов на строки, то есть резолвить прокси вызовы. 
Наглядно, до эмуляции каждый метод-декриптор вызывает метод `6`:
![](Pasted%20image%2020261204160838.png)

Токен - это по сути номер функции в метаданных файла; для функции `6`:
```
.\de4dot-x64.exe C:\Users\user\Desktop\111\challenge --strtyp emulate --strtok 0x06000030
```
Результат после эмуляции, получили чистые строки в методах:
![](Pasted%20image%2020261204161428.png)
Теперь нужно просто убрать прокси-вызовы, то есть в коде вместо `smethod_x()` подставить строки. У меня нет глубоких знаний байткода и библиотек типа dnlib, я просто попросил [утку](https://duck.ai) написать код по примеру строки и примеру вызова (~~что мешало дать ему экзешник?~~) и получил рабочий код:
![](Pasted%20image%2020261204162124.png)

Получил готовый проект для MSVS:
![](Pasted%20image%2020261204162535.png)

### Основной функционал

- Приложение-хост `RuntimeBroker.exe` (не предоставлен в челлендже) с помощью техники `AppDomainManager hijacking` выполняет `RuntimeBroker.dll`.
- `RuntimeBroker.dll` (stage1) закрепляет `RuntimeBroker.exe` в системе, используя ключ реестра `HKCU\Run`, собирает информацию о системе, выгружает результат в репозиторий на GitHub, и с того же репозитория подтягивает ключ для расшифровки stage2.
- Stage2 (файл `RuntimeBrokerApi.dll`, также не предоставлен) лежит рядом с хостом, зашифрован AES.

В конфиге много хардкода, если токен умирает или репозиторий недоступен, срабатывает резервный канал для получения обновлённой конфигурации:
![](Pasted%20image%2020261205110601.png)

Основная логика:
- таймер на получение ключа и запуск stage2
- таймер на проверку ключа реестра
- взаимодействие с управляющим репозиторием - регистрация, получение ключа
- резервный канал через issues в стороннем репозитории
![](Pasted%20image%2020261207101548.png)

Детектирующая логика:
![](Pasted%20image%2020261207102226.png)

Лоадер работает в цикле, имеет два таймера: для запуска stage2 (каждые 63 секунды) и для персистентности (сначала каждые 120 секунд, далее раз в час).
![](Pasted%20image%2020261205021323.png)

### Execution

Точка входа расположена в отдельном классе и выглядит довольно необычно:
![](Pasted%20image%2020261205024914.png)

Выполнение Stage2 - расшифровка файла и запуск:
![](Pasted%20image%2020261205025046.png)

Интересный момент: у stage1 и stage2 одинаковая сигнатура метода (`InitializeNewDomain`). Но выполнение stage1 очень похоже на технику [Hijack Execution Flow: AppDomainManager](https://attack.mitre.org/techniques/T1574/014/), а stage2 - это обычный `Assembly.Load` + `Activator.CreateInstance` + `MethodInfo.Invoke`.

`AppDomainManager Hijacking` - что-то вроде sideload для .NET Framework приложений. Идея в том, что при запуске приложение подтягивает `.exe.config` файл, в котором могут быть переопределены параметры запуска, в частности менеджер домена приложения. Таким образом можно найти подписанное .NET Framework приложение, написать конфиг для него, положить рядом вредоносную сборку. При запуске получим sideload и выполнение в контексте подписанного приложения.

Если предположить, что для выполнения stage1 использовался `AppDomainManager Hijacking`, то по идее должен существовать легитимный подписанный файл `RuntimeBroker.exe`, написанный на .NET, и конфиг к нему. Однако в челлендже они не даны, ни в системе, ни в интернете подходящего файла я не нашёл.

Ознакомиться с техникой:
- [Hiding in Plain Sight with App Domain Manager Injection](https://www.huntress.com/blog/app-domain-manager-injection)
- [Operation PhantomCLR: Stealth Execution via AppDomain Hijacking and In-Memory .NET Abuse](https://www.cyfirma.com/research/operation-phantomclr-stealth-execution-via-appdomain-hijacking-and-in-memory-net-abuse/)
- [Detection: Windows Potential AppDomainManager Hijack Artifacts Creation](https://research.splunk.com/endpoint/be19b369-fd0c-42be-ae97-c10b6c01638f/)

А вообще механизм `AppDomain` любопытен тем, что мы можем создавать домен, загружать в него сборки, исполнять их и выгружать домен вместе с загруженным (`AppDomain.CreateDomain` и `AppDomain.Unload`). Например, какой-нибудь RAT с минимальным функционалом может иметь возможность подгрузить .NET‑сборку для дампа браузерных данных в новом домене, выполнить, получить данные, выгрузить. Это что-то вроде BOF для Cobalt Strike.

UDP: Решил погуглить [ресерч](https://unit42.paloaltonetworks.com/blinder-tunnel-targets-critical-infrastructure/), всё оказалось гораздо интереснее, но да, используется AppDomainManager Hijacking. В лабе выдан только `RuntimeBroker.dll`, нет никакой информации про хост `RuntimeBroker.exe` или stage2, их изучение не предполагалось.

### C2 and Exfiltration

Stage1 использует GitHub для эксфильтрации информации из системы и получения ключа для расшифровки stage2. В билде захардкожены никнейм владельца, имя репозитория для контроля и API ключ. Префиксом для файлов является 16‑символьный HWID, уникальный для каждой отдельной машины.
![](Pasted%20image%2020261207094205.png)

В начале работы в base64 упаковываются имя машины, домен и пользователь, `LOGONSERVER`, результаты всех проверок песочницы, статус персистентности и текущее время. Сохраняется в файл `{HWID}Inf.txt` - это разведка и отчёт о том, на что попал семпл.
![](Pasted%20image%2020261207091520.png)

`GetKeyFromC2` читает `{HWID}Lic.txt`. Если оператор положил туда правильную строку, машина получает ключ и расшифровывает файл stage2. Если там `"\n"` или файла нет - ключ пустой.
![](Pasted%20image%2020261207093746.png)

Ключ AES‑256 получается как SHA‑256 от строки ключа, а IV - это первые 16 байт того же хэша.
![](Pasted%20image%2020261207120937.png)

Таким образом оператор видит, какой хост заражён лоадером, исходя из `{HWID}Inf.txt`, и разрешает запуск stage2 путём добавления ключа в `{HWID}Lic.txt`.

Если очередной вызов `RegisterOnC2` завершился с исключением, софт активирует резервный канал. Запускается перебор issues в репозитории `Microsoft\vscode`, опубликованных сегодня; проверяются комментарии и пытается извлечь из HTML комментария скрытую конфигурацию: владельца репозитория, имя репозитория и API токен. Ключ расшифровки зависит от сегодняшней даты и HWID машины. Оператор, по сути, шифрует конфиг под конкретную жертву, зная её HWID из отчётов в `{HWID}Inf.txt`, и публикует его в нужный день.
![](Pasted%20image%2020261207121741.png)

### Persistence

Закрепление через ключ реестра, вызывается по таймеру каждый час:
![](Pasted%20image%2020261205024210.png)

### Stealth and Discovery

По части детектирования песочниц в целом всё стандартно: проверяются процессы, характерные для песочниц, железо; в основном используются запросы WMI через `ManagementObjectSearcher`:
![](Pasted%20image%2020261207103232.png)

Интересна техника антиэмуляции, основанная на двух идеях:
- эмуляция процессора медленнее, поэтому вызов десяти миллионов `Sqrt` может занять значительно больше времени, более 2 секунд;
- эмулятор может пропускать `sleep`‑инструкции, в этом случае `Stopwatch` не будет равен ожидаемой 1 секунде.
![](Pasted%20image%2020261205044644.png)

Результаты проверок отправляются оператору в файле `{HWID}Inf.txt`; сами по себе проверки не блокируют запуск - решение о выдаче ключа (запуске stage2) принимает оператор.

### MITRE and IOCs

| Тактика             | Техника                                                                    |
| ------------------- | -------------------------------------------------------------------------- |
| Execution           | T1574.014: Hijack Execution Flow / AppDomainManager                        |
| Persistence         | T1112: Modify Registry                                                     |
| Stealth             | T1140: Deobfuscate/Decode Files or Information                             |
|                     | T1036.003: Masquerading / Rename Legitimate Utilities                      |
|                     | T1027: Obfuscated Files or Information                                     |
|                     | T1620: Reflective Code Loading                                             |
| Discovery           | T1057: Process Discovery                                                   |
|                     | T1012: Query Registry                                                      |
|                     | T1082: System Information Discovery                                        |
|                     | T1033: System Owner/User Discovery                                         |
|                     | T1497.001: Virtualization/Sandbox Evasion / System Checks                  |
|                     | T1497.003: Virtualization/Sandbox Evasion / Time Based Checks              |
| Command and Control | T1071.001: Application Layer Protocol / Web Protocols                      |
|                     | T1132.001: Data Encoding / Standard Encoding                               |
|                     | T1102.002: Web Service / Bidirectional Communication                       |
|                     | T1102.001: Web Service / Dead Drop Resolver                                |
| Exfiltration        | T1567.001: Exfiltration Over Web Service / Exfiltration to Code Repository |

| Type          | IOC                                                                                                                             |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| Registry key  | `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`                                                                            |
| Value name    | `MicrosoftRuntime`                                                                                                              |
| Data          | `...\Local\Microsoft\RuntimeBrokers\RuntimeBroker.exe`                                                                          |
| Host path     | `%LOCALAPPDATA%\Microsoft\RuntimeBrokers\RuntimeBroker.exe`                                                                     |
| Stage2 path   | `%LOCALAPPDATA%\Microsoft\RuntimeBrokers\RuntimeBrokerApi.dll`                                                                  |
| Crashlog path | `%LOCALAPPDATA%\Microsoft\RuntimeBrokers\crashlog.txt`                                                                          |
| `PUT` `GET`   | `/repos/{owner}/{repo}/contents/{HWID}Inf\|Lic.txt`                                                                             |
| Header        | `Authorization: Token github_pat...`                                                                                            |
| User-agent    | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36 Edg/146.0.0.0` |