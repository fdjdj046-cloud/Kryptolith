# Kryptolith — подробное руководство пользователя и администратора

**Версия:** 1.0.0-rc.1 (Release Candidate)  
**Платформы:** Linux, Windows; аппаратный Root Provider — только Linux  
**Интерфейсы:** CLI, Kryptolith Studio (Qt 6), Rust/C SDK

> [!IMPORTANT]
> Kryptolith — экспериментальный Open Source-проект для защиты **своих, явно выбранных файлов** и исследования криптографии. Это руководство рассчитано на отдельную локальную лабораторию. Не используйте единственную копию важных документов. Не открывайте Managed-сервер в интернет. Физические TPM/HSM, независимый аудит и локальная проверка Windows для заявленного релиза ещё не подтверждены — актуальные сведения в [TEST_REPORT.md](../TEST_REPORT.md).

## Содержание

1. [Что можно делать и какой режим выбрать](#section-1)
2. [Установка и сборка Linux / Windows](#section-2)
3. [Offline: защитить и восстановить файл](#section-3)
4. [Kryptolith Studio: графический интерфейс](#section-4)
5. [Managed: подготовить локальный TLS-сервер](#section-5)
6. [Managed: защита файла, выдача и отзыв доступа](#section-6)
7. [KMS: роли, ротация ключей и аудит](#section-7)
8. [Резервное копирование и восстановление](#section-8)
9. [Hardware Root Provider](#section-9)
10. [Цифровые подписи и контроль целостности](#section-10)
11. [Offline и Online лицензии](#section-11)
12. [Привязка лицензии к устройству](#section-12)
13. [Secure Update Center: проверка релизного пакета](#section-13)
14. [SDK, форматы и архитектура проекта](#section-14)
15. [Диагностика, ограничения и правила безопасности](#section-15)

<a name="section-1"></a>
## 1. Что можно делать и какой режим выбрать

| Задача | Подсистема | Нужен сервер? |
|---|---|---|
| Защитить личный файл паролем | Offline | Нет |
| Защитить файл с управляемым доступом | Managed | Да, локальный |
| Разрешить другому пользователю расшифровать файл | Managed grant/revoke | Да |
| Проверить, изменился ли документ после подписания | Sign / Verify | Нет |
| Выдать проверяемое разрешение для своего приложения | Offline License | Нет |
| Проверять актуальность разрешения и отзывать его | Online License | Да |
| Проверять владение ключом устройства | Device Authorization | Зависит от типа лицензии |
| Управлять версиями серверных ключей | KMS | Для GUI/сетевого CLI — да |
| Защитить корневой ключ на диске аппаратным провайдером | Hardware Root Provider | Для запуска Managed |
| Проверить состав подписанного релизного пакета | Secure Update | Нет |

Три разные задачи — **конфиденциальность**, **целостность** и **авторизация**. Не путайте их:
- шифрование делает содержимое недоступным без соответствующего ключа;
- цифровая подпись позволяет проверить неизменность и происхождение от доверенного подписанта, но не скрывает содержимое;
- лицензия предоставляет подписанные claims (поля разрешения), а Online дополнительно проверяет состояние на сервере.

Файлы произвольного бинарного содержимого, включая ZIP, PDF, EXE, DLL и ELF, обрабатываются как последовательности байтов. Kryptolith не загружает исполняемые файлы в память для запуска, не создаёт упаковщики исполняемого кода и не меняет архитектуру программы. Для исходного приложения результатом будет обычный отдельный зашифрованный контейнер `.krypt`.

### Как устроено шифрование

Offline:

```text
Пароль пользователя + случайная соль
              |
           Argon2id
              |
     KEK (ключ обёртывания)
              |
      Защищает случайный DEK
              |
     XChaCha20-Poly1305 Secretstream
              |
       Новый контейнер .krypt
```

У каждого контейнера независимый случайный DEK. Пароль не является непосредственно ключом шифрования файла. Заголовок, метаданные, кадры потока и завершение потока имеют проверки целостности. Файл результата расшифрования публикуется только после успешной проверки полного потока. Метаданные оригинального имени не используются для автоматического выбора пути записи.

Managed:

```text
Локальный сервер (TLS 1.3, доверенный CA)
       root key -> KEK версии -> индивидуальный DEK
                                  |
                                  | авторизованный запрос
                                  v
                         Kryptolith Client
                                  |
                           .krypt контейнер
```

В Managed пароль Offline не используется: клиент получает ключ через авторизованный TLS-запрос. Исходный файл не загружается на сервер, но доверенный сервер может получить DEK. Наличие доступа к ключу или открытому файлу позволяет создать независимую копию, которую отзыв не уничтожит.

<a name="section-2"></a>
## 2. Установка и сборка Linux / Windows

### 2.1. Требования

- Git и Rust/Cargo. Для воспроизведения проверенной сборки используйте Rust **1.100.1**.
- Linux: компилятор C, make и обычные инструменты сборки; для Managed-лаборатории — OpenSSL.
- Windows: MSVC-вариант Rust и Visual Studio Build Tools с компонентом Desktop development with C++. Для Managed-лаборатории дополнительно нужен OpenSSL из проверенного источника.
- Для графического клиента — Python 3.10+ и PySide6 Essentials (версия закреплена в `apps/studio-qt/requirements.txt`; проверялся Python 3.12).
- Для запуска локальных интеграционных тестов: см. [инструкцию RC1](releasing-rc1.md).

Устанавливайте инструменты из официальных источников (например, [Rust](https://rustup.rs/)). Если вы не устанавливали Rust ранее, завершите установку и откройте новый терминал.

### 2.2. Linux

В терминале Bash:

```bash
git clone https://github.com/fdjdj046-cloud/Kryptolith.git
cd Kryptolith

rustc --version
cargo --version
cargo build --locked --release --workspace
cargo test --locked --workspace

./target/release/kryptolith --version
```

Если нужна Debug-сборка для разработки, выполните `cargo build --locked --workspace`. Далее вместо `target/release` используйте `target/debug`.

### 2.3. Windows (PowerShell)

```powershell
git clone https://github.com/fdjdj046-cloud/Kryptolith.git
Set-Location Kryptolith

rustc --version
cargo --version
cargo build --locked --release --workspace
cargo test --locked --workspace

.\target\release\kryptolith.exe --version
```

При ошибках native toolchain сначала проверьте установку MSVC/Windows SDK. Не отключайте системные защитные функции ради сборки. Наличие рецепта Windows CI не означает, что конкретная Windows-сборка или аппаратный провайдер уже прошли проверку.

### 2.4. Что появляется после сборки

| Программа (на Windows добавляется .exe) | Назначение |
|---|---|
| `kryptolith` | Offline, Managed и права доступа |
| `kryptolith-server` | Локальный TLS-сервис и администрирование |
| `kryptolith-sign` | Подпись, проверка и лицензии |
| `kryptolith-device` | Устройства и связанные с ними лицензии |
| `kryptolith-kms` | Состояние, ротация KEK и аудит |
| `kryptolith-update` | Подписанные релизные манифесты и staging |
| `libkryptolith_sdk.so` / `kryptolith_sdk.dll` | Нативная библиотека для GUI и C ABI |

У любой CLI-программы есть `--help`. Серверную команду и её аргументы следует перепроверять по справке своей сборки.

### 2.5. Подготовить независимую лабораторию

Все примеры ниже используют свежую рабочую папку **вне каталога Git**. Это помогает избежать случайной публикации ключей и тестовых файлов. В примерах подразумевается Bash на Linux, отдельные инструкции PowerShell показаны рядом.

Из корня проекта в Bash:

```bash
BIN="$(pwd)/target/release"
umask 077
LAB="$(mktemp -d "$HOME/kryptolith-lab.XXXXXX")"
printf 'Путь к лаборатории: %s\n' "$LAB"
cd "$LAB"
```

В PowerShell, из корня проекта:

```powershell
$Bin = (Resolve-Path .\target\release).Path
$Lab = Join-Path $env:LOCALAPPDATA ("KryptolithLab-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $Lab | Out-Null
Write-Host $Lab
Set-Location $Lab
```

На Windows ограничьте права доступа к папке своим аккаунтом. Сохраните путь к лаборатории; для второго терминала снова задайте `BIN`/`$Bin` и перейдите в существующую лабораторию. Переменные здесь содержат только пути, не секреты. Команды, создающие файлы и каталоги, предназначены для первого выполнения; для повторного эксперимента выбирайте **новые** выходные пути.

<a name="section-3"></a>
## 3. Offline: защитить и восстановить файл

**Вариант применения:** хранение зашифрованной копии тестового документа, архива или бинарного файла, который должен быть доступен без сервера.

### 3.1. Linux: первый полный цикл

В новой лаборатории:

```bash
printf 'My personal Kryptolith test\n' > sample.txt
"$BIN/kryptolith" encrypt sample.txt sample.txt.krypt
```

CLI запросит `Password:` и `Confirm password:`. Ввод не отображается. Для шифрования минимум 12 символов, но выбирайте более длинную уникальную случайную парольную фразу и храните её в защищённом месте. Никогда не передавайте пароль в командной строке или скрипте.

После `Success: ... Original preserved.` в папке есть две разные копии:
- `sample.txt` — неизменённый исходник;
- `sample.txt.krypt` — новый зашифрованный контейнер.

Расшифруйте отдельную копию:

```bash
"$BIN/kryptolith" decrypt sample.txt.krypt restored.txt
sha256sum sample.txt restored.txt
cmp sample.txt restored.txt && echo 'Files are identical'
```

Введите тот же пароль. Совпадающие хеши и успешный `cmp` подтверждают восстановление точных байтов. Хеши здесь используются для сравнения, а не для шифрования.

### 3.2. Windows: первый полный цикл

```powershell
Set-Content -Path sample.txt -Value "My personal Kryptolith test"
& "$Bin\kryptolith.exe" encrypt sample.txt sample.txt.krypt
& "$Bin\kryptolith.exe" decrypt sample.txt.krypt restored.txt
Get-FileHash sample.txt, restored.txt -Algorithm SHA256
```

Хеши обоих файлов должны совпасть. Если файл уже существует, используйте новое имя результата.

### 3.3. Что проверять при эксперименте

1. Введите ошибочный пароль при расшифровании в новый путь `wrong.txt`: должна быть ошибка, результат не должен быть опубликован.
2. Попробуйте расшифровать в уже существующий `restored.txt`: операция должна отказаться от перезаписи.
3. Создайте отдельную копию контейнера, измените один байт копии доверенным редактором и попробуйте расшифровать: изменение должно приводить к ошибке аутентификации. Исходный контейнер не трогайте.
4. Дополнительно сравните хеш исходника до и после операций.

> [!CAUTION]
> Потеря единственной парольной фразы и всех открытых резервных копий может сделать Offline-данные невосстановимыми. Нет сервера, мастер-пароля или аварийного обхода. Храните независимые резервные копии.

Один вызов — один явно выбранный обычный файл. Символические ссылки, директории и перезапись входного файла не поддерживаются; перемещение, рекурсивное шифрование каталогов, фоновое шифрование и удаление оригиналов не реализованы.

<a name="section-4"></a>
## 4. Kryptolith Studio: графический интерфейс

### 4.1. Запуск Qt-клиента

Команды выполняются из **корня проекта**, не из рабочей лаборатории. Не открывайте произвольную SDK DLL/SO из непроверенного каталога.

Linux:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r apps/studio-qt/requirements.txt
.venv/bin/python apps/studio-qt/studio.py --sdk target/release/libkryptolith_sdk.so
```

Windows:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r apps/studio-qt/requirements.txt
.\.venv\Scripts\python.exe apps/studio-qt/studio.py --sdk target/release/kryptolith_sdk.dll
```

Qt отвечает за формы и рабочие потоки, Rust — за криптографию, проверки и сетевые операции. Секреты вводятся в соответствующих полях; не вставляйте их в поля путей или журнал.

### 4.2. Основные разделы

**Файлы.** Выберите Offline, действие шифрования или расшифрования, исходный файл и новый путь результата в лаборатории; введите пароль. В Managed вместо Offline-пароля используется токен пользователя.

**Сервер.** После настройки лаборатории из раздела 5 укажите `https://127.0.0.1:8443`, путь к **ca.pem** и свой токен. Проверьте подключение и сверьте ID сервера.

**Управление доступом.** Выберите Managed-контейнер и получателя, затем «Выдать доступ», «Отозвать доступ», «Подтвердить Pending» или «Отозвать по ID». Изменения подтверждайте явно. Используйте ID пользователя, а не имя файла.

**Подпись и лицензии.** Создание ключа издателя, экспорт публичного ключа, подписание/проверка файла, выпуск и проверка разрешений. Online-регистрация/отзыв выполняются серверным CLI.

**Устройства.** Выбор провайдера и locator, создание лабораторного программного ключа, экспорт публичного документа и проверка связанной лицензии.

Индикатор работы показывает занятость, а не точный процент. Не закрывайте процесс принудительно во время записи: при неожиданном прекращении возможны временные файлы и неполные новые выходы. История интерфейса — журнал текущего сеанса, не криптографический серверный аудит.

### 4.3. Отдельные графические инструменты

Из корня проекта на Linux:

```bash
.venv/bin/python apps/studio-qt/kms_console.py --sdk target/release/libkryptolith_sdk.so
.venv/bin/python apps/studio-qt/update_center.py --sdk target/release/libkryptolith_sdk.so
```

Windows:

```powershell
.\.venv\Scripts\python.exe apps/studio-qt/kms_console.py --sdk target/release/kryptolith_sdk.dll
.\.venv\Scripts\python.exe apps/studio-qt/update_center.py --sdk target/release/kryptolith_sdk.dll
```

KMS Console использует отдельный токен operator/auditor. Update Center проверяет локальный подписанный пакет и создаёт staging после явного подтверждения, но не запускает его.

<a name="section-5"></a>
## 5. Managed: подготовить локальный TLS-сервер

**Вариант применения:** лабораторное совместное использование одного зашифрованного файла пользователями Alice и Bob на локальном компьютере.

Managed поддерживает только loopback. Нужен TLS 1.3, доверенный локальный CA и проверяемое имя/IP сертификата. Не отключайте проверку сертификатов, не используйте `-k`, не пробрасывайте порты и не добавляйте лабораторный CA в глобальное доверенное хранилище ОС.

### 5.1. Сертификаты (Linux)

В рабочей лаборатории, где таких файлов ещё нет:

```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 7 \
  -subj "/CN=Kryptolith local test CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout ca.key -out ca.pem

openssl req -newkey rsa:2048 -nodes \
  -subj "/CN=localhost" -keyout tls.key -out server.csr

printf 'basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature\n' > extensions.cnf

openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key \
  -CAcreateserial -days 7 -extfile extensions.cnf -out server.pem
```

Сертификаты действуют 7 дней только для теста. Опция `-nodes` создаёт незашифрованные приватные файлы — используйте отдельную закрытую папку и не применяйте такой CA за пределами этой лаборатории.

### 5.2. Сертификаты (Windows PowerShell)

При наличии доверенной сборки OpenSSL 3.x выполните в новой закрытой лаборатории те же операции:

```powershell
openssl req -x509 -newkey rsa:2048 -nodes -days 7 -subj "/CN=Kryptolith local test CA" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout ca.key -out ca.pem
openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" -keyout tls.key -out server.csr
@'
basicConstraints=critical,CA:FALSE
subjectAltName=DNS:localhost,IP:127.0.0.1
extendedKeyUsage=serverAuth
keyUsage=digitalSignature
'@ | Set-Content -Encoding ascii extensions.cnf
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 7 -extfile extensions.cnf -out server.pem
```

Каждая команда должна завершиться успешно. Если возникла ошибка, выясните причину, а не повторяйте генерацию поверх уже существующих ключей. Путь к `ca.pem` нужен клиенту; `ca.key` и `tls.key` остаются приватными.

### 5.3. Создать vault и двух пользователей

Linux:

```bash
"$BIN/kryptolith-server" init vault.sqlite vault.key
"$BIN/kryptolith-server" add-user vault.sqlite vault.key alice
"$BIN/kryptolith-server" add-user vault.sqlite vault.key bob
"$BIN/kryptolith-server" identity vault.sqlite vault.key
```

Windows:

```powershell
& "$Bin\kryptolith-server.exe" init vault.sqlite vault.key
& "$Bin\kryptolith-server.exe" add-user vault.sqlite vault.key alice
& "$Bin\kryptolith-server.exe" add-user vault.sqlite vault.key bob
& "$Bin\kryptolith-server.exe" identity vault.sqlite vault.key
```

- `vault.sqlite` — состояние пользователей, прав, ключей и аудита.
- `vault.key` — корневой секрет; доступ к нему должен быть ограничен локальным администратором.
- Каждая команда `add-user` выводит уникальный пользовательский токен один раз. Сохраните Alice и Bob отдельно, в защищённом менеджере секретов. Не публикуйте вывод терминала.
- `identity` выводит публичный server ID (32 шестнадцатеричных символа). Это не пароль и не TLS-отпечаток. Он связывает Managed-контейнеры с vault.

### 5.4. Запустить сервер

Linux:

```bash
"$BIN/kryptolith-server" serve vault.sqlite vault.key server.pem tls.key 127.0.0.1:8443
```

Windows:

```powershell
& "$Bin\kryptolith-server.exe" serve vault.sqlite vault.key server.pem tls.key 127.0.0.1:8443
```

Оставьте терминал открытым. Должно появиться сообщение о том, что сервер слушает указанный адрес. Если порт занят, выберите другой свободный loopback-порт и измените его во всех клиентских командах.

Во втором терминале задайте путь к `BIN`/`$Bin` и перейдите в **эту же** лабораторию. Проверить TLS без отправки токена можно командой:

```bash
curl --cacert ca.pem https://127.0.0.1:8443/health
```

В Windows используйте `curl.exe --cacert ca.pem https://127.0.0.1:8443/health`. Ожидается ответ `ok`. Если TLS-проверка не проходит, исправьте причины до любых других действий; не обходите проверку CA.

<a name="section-6"></a>
## 6. Managed: защита файла, выдача и отзыв доступа

### 6.1. Создать контейнер от Alice

Далее команды для Bash; для PowerShell вызов `"$BIN/kryptolith" ...` замените на `& "$Bin\kryptolith.exe" ...`. Префикс `$BIN` уже определён, пути файлов относительны к лаборатории.

```bash
printf 'Alice shared a laboratory document\n' > shared.txt
"$BIN/kryptolith" managed-encrypt https://127.0.0.1:8443 ca.pem shared.txt shared.krypt
```

На запрос `User token:` введите токен Alice. При успехе сохраните публичный Container ID из вывода. Исходный `shared.txt` сохраняется. Сервер хранит защищённый DEK, не содержимое файла.

```bash
"$BIN/kryptolith" managed-decrypt https://127.0.0.1:8443 ca.pem shared.krypt alice-copy.txt
cmp shared.txt alice-copy.txt
```

Введите токен Alice. Содержимое должно совпасть.

### 6.2. Проверить ограничения доступа и выдать право Bob

1. Проверьте Bob **до выдачи** доступа, введя его токен:

```bash
"$BIN/kryptolith" managed-decrypt https://127.0.0.1:8443 ca.pem shared.krypt denied-bob.txt
```

Ожидается отказ и отсутствие выходного файла.

2. Вернитесь к роли Alice. Введите **токен Alice** при выполнении:

```bash
"$BIN/kryptolith" grant https://127.0.0.1:8443 ca.pem shared.krypt bob
```

3. Теперь Bob может расшифровать тот же контейнер своим токеном:

```bash
"$BIN/kryptolith" managed-decrypt https://127.0.0.1:8443 ca.pem shared.krypt bob-copy.txt
cmp shared.txt bob-copy.txt
```

Права привязаны к контейнеру, а не к имени файла. Контейнер после grant/revoke не переписывается.

### 6.3. Отозвать право Bob

Alice выполняет:

```bash
"$BIN/kryptolith" revoke https://127.0.0.1:8443 ca.pem shared.krypt bob
```

Затем Bob со своим токеном пытается получить новую копию:

```bash
"$BIN/kryptolith" managed-decrypt https://127.0.0.1:8443 ca.pem shared.krypt denied-after-revoke.txt
```

Ожидается отказ. Старый `bob-copy.txt`, если он был создан, никуда не исчезает. Уже полученные ключи и открытые копии не отзываются. Alice сохраняет доступ.

### 6.4. Состояние Pending и ошибки сети

Если клиент создал контейнер, но не получил подтверждение commit, он сообщает ID и ошибку. Не удаляйте контейнер/исходник и не шифруйте впустую повторно. Владелец может восстановить Pending и проверить его содержимое, затем явно повторить подтверждение:

```bash
"$BIN/kryptolith" commit https://127.0.0.1:8443 ca.pem shared.krypt
```

Если контейнер недоступен, но сохранён его фактический 32-символьный ID, владелец может отозвать право по ID:

```bash
"$BIN/kryptolith" revoke-id https://127.0.0.1:8443 ca.pem CONTAINER_ID bob
```

Замените `CONTAINER_ID` реальным ID своего файла. Сервер проверяет владельца. Эта операция не удаляет DEK или файл.

При потере пользовательского токена локальный администратор может выдать новый (в отдельном терминале, с доверенными DB и root):

```bash
"$BIN/kryptolith-server" rotate-token vault.sqlite vault.key alice
```

Сохраните новый токен. Старый перестаёт авторизовывать будущие запросы; существующие открытые копии не удаляются.

<a name="section-7"></a>
## 7. KMS: роли, ротация ключей и аудит

**Вариант применения:** проверить отдельную административную роль и смену KEK, защищающего DEK уже существующих контейнеров.

### 7.1. Создать отдельные роли

В терминале администратора с тестовым vault:

```bash
"$BIN/kryptolith-server" kms-admin-add vault.sqlite vault.key ops operator
"$BIN/kryptolith-server" kms-admin-add vault.sqlite vault.key review auditor
```

Оба токена выводятся при создании. Это **не** токены Alice и Bob.

| Субъект | Доступ |
|---|---|
| Обычный пользователь | Собственные/разрешённые Managed-контейнеры |
| Operator | Статус KMS и операция ротации |
| Auditor | Статус и проверка журнала KMS |
| Локальный оператор vault | Администрирование ролей, backup, root provider |

Административные сервисные токены не служат для получения DEK через клиентский API.

### 7.2. Посмотреть статус

```bash
"$BIN/kryptolith-kms" status https://127.0.0.1:8443 ca.pem
```

Введите токен ops или review. Посмотрите активную версию KEK, число объектов, сведения о root provider и версии в хранилище. На новой БД активной обычно является версия 1.

### 7.3. Ротация KEK

Сначала проверьте резервное восстановление (раздел 8). В лаборатории с активной версией 1:

```bash
sha256sum shared.krypt
"$BIN/kryptolith-kms" rotate https://127.0.0.1:8443 ca.pem 1
"$BIN/kryptolith-kms" status https://127.0.0.1:8443 ca.pem
sha256sum shared.krypt
```

Введите token ops. Аргумент `1` — **ожидаемая текущая версия**, а не номер новой. Если активна другая версия, сначала проверьте status и используйте её фактическое значение. При конфликте или неопределённом результате не повторяйте вслепую.

При успехе DEK переупакованы новым KEK в транзакции SQLite. Хеш существующего `shared.krypt` должен остаться прежним. Alice может расшифровать файл в новый путь `after-rotation.txt`.

Ротация не меняет содержимое файла, root key, права, существующие резервные копии и ранее раскрытые DEK. Она не предназначена для отзыва доступа.

### 7.4. Аудит

```bash
"$BIN/kryptolith-kms" audit https://127.0.0.1:8443 ca.pem
```

Используйте токен review. Проверьте статус целостности цепочки событий. Контроль HMAC не защищает от полного отката БД или оператора, имеющего root key.

В KMS Console можно получить статус и аудит, а оператор может подтвердить ротацию через интерфейс. Не смешивайте роли; отказ в доступе у auditor при ротации является правильным поведением.

<a name="section-8"></a>
## 8. Резервное копирование и восстановление

**Вариант применения:** проверить, что старый Managed-контейнер продолжает расшифровываться после восстановленной копии vault.

### 8.1. Backup с паролем

Остановите сервер в его терминале (Ctrl+C), убедитесь, что все экземпляры vault остановлены. Храните независимые копии исходных данных.

```bash
"$BIN/kryptolith-server" kms-backup vault.sqlite vault.key snapshot.kbackup
```

Введите отдельную длинную уникальную парольную фразу резервной копии по запросу. Система проверяет SQLite, root и упакованные ключи, формирует зашифрованный согласованный snapshot. В экспериментальной версии установлен предел размера БД для backup — 64 MiB.

Восстановление только в **новый, не существующий** каталог:

```bash
"$BIN/kryptolith-server" kms-restore snapshot.kbackup recovery-check
"$BIN/kryptolith-server" root-status recovery-check/vault.sqlite recovery-check/vault.key
```

Сначала проверьте заведомо неправильный пароль в другом новом пути и убедитесь, что восстановление не опубликовано. Затем используйте правильный секрет, не изменяя исходный backup.

### 8.2. Проверить восстановленную копию

Не запускайте одновременно старый и восстановленный клон vault с одной идентичностью. При остановленном оригинале можно запустить копию на другом loopback-порту, используя тестовые TLS-файлы исходной лаборатории:

```bash
"$BIN/kryptolith-server" serve recovery-check/vault.sqlite recovery-check/vault.key server.pem tls.key 127.0.0.1:8444
```

Во втором терминале:

```bash
"$BIN/kryptolith" managed-decrypt https://127.0.0.1:8444 ca.pem shared.krypt recovered.txt
cmp shared.txt recovered.txt
```

Используйте токен Alice, **актуальный на момент snapshot**. После проверки остановите восстановленный сервер. Не переключайте рабочую систему на старый snapshot без анализа исторических прав, отозванных пользователей и лицензий.

### 8.3. Два независимых хранителя (2 из 2)

Для отдельного теста с остановленным программным vault:

```bash
"$BIN/kryptolith-server" kms-backup-quorum vault.sqlite vault.key quorum.kbackup custodian-a.kshare custodian-b.kshare
"$BIN/kryptolith-server" kms-restore-quorum quorum.kbackup quorum-check custodian-a.kshare custodian-b.kshare
```

В этом примере обе доли находятся рядом **только для проверки**. В реальной процедуре разные хранители должны контролировать разные доли, а зашифрованный backup хранится отдельно. Обе доли плюс backup необходимы для восстановления. Механизм — XOR-разделение случайного 256-битного пароля резервной копии; это не схема Шамира 2 из 3 и не обязательное согласие двух лиц на каждую операцию KMS. Потеря одной доли делает этот набор непригодным, поэтому заранее проверяйте схему хранения.

<a name="section-9"></a>
## 9. Hardware Root Provider

**Вариант применения:** экспериментально отделить секрет root от обычного файла на диске, используя заранее настроенный dedicated RSA-ключ доверенного TPM/PKCS#11-провайдера.

> [!WARNING]
> В RC1 этот слой аппаратно защищает **root на диске**. Работающий сервер получает открытый root в память. Это не полностью HSM-native KMS, не аттестация, не проверка наличия устройства во время работы и не защита от компрометации хоста. Реальные аппаратные устройства не подтверждены тестами. Root provider только Linux.

Не изменяйте рабочий TPM и не используйте ключи других приложений. Используйте отдельное тестовое устройство/ключ, штатные средства производителя и сначала прочитайте [спецификацию аппаратного root](hardware-root-v1.md).

### 9.1. Доверенная конфигурация

Формат PKCS#11-конфигурации (пример-заглушка, подставляются подтверждённые оператором значения):

```json
{
  "provider": "pkcs11",
  "module": "/absolute/trusted/provider.so",
  "slot": 7,
  "object_id": "0102",
  "expected_fingerprint": "<verified 64 lowercase hex characters>"
}
```

Для TPM:

```json
{
  "provider": "tpm2",
  "handle": "<verified persistent handle>",
  "expected_fingerprint": "<verified 64 lowercase hex characters>"
}
```

Сохраните конфигурацию вне Git в закрытой лаборатории, например `provider.json`. Выберите только свой предварительно проверенный провайдер. Не используйте PIN в JSON или параметрах. Пароль/идентификацию аппаратного ключа предоставляет штатный механизм доступа; PKCS#11 PIN запрашивается интерактивно.

Отдельные CLI-команды `hardware-pkcs11-id` и `hardware-tpm-id` позволяют сверить публичный идентификатор существующего ключа; параметры и ограничения описаны в аппаратной спецификации. Сообщённый модулем fingerprint сам по себе не подтверждает, что модуль или ключ безопасен.

### 9.2. Новое аппаратно привязанное хранилище

Для уже проверенной конфигурации, с новыми путями:

```bash
"$BIN/kryptolith-server" --hardware provider.json init hardware-vault.sqlite hardware-vault.kroot
"$BIN/kryptolith-server" --hardware provider.json root-status hardware-vault.sqlite hardware-vault.kroot
```

Файл `.kroot` — аппаратно защищённый envelope, не raw root. Выбирайте `--hardware provider.json` явно во всех поддерживаемых командах с таким хранилищем. При ошибке провайдера нет автоматического перехода на software.

Перед конвертацией существующего vault обязательны независимый backup, проверенное восстановление и остановка всех экземпляров сервера. Детальные условия и штатная команда `root-protect` описаны в [README](../README.md#v09-hardware-assisted-kms--recovery) и [спецификации](hardware-root-v1.md). Старый raw key автоматически не уничтожается; изменение provider не отзывает старые копии root.

<a name="section-10"></a>
## 10. Цифровые подписи и контроль целостности

**Вариант применения:** издатель подписывает свой документ, получатель независимо проверяет, не был ли он изменён.

Создайте тестовый ключ и документ:

```bash
printf 'Signed Kryptolith laboratory document\n' > signed-document.txt
"$BIN/kryptolith-sign" keygen issuer.kkey
"$BIN/kryptolith-sign" public issuer.kkey issuer.kpub
"$BIN/kryptolith-sign" sign signed-document.txt issuer.kkey signed-document.ksig
```

Введите пароль издателя в интерактивных запросах. `issuer.kkey` защищает приватный seed Ed25519; храните его и пароль отдельно от файлов распространяемого приложения.

Получателю передаются **только** файл, `.ksig` и заранее аутентифицированный `issuer.kpub`. Проверка:

```bash
"$BIN/kryptolith-sign" verify signed-document.txt signed-document.ksig issuer.kpub
```

Ожидается `Verified ... bytes`. Для отрицательного теста создайте изменённую копию документа под новым именем и попытайтесь проверить её с прежней подписью:

```bash
cp signed-document.txt changed-document.txt
printf 'changed\n' >> changed-document.txt
"$BIN/kryptolith-sign" verify changed-document.txt signed-document.ksig issuer.kpub
```

Должна быть ошибка. `.ksig` фиксирует подтверждённые подписью размер и дайджест SHA-256 исходника. Это не Authenticode, не проверка безопасности содержимого и не запрет редактирования файла. Публичный ключ из неизвестного сообщения нельзя считать доверенным без независимой сверки.

<a name="section-11"></a>
## 11. Offline и Online лицензии

**Вариант применения:** добавить к собственному приложению проверяемое разрешение для заранее определённых product и subject.

Используйте тестовый issuer из раздела 10. В этих примерах product — `demo-app`, subject — `alice`. В коде реального проверяющего приложения ожидаемые значения должны определяться собственной доверенной политикой, а не читаться без проверки из предъявленной лицензии.

### 11.1. Offline

```bash
"$BIN/kryptolith-sign" issue-offline issuer.kkey offline.klic demo-app alice 30
"$BIN/kryptolith-sign" verify-offline offline.klic issuer.kpub demo-app alice
```

При выпуске вводится пароль issuer; `30` — срок в днях (допустимо 1–366). При проверке нужен только доверенный публичный ключ. Успех означает проверку подписи, claims и срока. Проверьте отрицательный сценарий с другим subject:

```bash
"$BIN/kryptolith-sign" verify-offline offline.klic issuer.kpub demo-app bob
```

Ожидается отказ. Offline не удостоверяет личность пользователя только по строке `alice`, полагается на локальные часы и не получает удалённый отзыв. Не используйте это как неподдающийся модификации механизм DRM.

### 11.2. Online

Используйте локальный сервер раздела 5 и существующего пользователя Alice. Получите ID именно этого vault:

```bash
"$BIN/kryptolith-server" identity vault.sqlite vault.key
```

Замените `SERVER_ID` результатом предыдущей команды:

```bash
"$BIN/kryptolith-sign" issue-online issuer.kkey online.klic demo-app alice 30 SERVER_ID
"$BIN/kryptolith-server" license-register vault.sqlite vault.key online.klic issuer.kpub
"$BIN/kryptolith-sign" verify-online online.klic issuer.kpub demo-app alice https://127.0.0.1:8443 ca.pem
```

Серверная регистрация требует доступ к DB и root. Выдающий issuer и локальный регистратор — разные роли, даже если в лаборатории их выполняет один человек. В последней команде вводится токен Alice. Проверка Online требует подписанного документа, верного серверного ID, токена пользователя и актуального зарегистрированного статуса.

Сохраните фактический License ID (32 hex) из вывода регистрации. Для отрицательного теста локальный администратор отзывает эту тестовую лицензию:

```bash
"$BIN/kryptolith-server" license-revoke vault.sqlite vault.key LICENSE_ID
```

Повторная Online-проверка должна отказать. При недоступности сервера Online не становится Offline. Для продления выпускать новое разрешение с новым ID и заново регистрировать его по доверенной политике.

<a name="section-12"></a>
## 12. Привязка лицензии к устройству

Привязка означает, что при проверке лицензии необходимо подтвердить владение соответствующим устройству приватным ключом. Это не серийный номер, не аппаратный отпечаток компьютера и не доказательство наличия физического TPM.

### 12.1. Безопасный программный лабораторный вариант

```bash
"$BIN/kryptolith-device" keygen lab-device.kdkey
"$BIN/kryptolith-device" export software lab-device.kdkey lab-device.kdev
"$BIN/kryptolith-device" issue-offline issuer.kkey lab-device.kdev bound-offline.klic demo-app alice 30
"$BIN/kryptolith-device" verify-offline bound-offline.klic issuer.kpub demo-app alice software lab-device.kdkey
```

Приватный `.kdkey` защищён отдельным паролем устройства, `.kdev` содержит публичный документ. Пароли устройства и issuer вводятся по отдельным запросам. Копируемый программный ключ с паролем может воспроизвести тот же ID, поэтому это лабораторное подтверждение владения ключом.

### 12.2. Online-лицензия для зарегистрированного устройства

При существующем пользователе Alice:

```bash
"$BIN/kryptolith-server" device-register vault.sqlite vault.key alice lab-device.kdev
"$BIN/kryptolith-server" identity vault.sqlite vault.key
```

Снова замените `SERVER_ID` фактическим ID своего тестового vault:

```bash
"$BIN/kryptolith-device" issue-online issuer.kkey lab-device.kdev bound-online.klic demo-app alice 30 SERVER_ID
"$BIN/kryptolith-server" license-register vault.sqlite vault.key bound-online.klic issuer.kpub
"$BIN/kryptolith-device" verify-online bound-online.klic issuer.kpub demo-app alice software lab-device.kdkey https://127.0.0.1:8443 ca.pem
```

При проверке устройство подписывает одноразовый challenge сервера, который проверяет подпись и актуальные права. Используйте верный пароль устройства и токен Alice.

```bash
"$BIN/kryptolith-server" device-list vault.sqlite vault.key
```

При необходимости отзовите только собственное лабораторное устройство по его фактическому Device ID (64 hex):

```bash
"$BIN/kryptolith-server" device-revoke vault.sqlite vault.key DEVICE_ID
```

Отзыв постоянен и влияет на последующие Online-проверки. Уже выданная Offline-лицензия не получает удалённый отзыв. Для hardware device providers `windows-tpm` / `linux-tpm` см. [Device v1](device-v1.md). Они не подтверждены на настоящем TPM; не используйте чужие ключи и не ослабляйте аппаратную политику ради эксперимента. Не путайте Device Provider (proof of possession) и Hardware Root Provider (защита KMS root).

<a name="section-13"></a>
## 13. Secure Update Center: проверка релизного пакета

**Вариант применения:** испытать подписи 2 из 3, точный список файлов и локальную проверку версии. В этом примере payload — **безопасный текстовый файл**, не программа и не реальный релиз Kryptolith.

### 13.1. Создать ключи лабораторных подписантов

```bash
"$BIN/kryptolith-update" keygen signer-a.krelkey
"$BIN/kryptolith-update" public signer-a.krelkey signer-a.krelpub
"$BIN/kryptolith-update" fingerprint signer-a.krelpub

"$BIN/kryptolith-update" keygen signer-b.krelkey
"$BIN/kryptolith-update" public signer-b.krelkey signer-b.krelpub
"$BIN/kryptolith-update" fingerprint signer-b.krelpub

"$BIN/kryptolith-update" keygen signer-c.krelkey
"$BIN/kryptolith-update" public signer-c.krelkey signer-c.krelpub
"$BIN/kryptolith-update" fingerprint signer-c.krelpub
```

Для проверки на одном ПК это три синтетических подписанта; в настоящей процедуре закрытые ключи разных подписантов должны быть независимыми, храниться отдельно и не передаваться получателю.

### 13.2. Подготовить доверие и пакет

После независимой сверки трёх публичных ключей:

```bash
"$BIN/kryptolith-update" init update-trust.sqlite client 0.0.1 1 signer-a.krelpub signer-b.krelpub signer-c.krelpub
"$BIN/kryptolith-update" status update-trust.sqlite

mkdir fixture-payload
printf 'Synthetic release test only\n' > fixture-payload/readme.txt
ISSUED=$(date -u +%s)
EXPIRES=$((ISSUED + 3600))
"$BIN/kryptolith-update" prepare fixture-payload fixture.kmanifest client-linux-x86_64 0.0.2 2 "$ISSUED" "$EXPIRES"
```

Пример target для Linux x86_64. На другом поддерживаемом хосте укажите его фактическую платформу, например `client-windows-x86_64`. Для Windows получите Unix UTC timestamps через `[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()`. Роль server использует отдельное trust-состояние. Манифест содержит строго числовую версию, последовательный номер, период действия, точные имена, размеры и SHA-256.

Версия кода RC1 имеет SemVer `1.0.0-rc.1`, а существующий формат update допускает только числовой триплет. Это демонстрационные версии, **не маркировка RC1 как stable 1.0.0**.

### 13.3. Два подписанта и проверка получателем

Подписанты независимо сверяют весь manifest и соответствующие файлы:

```bash
"$BIN/kryptolith-update" sign fixture.kmanifest fixture-payload signer-a.krelkey signer-a.krsig
"$BIN/kryptolith-update" sign fixture.kmanifest fixture-payload signer-b.krelkey signer-b.krsig

"$BIN/kryptolith-update" check update-trust.sqlite fixture.kmanifest fixture-payload signer-a.krsig signer-b.krsig
"$BIN/kryptolith-update" stage update-trust.sqlite fixture.kmanifest fixture-payload staged-fixture signer-a.krsig signer-b.krsig
"$BIN/kryptolith-update" verify-staged update-trust.sqlite staged-fixture
```

Ожидается успешная проверка двумя разными доверенными подписями. Каталог `staged-fixture` создаётся отдельно. Повторное принятие той же версии/номера должно отклоняться. Изменённый файл, неизвестный подписант, недостаточный порог, чужая платформа, истёкший manifest или неподходящая версия должны отклоняться. После ошибки staging сначала проверьте `status` и `verify-staged`; не запускайте содержимое.

В Qt Update Center укажите trust.sqlite, manifest, payload и файлы подписей. Сначала «Проверить», затем при успешном результате явное подтверждение staging. Всё остаётся локальной проверкой и подготовкой, без загрузки, установки, запуска программ или замены работающего Kryptolith.

<a name="section-14"></a>
## 14. SDK, форматы и архитектура проекта

### 14.1. Интеграция в своё приложение

Rust-приложения могут использовать узкие API из крейтов `kryptolith-core`, `kryptolith-integrity`, `kryptolith-protocol` и `kryptolith-device`. Для C/C++ доступен C ABI, описанный в [kryptolith.h](../crates/kryptolith-sdk/include/kryptolith.h). Перед вызовом сверяйте версию ABI, проверяйте код возврата и не продолжайте действие после отказа проверки. Параметры продукта, субъекта и доверенного публичного ключа должны задаваться самим приложением.

Пример из [examples/verify_license.c](../examples/verify_license.c) для проверенной Linux-сборки из корня проекта. Убедитесь, что переменная LAB указывает на вашу внешнюю лабораторию, а файла verify-demo в ней ещё нет:

```bash
cc -std=c11 -I crates/kryptolith-sdk/include examples/verify_license.c \
  -L target/release -lkryptolith_sdk -Wl,-rpath,"$PWD/target/release" -o "$LAB/verify-demo"
"$LAB/verify-demo" "$LAB/offline.klic" "$LAB/issuer.kpub" demo-app alice
```

Пример компилирует существующий C-код проверки, не запускает содержимое зашифрованного файла. Выберите новый личный путь для бинарника, если такой уже существует. В реальной интеграции размещайте SDK в доверенном каталоге и храните ожидаемую политику и публичные ключи отдельно от входных лицензий. Локальный проверяющий код можно модифицировать, поэтому нельзя гарантировать абсолютную защиту от реверса.

### 14.2. Форматы данных

| Файл | Назначение | Как обращаться |
|---|---|---|
| `.krypt` | Offline/Managed контейнер | Хранить отдельно от ключей/паролей |
| `vault.sqlite` | Данные авторизации/KMS | Приватно и согласованно резервировать |
| `vault.key` | Raw root key | Строго приватный |
| `.kroot` | Аппаратный root envelope | Не заменять на обычный ключ |
| `.kbackup` | Зашифрованный snapshot vault | Отдельное защищённое хранение |
| `.kshare` | Доля секрета восстановления | Независимый хранитель |
| `.kkey` / `.kpub` | Закрытый/открытый ключ издателя | Закрытый не распространять; открытый аутентифицировать |
| `.ksig` | Подпись одного файла | Передавать с точными исходными байтами |
| `.klic` | Подписанные claims разрешения | Не считать скрытым секретом или шифрованием |
| `.kdkey` / `.kdev` | Приватный software device key / публичный документ | Приватный ключ не передавать |
| `.krelkey` / `.krelpub` | Ключи подписи релизов | Раздельно от ключа издателя лицензий |
| `.kmanifest` / `.krsig` | Манифест релиза и подпись | Проверять с закреплёнными release keys |
| `ca.pem` / `server.pem` | Публичные сертификаты лаборатории | Аутентифицировать CA |
| `ca.key` / `tls.key` | Приватные ключи TLS | Не передавать клиенту и не публиковать |

### 14.3. Где искать реализацию

| Компонент | Путь |
|---|---|
| Формат контейнера | [kryptolith-format](../crates/kryptolith-format/) |
| Сторонние криптографические примитивы и Rust API | [kryptolith-crypto](../crates/kryptolith-crypto/) |
| Потоковое шифрование и работа с файлами | [kryptolith-core](../crates/kryptolith-core/) |
| Транспорт и Managed-клиент | [kryptolith-protocol](../crates/kryptolith-protocol/) |
| SQLite, права доступа, KMS/backup | [kryptolith-server](../crates/kryptolith-server/) |
| Подпись / лицензии | [kryptolith-integrity](../crates/kryptolith-integrity/) |
| Провайдеры авторизации устройств | [kryptolith-device](../crates/kryptolith-device/) |
| Аппаратный root | [kryptolith-hwroot](../crates/kryptolith-hwroot/) |
| Верификация релизов | [kryptolith-update](../crates/kryptolith-update/) |
| Qt 6 | [apps/studio-qt](../apps/studio-qt/) |
| Интеграционные сценарии | [tests](../tests/) |

<a name="section-15"></a>
## 15. Диагностика, ограничения и правила безопасности

| Симптом | Что проверить |
|---|---|
| Команда не найдена | Сборка `cargo build --locked --release --workspace`, путь к target, суффикс .exe |
| Ошибка SDK ABI / не загружается GUI | Соответствие SDK версии приложения, правильный абсолютный путь и архитектура ОС; зависимости Qt |
| Ошибка «output already exists» | Создайте новое имя результата; это защита от перезаписи |
| Ошибка аутентификации Offline | Пароль, точный контейнер, размер и независимая резервная копия |
| TLS connection failed | Запущен ли локальный сервер, совпадает ли порт, актуальны ли сертификаты, выбран ли именно CA, соответствует ли IP SAN |
| Managed 401 | Верный активный токен; пользовательский или административный тип токена |
| Managed 403 / 404 | Право доступа, владелец, регистрация, статус отзыва, корректный ID; не пытайтесь обойти отказ |
| Конфликт ротации KMS | Проверьте активную версию через status и журнал |
| Ошибка публикации backup / restore | Новый путь, свободное место, исходная БД/root, пароль; не перезаписывайте повреждённое хранилище |
| Provider mismatch | Сверьте доверенный конфиг, существующий ключ и DB/envelope; программного fallback нет |
| License denied | Подпись, доверенный issuer, ожидаемые claims, срок; Online — регистрация, доступность сервера, пользователь и статус устройства |
| Rejected release | Доверенные release keys, порог, target, срок, версия/номер, точный список файлов и хеши; не сбрасывайте trust DB для обхода |

### Не публикуйте

Приватные ключи, токены, пароли, SQLite-хранилища, резервные копии, recovery shares, TPM-контексты и конфигурации с локальными закрытыми путями. Git ignore — дополнительная предосторожность, не автоматический фильтр всех секретов. Перед публикацией проверяйте staged файлы и историю Git.

### Что проект не гарантирует

- Защиту от администратора или заражённого компьютера, чтения runtime memory, замены собственного проверяющего кода.
- Абсолютную невзламываемость паролей, возможность отзыва уже полученных открытых файлов/DEK, полное уничтожение старых копий.
- Надёжность удалённого production-сервера, универсальную воспроизводимость, rollback-proof SQLite, безопасную системную дату, доказанное аппаратное происхождение ключей.
- Автоматический запуск, инъекцию, самораспаковку EXE, работу в скрытом фоне или массовое шифрование. Исходник всегда должен оставаться доступен владельцу.

Криптографические операции должны оставаться безопасными при известном противнику алгоритме и открытом коде; они не делают запущенный хост или проверяющий код недоступным исследователю.

**Дальнейшее чтение:**

- [Модель угроз RC1](threat-model-v1.0-rc1.md)
- [Тестирование и ограничения](../TEST_REPORT.md)
- [Политика безопасности](../SECURITY.md)
- [Спецификация контейнера](container-v1.md), [Managed](managed-v1.md), [KMS](kms-v1.md)
- [Подписи и лицензии](integrity-license-v1.md), [устройства](device-v1.md), [hardware root](hardware-root-v1.md)
- [Secure Update](update-v1.md), [сборка и выпуск RC1](releasing-rc1.md)

---

Kryptolith — Apache-2.0. Используйте в контролируемой лаборатории, на собственных файлах, с независимыми копиями и проверенным восстановлением.
