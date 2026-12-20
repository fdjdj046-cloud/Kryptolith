# KRYPTOLITH 1.0.0 — Research Release (experimental)

Графический клиент Qt 6 поверх криптографического ядра Rust и локального Server–Client прототипа. Защита **одного явно выбранного файла** с независимым выходным контейнером и сохранением оригинала. Offline v0.2 совместим; Managed v0.3 получает отдельный ключ файла от локального сервера. Нет рекурсивных операций, фонового шифрования, перезаписи, удаления оригиналов, автоматического запуска EXE/DLL/ELF или постоянного блокирования владельца.

**Внимание:** не использовать для единственной копии важных файлов. Система не проходила независимого аудита. Управляемый сервер — доверенная сторона, способен получить DEK. Копии ранее выданных ключей/открытых файлов нельзя отозвать. Сервер v1.0 сохраняет ограничения v0.3 и слушает только loopback; удалённое развёртывание не поддерживается.

**[Подробное руководство пользователя и администратора (RU)](docs/USAGE_RU.md)** — пошаговые сценарии CLI, GUI, Managed, KMS, лицензирования и восстановления.

## v1.0: hardening, verification and open-source research release

Kryptolith — experimental Rust + Qt 6 local file encryption and integrity
research project (Apache-2.0). Explicit one-file operations, no overwrite or
original deletion. Managed service is loopback-only, TLS 1.3. Nothing is
executed from containers or staged release packages.

**Релиз 1.0.0 — экспериментальный, не аттестован для продакшена.** Новые проверки не меняют
форматы контейнеров, профили KDF, базы и криптографические wire-протоколы.
- Выделенные 64 MiB рабочей области Argon2id теперь очищаются через Zeroize;
  устранён дополнительный буфер открытого исходного файла при шифровании.
- SQLite quick_check и foreign_key_check при открытии, миграции и резервном
  копировании/восстановлении; отклоняются очевидные символические ссылки.
- Детерминированные мутации парсеров, тесты повреждённых БД/backup
  и некорректных запросов к локальному HTTP API.
- Инвентаризация зависимостей [SBOM](security/sbom.cdx.json), проверка хешей
  crate-архивов, CI RustSec и независимые Release-сборки.
- [Модель угроз](docs/threat-model-v1.0-rc1.md),
  [сборка и проверки](docs/releasing-rc1.md),
  [результаты тестов и ограничения](TEST_REPORT.md), [политика безопасности](SECURITY.md).

Быстрая проверка: `cargo test --locked --workspace -- --nocapture`;
сборка: `cargo build --locked --release --workspace`.
README ниже сохраняет рабочие инструкции по прежним подсистемам.
Публикация исходного кода 1.0.0 выполняется только после успешных проверок CI. Это не подписанный пороговыми ключами пакет обновления и не автоустановщик.

### Исправления перед выпуском

- Обновлены libsodium-sys-stable до 1.24.8, zip до 9.10.0, rusqlite до 0.41.1 с libsqlite3-sys 0.39.1 и zeroize до 1.9.2.
- Удалён неподдерживаемый rustls-pemfile; PEM читается через rustls-pki-types.
- В Linux CI добавлены системные библиотеки для Qt 6. Публикация релиза зависит от тестов Linux/Windows, сравнения независимых сборок и RustSec.
- Актуальное состояние проверок: [GitHub Actions](../../actions).

## v0.9: Hardware-assisted KMS + recovery

Новый серверный слой Root Protector: обычный 32-байтный root-файл (совместимость) либо аппаратно защищённый root-envelope `.kroot`, явно выбранный при запуске. Поддержка Linux TPM 2.0 и нативного интерфейса PKCS#11 (v2.40/совместимый v3). Закрытый RSA-ключ остаётся у провайдера; секрет KMS защищён в покое, но после авторизованного раскрытия **находится в памяти Rust-сервера**. Это не HSM-native KEK/DEK-операции и не защита от компрометации запущенного сервера. Не утверждаем факт физического аппаратного происхождения только на основе публичных атрибутов.

Физические TPM/HSM в тестовом окружении отсутствуют. PKCS#11 проверен настоящим C ABI с тестовым программным RSA-модулем OpenSSL; TPM — компиляция, проверка публичной структуры, отказ при недоступном устройстве. Все аппаратные сценарии ниже требуют отдельно проверенной конфигурации реального устройства; на Windows аппаратный root provider пока отсутствует (software-режим прежний).

### 1. Доверенный provider config (локально, не из недоверенного пакета)

Создайте dedicated RSA-ключ с помощью штатных средств производителя HSM/TPM, не используя единственную копию важного ключа. Kryptolith **не инициализирует, не модифицирует и не удаляет объекты устройства**. Для PKCS#11 требуется RSA 2048/3072/4096, exponent 65537, два объекта с одинаковым CKA_ID, CKA_LOCAL / CKA_SENSITIVE / CKA_ALWAYS_SENSITIVE / CKA_NEVER_EXTRACTABLE true, CKA_EXTRACTABLE false, публичный encrypt / закрытый decrypt, OAEP SHA-256 + MGF1 SHA-256. Конкретный модуль, slot ID, CKA_ID и fingerprint задаются явно. Абсолютный путь должен указывать на доверенную библиотеку, не symlink. Код модуля загружается в процесс сервера: никогда не используйте библиотеку из непроверенного файла. PIN запрашивается интерактивно, не в JSON или аргументах.

```sh
# Только чтение идентификатора существующего ключа; сверьте независимо
target/debug/kryptolith-server hardware-pkcs11-id /absolute/trusted/module.so 7 0102
target/debug/kryptolith-server hardware-tpm-id 0x81000001
```

Пример структуры отдельного защищённого `provider.json` для PKCS#11 (подставьте **сверенные реальные** значения):
```json
{
  "provider": "pkcs11",
  "module": "/absolute/trusted/module.so",
  "slot": 7,
  "object_id": "0102",
  "expected_fingerprint": "<64 lowercase hex characters>"
}
```
TPM:
```json
{
  "provider": "tpm2",
  "handle": "0x81000001",
  "expected_fingerprint": "<64 lowercase hex characters>"
}
```

TPM-адаптер Linux использует /dev/tpmrm0 и фиксированные /usr/bin/tpm2_readpublic, tpm2_rsaencrypt, tpm2_rsadecrypt. Требуется предварительно подготовленный persistent RSA OAEP SHA-256 decrypt-only объект, fixedTPM/fixedParent/sensitiveDataOrigin, без restricted/sign, с exponent 65537. Проверяются SHA-256 TPMT_PUBLIC и Name; используется сверенный serialized handle. v0.9 поддерживает доступный объект с пустым auth; ограничьте доступ ОС к TPM, не считайте это PCR-bound sealing или аттестацией. Неподдерживаемая policy/auth приводит к отказу. Не ослабляйте реальную TPM-политику ради эксперимента на важном устройстве.

### 2. Новый vault либо явная конвертация

Перед конвертацией обязательно остановите **все** старые и новые серверные процессы, создайте проверенную резервную копию. В этом примере только тестовые пути.

```sh
# Новый аппаратно защищённый vault, без raw root-файла
target/debug/kryptolith-server --hardware provider.json init vault.sqlite vault.kroot

# ИЛИ конвертация существующей KMS-БД версии 0.7/0.8, с новым envelope
target/debug/kryptolith-server --hardware provider.json root-protect vault.sqlite vault.key vault.kroot
target/debug/kryptolith-server --hardware provider.json root-status vault.sqlite vault.kroot
```

После root-protect проверяется round trip, затем сохраняется политика provider/fingerprint в БД, изменяется root verifier; старый обычный root-файл и старые бинарники отказываются открывать новую БД. Исходный raw-файл **не удаляется**: защитите его отдельно, проверив recovery. Уже полученные копии ключей и старые резервные копии не отзываются. Процесс, запущенный до конвертации, может сохранить старый секрет в памяти.

Дальше для любой поддерживаемой команды, принимающей DB + root, указывайте явный префикс:
```sh
target/debug/kryptolith-server --hardware provider.json add-user vault.sqlite vault.kroot alice
target/debug/kryptolith-server --hardware provider.json serve vault.sqlite vault.kroot server.pem tls.key 127.0.0.1:8443
```

KMS Console теперь отображает проверенный при запуске provider и его публичную fingerprint. Это **не** мониторинг присутствия устройства в реальном времени. Отключение устройства после запуска не стирает root в памяти.

### 3. Аварийное восстановление с двумя хранителями

Используется KLTBKP01 из v0.7, но пароль резервной копии генерируется случайно (256 бит) и разделяется на две доли методом XOR 2 из 2. Два файла `.kshare` нужно хранить у независимых хранителей, отдельно от зашифрованного backup. Не передавайте доли по обычной переписке. Обе доли обязательны; потеря одной делает этот backup недоступным. Если одна скомпрометирована — создайте новый набор, это не отменяет старых копий. Процесс восстановления получает обе доли, а оператор с обеими долями и backup имеет доступ к секрету KMS.

```sh
# Три новых пути, желательно в отдельных защищённых каталогах
target/debug/kryptolith-server --hardware provider.json kms-backup-quorum vault.sqlite vault.kroot vault.kbackup custodian-a.kshare custodian-b.kshare

# Другая предварительно проверенная TPM/HSM-конфигурация, новая директория:
target/debug/kryptolith-server --hardware new-provider.json kms-restore-quorum vault.kbackup recovered custodian-a.kshare custodian-b.kshare
target/debug/kryptolith-server --hardware new-provider.json root-status recovered/vault.sqlite recovered/vault.kroot
```

В восстановленном hardware vault создаются `vault.sqlite` и `vault.kroot`, raw `vault.key` не создаётся. Обычная команда kms-restore из password backup также поддерживает явную hardware-конфигурацию назначения; защищённая копия не восстанавливается в software по умолчанию. Все проверки до создания каталога, кроме обращения к новому аппаратному ключу и записи; сбой записи может оставить неполные новые выходы, исходники никогда не перезаписываются. Проверяйте восстановление из копий в изоляции и пересматривайте права/отзывы: snapshots восстанавливают старое состояние. Не запускать одновременно клоны одного vault.

Модель угроз, формат envelope и recovery, ограничения интерфейса: [docs/hardware-root-v1.md](docs/hardware-root-v1.md).

## v0.8: Secure Update System

Отдельное Rust-ядро и инструменты для проверки и ручной подготовки подписанных релизов клиента и сервера. **Не загрузчик, не установщик:** система не скачивает и не запускает код, не заменяет работающие EXE/ELF/DLL/скрипты, не меняет службы и не удаляет старые файлы. Состояние «принятая версия» относится к проверенному staging-пакету, а не к уже установленной программе.

Три разных offline Ed25519-ключа релизов, порог **2 из 3**. Это самостоятельные ключи, несовместимые с лицензиями/подписями файлов и KMS. Манифест содержит продукт, конкретную платформу/компонент, числовую версию, монотонный номер, UTC-время выпуска и истечения, точный список файлов, их размеры и SHA-256. Установите первоначальные ключи доверия и нижние границы версии/номера только из независимо проверенного источника. Состояние доверия хранится в отдельной SQLite БД — защищайте её правами ОС и не восстанавливайте старую копию как текущую.

### Пример локального лабораторного цикла (Linux)

На независимых доверенных машинах сформируйте три release-key пары (повторить с именами author2/author3), а затем распространяйте **только публичные ключи и отпечатки**:
```sh
target/debug/kryptolith-update keygen author1.krelkey
target/debug/kryptolith-update public author1.krelkey author1.krelpub
target/debug/kryptolith-update fingerprint author1.krelpub
```

После ручной аутентификации всех трёх отпечатков и выбора исходной версии (здесь 0.8.0 / №8), на клиенте:
```sh
target/debug/kryptolith-update init trust.sqlite client 0.8.0 8 author1.krelpub author2.krelpub author3.krelpub
target/debug/kryptolith-update status trust.sqlite
```
Для сервера используйте отдельное состояние и роль server. В подготовленной доверенной сборке (пример следующего номера/версии):
```sh
python3 scripts/package_release.py bundle target/debug payload client linux
ISSUED=$(date -u +%s)
EXPIRES=$((ISSUED + 7 * 86400))
target/debug/kryptolith-update prepare payload release.kmanifest client-linux-x86_64 0.9.0 9 "$ISSUED" "$EXPIRES"
# На своих независимых машинах два разных подписанта сверяют состав релиза:
target/debug/kryptolith-update sign release.kmanifest payload author1.krelkey author1.krsig
target/debug/kryptolith-update sign release.kmanifest payload author2.krelkey author2.krsig
```

На клиенте проверяются точные исходные файлы и затем при явном действии создаётся новый каталог. Состояние принимается только после успешной проверки копий и записи метаданных:
```sh
target/debug/kryptolith-update check trust.sqlite release.kmanifest payload author1.krsig author2.krsig
target/debug/kryptolith-update stage trust.sqlite release.kmanifest payload staged-0.9.0 author1.krsig author2.krsig
target/debug/kryptolith-update verify-staged trust.sqlite staged-0.9.0
```
Для реального релиза не присваивайте гипотетическую версию 0.9.0 бинарникам 0.8.0: команды выше лишь демонстрируют формат и лабораторную процедуру. Сверяйте версию, целевую архитектуру, зависимости и происхождение сборки вручную; издатель отвечает за корректную маркировку. Staging-каталог не является установкой. Повторное принятие той же версии/номера запрещено. После неопределённого результата проверьте status и verify-staged, не повторяйте вслепую.

Qt Update Center:
```sh
python3 apps/studio-qt/update_center.py --sdk target/debug/libkryptolith_sdk.so
```
Для Windows используйте соответствующий SDK DLL и бинарники .exe. Центр проверяет состояние доверия, релиз, показывает список файлов и хэши, позволяет подготовить отдельный staging-каталог с явным подтверждением. Создание ключей и trust-state только в CLI. Требуются прежние Qt-зависимости.

**Воспроизводимость.** См. [release build recipe](docs/update-v1.md#reproducibility). Манифест детерминирован при одинаковых payload, target, версии, номере и времени. Скрипты дают фиксированный SOURCE_DATE_EPOCH, locked Rust-зависимости, remap путей, формируют точный плоский комплект и сравнивают SHA-256 каждого файла. Результат конкретных двукратных сборок не означает универсальную побайтовую воспроизводимость на разных ОС/компиляторах.

Это компактный лабораторный протокол, не реализация TUF. Нет удалённого репозитория обновлений, root-ротации, безопасного системного clock/счётчика, аппаратной защиты trust-state, защиты от полного отката локального состояния и автоматической установки. См. [формат/модель угроз](docs/update-v1.md).

## v0.7: Key Management Service (KMS)

Managed-сервер теперь хранит ключи в трёх уровнях: отдельный **root key → KEK версии → DEK каждого контейнера**. Ротация KEK переупаковывает DEK в одной транзакции SQLite. Данные в существующих контейнерах, их идентификаторы, исходники, права доступа и Offline-формат не меняются. Корневой ключ не ротируется. Старые KEK остаются в БД в зашифрованном виде; это не отзыв уже раскрытого ключа.

Новые независимые учётные записи KMS: operator (статус, ротация) и auditor (статус, проверка журнала). Обычный токен пользователя не имеет права KMS, а токен KMS не выдаёт DEK. Администрирование ролей и резервных копий оставлено локальной CLI оператора хранилища.

**Миграция v0.3–v0.6:** обязательно остановите ВСЕ старые экземпляры сервера. Не открывайте старое хранилище одновременно старым и новым сервером. Создайте и проверьте резервную копию, затем выполните явную миграцию командой v0.7. Не используйте для эксперимента единственную копию хранилища.

```sh
# После сборки, из директории проекта, для тестового хранилища
target/debug/kryptolith-server kms-backup vault.sqlite vault.key vault.kbackup
target/debug/kryptolith-server kms-restore vault.kbackup recovery-check
# После проверки восстановления и остановки старого сервера:
target/debug/kryptolith-server kms-upgrade vault.sqlite vault.key
# Для нового init миграция уже выполнена.
target/debug/kryptolith-server kms-admin-add vault.sqlite vault.key ops operator
target/debug/kryptolith-server kms-admin-add vault.sqlite vault.key review auditor
# После запуска локального TLS-сервера:
target/debug/kryptolith-kms status https://localhost:8443 ca.pem
target/debug/kryptolith-kms rotate https://localhost:8443 ca.pem 1
target/debug/kryptolith-kms audit https://localhost:8443 ca.pem
```

Токены выдаются локально один раз и вводятся интерактивно; выбирайте отдельную учётную запись для каждого администратора. Число 1 в команде rotate — ожидаемая текущая версия (возьмите из status). После ошибки или тайм-аута снова проверьте статус, не повторяйте ротацию вслепую. Windows: соответствующие бинарники .exe.

Отдельная Qt 6 консоль (после установки зависимостей Studio):
```sh
python3 apps/studio-qt/kms_console.py --sdk target/debug/libkryptolith_sdk.so
```
На Windows передайте путь к kryptolith_sdk.dll. GUI использует отдельный ABI Rust, показывает версии KEK, общее количество контейнеров, роль и проверенный сервером журнал. Ротация требует подтверждения. Токен запрашивается для каждой операции.

**Резервная копия:** .kbackup содержит согласованный снимок SQLite и root key в аутентифицированном зашифрованном потоке, защищённом отдельной парольной фразой. Восстановление только в новую директорию, включая старое состояние авторизаций/отзывов. Контейнеры, TLS-ключи, сертификаты, issuer/device keys и пароли не включены, сохраняйте их отдельно. Снимок и локальный root — особо чувствительные данные. Нет HSM, защиты от полного rollback, удалённого KMS или независимого внешнего журнала; лимиты 10 000 объектов, 256 версий, 100 000 событий, 64 MiB БД для снимка. См. [KMS v1](docs/kms-v1.md).

## Сборка

Rust stable: https://rustup.rs/ . Для Linux нужны C toolchain и make, для Windows — Rust MSVC и Visual Studio Build Tools (Desktop development with C++). Используйте отдельную личную директорию с ограниченными правами на своём ПК. Версии зависимостей закреплены в Cargo.lock.

```sh
cargo build --locked --workspace
cargo test --locked --workspace
```

Linux: бинарники `target/debug/kryptolith`, `target/debug/kryptolith-server`, библиотека `target/debug/libkryptolith_sdk.so`.
Windows: `target\debug\kryptolith.exe`, `target\debug\kryptolith-server.exe`, библиотека `target\debug\kryptolith_sdk.dll`.
Для оптимизированной сборки используйте флаг `--release` и замените `debug` на `release`; Проверенное окружение и результаты Release см. TEST_REPORT.md.

### Offline

```powershell
.\target\debug\kryptolith.exe encrypt test.bin test.bin.krypt
.\target\debug\kryptolith.exe decrypt test.bin.krypt restored.bin
```

Пароль вводится в терминале без отображения. При шифровании CLI требует 12 символов минимум, но выбирайте более длинную уникальную случайную парольную фразу. Не передавайте пароль в аргументах. Без резервной копии и пароля восстановление невозможно.


### Studio Qt 6

GUI реализован на официальных Python-привязках Qt 6 (PySide6 Essentials); криптография остаётся в Rust. Python 3.10+ (проверен Python 3.12), рекомендуем виртуальную среду. Из корня проекта после Rust-сборки:

Windows (PowerShell):

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r apps/studio-qt/requirements.txt
.\.venv\Scripts\python.exe apps/studio-qt/studio.py --sdk target/debug/kryptolith_sdk.dll
```

Linux:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r apps/studio-qt/requirements.txt
.venv/bin/python apps/studio-qt/studio.py --sdk target/debug/libkryptolith_sdk.so
```

- **Файлы**: выбрать Offline/Managed, шифрование/расшифрование, исходный файл и новый путь результата. Offline шифрует по паролю с подтверждением. Managed запрашивает токен пользователя.
- **Сервер**: использовать адрес локального сервера и путь CA (сертификат, не приватный ключ); проверить подключение токеном. В процессе сохраняются только адрес/путь, секреты вводятся для каждой операции.
- **Управление доступом**: явно выбрать Managed-контейнер, получателя и операцию grant/revoke/commit; подтвердить действие. Для аварийного отзыва по известному ID используется отдельная команда в GUI. Отзыв не действует на уже полученные копии.
- GUI выполняет синхронные Rust-операции в QThread. Индикатор показывает занятость, а не процент. Принудительной отмены в v0.9 нет; закрытие окна во время операции блокируется. История — только текущий сеанс GUI, не серверный защищённый аудит.
- SDK C ABI v1 проверяет версии и передаёт только ограниченные поля/статус, не возвращает DEK. Пароли не передаются в аргументах процессов; буфер Python и копия Rust очищаются best effort, но Qt/Python и системные компоненты могут создавать дополнительные копии в памяти.
- Системные зависимости Qt/PySide6 имеют свои лицензии (LGPLv3/GPLv3/коммерческие варианты), не включены в исходный архив; собственный код Kryptolith — Apache-2.0.

### Managed: локальная TLS-лаборатория

Требуется OpenSSL (для локального экспериментального CA). Ниже команды для Linux/bash; в PowerShell используйте те же аргументы OpenSSL и путь к соответствующим .exe. Не используйте эту CA за пределами личной лаборатории. Храните CA key, TLS key и vault KEK отдельно от распространяемых контейнеров. Не добавляйте CA в общесистемное хранилище; передайте только сертификат CA клиенту. Не публикуйте порты сервера, токены или секретные файлы.

Создайте тестовый CA и сертификат сервера в новой приватной директории. Пример для локальных тестов (на Linux `umask 077`, на Windows ограничьте ACL папки):

```sh
umask 077
mkdir lab
cd lab
openssl req -x509 -newkey rsa:2048 -nodes -days 7 -subj "/CN=Kryptolith local test CA" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout ca.key -out ca.pem
openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" -keyout tls.key -out server.csr
printf 'basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature\n' > extensions.cnf
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 7 -extfile extensions.cnf -out server.pem
../target/debug/kryptolith-server init vault.sqlite vault.key
../target/debug/kryptolith-server add-user vault.sqlite vault.key alice
../target/debug/kryptolith-server add-user vault.sqlite vault.key bob
../target/debug/kryptolith-server serve vault.sqlite vault.key server.pem tls.key 127.0.0.1:8443
```

При `add-user` оператор получает уникальный токен пользователя единожды. Сохраните его приватно и вводите по запросу клиента. Не вставляйте секреты в историю команд. При потере токена локальный оператор может выполнить `rotate-token vault.sqlite vault.key alice`; старый токен перестаёт авторизовывать новые запросы.

В другом терминале из директории lab создайте отдельный неважный тестовый файл, затем:

```sh
printf 'Kryptolith local test\n' > test.txt
../target/debug/kryptolith managed-encrypt https://127.0.0.1:8443 ca.pem test.txt test.krypt
../target/debug/kryptolith managed-decrypt https://127.0.0.1:8443 ca.pem test.krypt alice.txt
../target/debug/kryptolith grant https://127.0.0.1:8443 ca.pem test.krypt bob
../target/debug/kryptolith managed-decrypt https://127.0.0.1:8443 ca.pem test.krypt bob.txt
../target/debug/kryptolith revoke https://127.0.0.1:8443 ca.pem test.krypt bob
```

Используйте токен alice при создании/выдаче/отзыве. Токен bob используется только для его расшифрования. После отзыва новый запрос bob должен быть отклонён, но файл bob.txt, если уже получен, останется у него. Владелец alice не теряет доступ. Если commit не подтверждён, контейнер сохраняется как Pending с доступом владельца, а клиент выводит ID. Владелец может повторить `commit <origin> <ca> <container>`. Команды grant/revoke/commit проверяют целостность выбранного контейнера перед изменением прав. Если локальный контейнер утрачен, а его ID известен, владелец может явно вызвать `revoke-id <origin> <ca> <container-id-hex> <user>` (сервер проверит его полномочия).

**Резервирование:** выключите лабораторный сервер перед резервным копированием. Копируйте согласованную базу и KEK в независимые защищённые места; проверьте восстановление на отдельной лаборатории. Не удаляйте KEK и БД. Init создаёт два новых файла; если инициализация прервана, не перезаписывайте потенциально существующие данные, используйте новые пути после проверки.

## v0.5: цифровая подпись и лицензии

В Studio появился раздел «Подпись и лицензии». Он создаёт защищённый ключ издателя,
открытый ключ, отдельные манифесты и Offline/Online-лицензии и проверяет их через Rust.
Администрирование регистрации/отзыва Online-лицензий остаётся в локальном CLI сервера.
Новый бинарник: `target/debug/kryptolith-sign` (Windows: `kryptolith-sign.exe`).
Команды ниже для Linux; в PowerShell используйте путь к .exe.

### Подписать и проверить один тестовый файл

```sh
printf 'Kryptolith signing test\n' > sample.txt
target/debug/kryptolith-sign keygen issuer.kkey
target/debug/kryptolith-sign public issuer.kkey issuer.kpub
target/debug/kryptolith-sign sign sample.txt issuer.kkey sample.ksig
target/debug/kryptolith-sign verify sample.txt sample.ksig issuer.kpub
```

`.kkey` — приватный seed Ed25519 в зашифрованном виде (Argon2id + XChaCha20-Poly1305).
`.kpub` — открытый ключ; распространяйте только через доверенный канал.
`.ksig` — отдельная подпись размера и SHA-256 файла. Оригинал не изменяется.
Пароли вводятся по запросу, не в аргументах. Не храните ключ издателя в клиенте.
Это не Authenticode/системная подпись Windows и не автоматическое исполнение.

### Offline-лицензия (срок 1–366 дней)

```sh
target/debug/kryptolith-sign issue-offline issuer.kkey demo.klic demo-app alice 30
target/debug/kryptolith-sign verify-offline demo.klic issuer.kpub demo-app alice
```

Продукт и пользователь задаются политикой приложения, открытый ключ должен быть доверенным.
Offline не аутентифицирует пользователя по имени и полагается на локальные часы;
удалённый отзыв до истечения срока не предусмотрен.

### Online-лицензия

Используйте лабораторию Managed из предыдущего раздела (существующий пользователь alice).
Команды из корня проекта, пути документов при необходимости измените. Получите ID сервера:

```sh
target/debug/kryptolith-server identity lab/vault.sqlite lab/vault.key
```

Подставьте фактический ID (32 hex) в команду выдачи:

```sh
target/debug/kryptolith-sign issue-online issuer.kkey online.klic demo-app alice 30 SERVER_ID
target/debug/kryptolith-server license-register lab/vault.sqlite lab/vault.key online.klic issuer.kpub
target/debug/kryptolith-sign verify-online online.klic issuer.kpub demo-app alice https://127.0.0.1:8443 lab/ca.pem
```

При проверке вводится токен alice. Регистрация выводит ID лицензии. Для отзыва
подставьте фактический ID (32 hex):

```sh
target/debug/kryptolith-server license-revoke lab/vault.sqlite lab/vault.key LICENSE_ID
```

После отзыва новый запрос отклоняется. Online не становится Offline при ошибке сети.
Продление — выпуск и регистрация новой лицензии с новым ID; старая может быть отозвана.
Существующий vault получает дополнительную таблицу licenses при открытии с верным KEK;
сделайте резервную копию и сначала проверьте на тестовой копии.

### SDK интеграции

В Rust используйте `kryptolith_integrity::verify_offline_license` либо
`ManagedClient::verify_online_license`. Проверка подписанных полей сама по себе
не разрешает Online-доступ. В C используйте новый независимый ABI через
`kryptolith_signing_run`; прежние функции ABI v1 сохранены. Пример:

```sh
cc -std=c11 -I crates/kryptolith-sdk/include examples/verify_license.c \
  -L target/debug -lkryptolith_sdk -Wl,-rpath,"$PWD/target/debug" -o verify_license
./verify_license demo.klic issuer.kpub demo-app alice
```

См. [спецификацию форматов и модели доверия](docs/integrity-license-v1.md).
Проверяйте файлы по доверенному ключу. Не принимайте ожидаемый продукт/пользователя из
самой лицензии. Защита подписей не делает локальный проверяющий код неизменяемым.

## v0.6: идентификация устройств

Опциональная привязка новой лицензии KLTLIC02 к криптографическому ID устройства,
отдельные команды и новый раздел «Устройства» в Studio. Старый формат KLTLIC01
сохранён. Проверка привязанной лицензии требует подтверждения владения ключом.
Сервер не подтверждает происхождение ключа из TPM: без attestation это невозможно.
Программный ключ можно скопировать. Не использовать это как аппаратную аттестацию.

### Программный режим для воспроизводимой лаборатории

Используйте тестовый ключ издателя issuer.kkey и доверенный issuer.kpub из v0.5.
Новый бинарник `kryptolith-device` (Windows .exe). Пример из корня проекта:

```sh
target/debug/kryptolith-device keygen lab-device.kdkey
target/debug/kryptolith-device export software lab-device.kdkey lab-device.kdev
target/debug/kryptolith-device issue-offline issuer.kkey lab-device.kdev bound.klic demo-app alice 30
target/debug/kryptolith-device verify-offline bound.klic issuer.kpub demo-app alice software lab-device.kdkey
```

ID устройства — SHA-256 открытого ключа в каноническом формате .kdev,
а не набор серийных номеров. Копии .kdkey и пароль могут воспроизвести ID.
Храните отдельно ключ издателя, устройство и пользовательские токены.

### Аппаратные провайдеры (экспериментальные, реальный TPM не проверен)

Windows: CNG Microsoft Platform Crypto Provider (ECDSA P-256, ключ пользователя,
без флага overwrite, без экспорта закрытого ключа). Требуется совместимый TPM.
На Windows в PowerShell:

```powershell
.\target\debug\kryptolith-device.exe windows-create kryptolith-lab-device
.\target\debug\kryptolith-device.exe export windows-tpm kryptolith-lab-device lab-device.kdev
```

Для проверки используйте provider windows-tpm и то же имя ключа вместо software.
Создаётся именованный ключ в ОС; не используйте ключи других приложений. При отказе
после финализации ключ может остаться в KSP; проверяйте его штатными средствами.
Интеграция проверена статически на Linux против деклараций windows-sys, **не**
собрана и не запущена на Windows.

Linux: требуется уже подготовленный доступный контекст TPM P-256, /dev/tpmrm0,
tpm2-tools и OpenSSL (пути /usr/bin). Только открытие и подпись через существующий
контекст; Kryptolith не настраивает и не очищает TPM.

```sh
target/debug/kryptolith-device export linux-tpm /path/to/your-device.ctx lab-device.kdev
```

Замените путь собственным тестовым контекстом. При проверке выбирайте linux-tpm и
тот же контекст. Не передавайте пароль в аргументах. Не поддерживается автоматическое
создание Linux TPM-ключа, restricted signing keys могут требовать дополнительную
настройку; при ошибке нет автоматического перехода на software.
Ни один аппаратный провайдер не был запущен на настоящем TPM в этой среде.

### Online с устройством

Сначала зарегистрируйте публичный ключ у локального администратора в существующей
TLS-лаборатории (пользователь alice должен существовать). Затем получите server ID:

```sh
target/debug/kryptolith-server device-register lab/vault.sqlite lab/vault.key alice lab-device.kdev
target/debug/kryptolith-server identity lab/vault.sqlite lab/vault.key
```

Подставьте фактический SERVER_ID и выполните:

```sh
target/debug/kryptolith-device issue-online issuer.kkey lab-device.kdev bound-online.klic demo-app alice 30 SERVER_ID
target/debug/kryptolith-server license-register lab/vault.sqlite lab/vault.key bound-online.klic issuer.kpub
target/debug/kryptolith-device verify-online bound-online.klic issuer.kpub demo-app alice software lab-device.kdkey https://127.0.0.1:8443 lab/ca.pem
```

Для TPM выберите соответствующий provider и locator. Для software пароль устройства
и токен пользователя вводятся отдельно. Онлайн-проверка подписывает одноразовый
запрос сервера (60 секунд), затем сервер проверяет статус, субъект и подпись.
Нет автоматического Offline fallback.

```sh
target/debug/kryptolith-server device-list lab/vault.sqlite lab/vault.key
target/debug/kryptolith-server device-revoke lab/vault.sqlite lab/vault.key DEVICE_ID
```

Подставьте фактический 64-символьный hex ID. Отзыв постоянен и влияет на все будущие
Online-проверки с этим устройством. Offline-выданные документы так не отзываются.
Регистрация/отзыв выполняются локальным CLI, а Studio выполняет клиентский цикл.
Новая таблица для bound licenses изолирована от legacy v1. Миграция добавляет таблицы:
сделайте резерв DB+KEK и сначала используйте тестовую копию.

Интеграция: `verify_bound_offline` в kryptolith-integrity,
`ManagedClient::verify_bound_online` в kryptolith-protocol. Новый device ABI v1
в заголовке kryptolith.h; пример `examples/device_verify.c`.
См. [спецификацию Device v1](docs/device-v1.md).

## Архитектура
- `kryptolith-format`: двоичный парсер Offline (147 байт) и Managed (74 байта).
- `kryptolith-crypto`: libsodium Secretstream, XChaCha20-Poly1305, RustCrypto Argon2id.
- `kryptolith-core`: обработка потоков, временный файл, публикация без перезаписи и интерфейс ManagedKeyProvider.
- `kryptolith-protocol`: TLS-only client, доверенный CA и ID сервера, запрет redirects/proxy.
- `kryptolith-server`: Axum, rustls TLS 1.3 (classical ring), SQLite, отдельный KEK; индивидуальные токены, права владельца, выдача/отзыв доступа, журнал успешных операций.
- `kryptolith-cli`: явный выбор режима без автоматического fallback.
- `kryptolith-device`: канонические публичные ключи, опциональные аппаратные провайдеры, proof of possession.
- `kryptolith-integrity`: подпись Ed25519, защищённый seed, SHA-256, лицензии.
- `kryptolith-sdk`: существующий C ABI v1 плюс отдельный signing ABI v1. Заголовок C — crates/kryptolith-sdk/include/kryptolith.h.
- `apps/studio-qt`: Qt Widgets (PySide6), фоновые задания и локальная история сеанса.
- `docs/container-v1.md`: Offline спецификация; `docs/managed-v1.md`: Managed расширение.
- `tests/managed_smoke.py`: воспроизводимый локальный сквозной тест с синтетическими данными и временным CA (Linux, OpenSSL, Python + pexpect).
- `tests/studio_smoke.py`: реальные кнопки Qt + SDK + локальный сервер, синтетические данные. Запуск: QT_QPA_PLATFORM=offscreen python3 tests/studio_smoke.py target/debug.

## Ограничения
- PostgreSQL, OIDC, удалённое развёртывание, HSM и автоматическое удалённое распространение обновлений остаются отдельными этапами. SQLite и локальное provisioning были выбраны для самостоятельной лаборатории v0.3; они сохранены в v0.9.
- Нет PQ TLS, production IdP/MFA, полноценного rate-limit, ротации KEK, защищённого от владельца журнала, восстановления автоматически, аудита безопасности, fuzzing и проверенной Windows-сборки.
- Политики и метаданные сервера в доверенном SQLite. Компрометация сервера/KEK или привилегированный доступ к машине клиента могут раскрыть ключи/данные. Очистка отдельных буферов best effort.
- Открытый временный файл во время расшифрования публикуется только после проверки полного потока. Возможен остаток при жёстком сбое. В Windows права доступа зависят от ACL каталога. Публикация без перезаписи не полностью атомарна на всех файловых системах.
- Не защищает от конкурентной подмены путей на полностью скомпрометированной локальной машине. Не модифицируйте исходник во время операции. Имена исходников — UTF-8 до 255 байт (без разделителей путей/управляющих символов).
- Нет удалённой аппаратной аттестации TPM, проверенного TPM runtime, защищённых часов, нативной системной подписи, доверенного каталога ключей издателей или ротации ключей; оператор выбирает доверенный ключ.
- EXE/DLL/ELF — данные; никакого автоматического исполнения или сокрытия кода от инструментов анализа. Сервер не принимает содержимое файлов.
- Apache-2.0 для нашего кода, зависимости имеют собственные лицензии.

