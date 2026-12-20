# Kryptolith v1.0.0 — бинарные дистрибутивы

Экспериментальный исследовательский релиз, Apache-2.0. Дистрибутивы содержат
нативные программы и SDK, а клиент — исходники Qt-интерфейса. Python и PySide6
устанавливаются отдельно. Нет автоматического установщика или фонового запуска.

## 1. Проверка подписи до распаковки

Скачайте архив с официальной [страницы релиза](https://github.com/fdjdj046-cloud/Kryptolith/releases/tag/v1.0.0).
Установите актуальный GitHub CLI из официального источника <https://cli.github.com/>.
Для Windows замените имя архива согласно выбранному Client/Server.

```sh
gh attestation verify Kryptolith-v1.0.0-linux-x86_64-client.tar.gz --repo fdjdj046-cloud/Kryptolith --signer-workflow fdjdj046-cloud/Kryptolith/.github/workflows/binary-release.yml
```

Команда должна успешно проверить подписанную provenance-аттестацию Sigstore,
которая связывает точные байты с рабочим процессом указанного репозитория.
Проверяйте также отдельные EXE, DLL, ELF и SO аналогичной командой после распаковки.
При ошибке не запускайте файлы. Подпись происхождения не является аудитом кода
и не заменяет Authenticode или Windows SmartScreen; PE-файлы не имеют
встроенной Authenticode-подписи. Не отключайте защитные функции ОС.

`SOURCE_COMMIT.txt` указывает неизменённый исходный коммит тега и отдельный
коммит workflow упаковки. В `SHA256SUMS.txt` перечислены хеши всех остальных
файлов пакета. В файле SBOM — инвентаризация зависимостей исходного кода, не
полный binary SBOM. `third-party-notices/` содержит собранные лицензионные
уведомления Cargo и нативных зависимостей.

## 2. Запуск Linux x64 (сборка на Ubuntu 24.04)

Распакуйте архив в новый каталог. Сохраните структуру каталогов.

```sh
tar -xzf Kryptolith-v1.0.0-linux-x86_64-client.tar.gz
cd Kryptolith-v1.0.0-linux-x86_64-client
sha256sum -c SHA256SUMS.txt
cd bin
./kryptolith --help
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python studio.py --sdk ./libkryptolith_sdk.so
```

Для Qt на Ubuntu 24.04 могут понадобиться `libegl1 libgl1 libxkbcommon0
libxcb-cursor0 libdbus-1-3 libfontconfig1 libfreetype6 libx11-6 libxcb1`.
Поддержка других дистрибутивов, версий glibc и ARM не подтверждена.
В серверном архиве из каталога bin: `./kryptolith-server --help`.

## 3. Запуск Windows x64 (PowerShell)

Распакуйте ZIP в новый каталог с сохранением структуры. При необходимости
установите официальный Microsoft Visual C++ Redistributable x64.
Установите Python 3.12 x64 для Qt-интерфейса.

```powershell
Expand-Archive Kryptolith-v1.0.0-windows-x86_64-client.zip
cd Kryptolith-v1.0.0-windows-x86_64-client\Kryptolith-v1.0.0-windows-x86_64-client\bin
.\kryptolith.exe --help
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe studio.py --sdk .\kryptolith_sdk.dll
```

В серверном архиве из каталога bin: `.\kryptolith-server.exe --help`.
Для проверки хеша отдельного файла используйте
`Get-FileHash .\kryptolith.exe -Algorithm SHA256` и сравните с SHA256SUMS.txt.

## 4. Что дальше

Подробные сценарии Offline, Managed, лицензии, KMS, восстановление и SDK —
в USAGE_RU.md; в примерах с target/release замените путь на bin распакованного
пакета. Managed-сервер по-прежнему только loopback. Установите OpenSSL из
доверенного источника для локального TLS-стенда.

Не используй единственную копию ценных файлов. Реальные TPM/HSM и независимый
аудит не подтверждены. Windows не имеет аппаратного Root Provider.
Публикация аттестаций GitHub не является пороговой подписью внутреннего
формата Kryptolith Secure Update: нужны независимо контролируемые ключи
доверенных подписантов.
