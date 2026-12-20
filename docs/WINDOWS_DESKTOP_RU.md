# Kryptolith Studio 1.0.0 — Windows Desktop

1. Скачайте подписанный архив **Kryptolith-v1.0.0-windows-x86_64-desktop.zip**
   с [GitHub Releases](https://github.com/fdjdj046-cloud/Kryptolith/releases/tag/v1.0.0).
2. Проверьте происхождение архива актуальным GitHub CLI:
   ```powershell
   gh attestation verify Kryptolith-v1.0.0-windows-x86_64-desktop.zip --repo fdjdj046-cloud/Kryptolith --signer-workflow fdjdj046-cloud/Kryptolith/.github/workflows/windows-desktop.yml
   ```
3. Полностью распакуйте архив в новый каталог. Запустите **Kryptolith.exe** в корне.
   Python и PySide6 уже входят в пакет; отдельно устанавливать их не надо.
   Не переносите только EXE: папки app и bin нужны для работы.
4. В меню «Инструменты» доступны KMS, проверка обновлений и журнал запуска.

## Если не запускается

Загрузчик выводит сообщение об отсутствующем/недоступном компоненте либо
ненулевом коде завершения GUI. Журнал доступен в
`%LOCALAPPDATA%\Kryptolith\logs\startup-*.log`. Скопируйте текст ошибки,
не отправляйте пароли, токены, ключи или зашифрованные файлы. Журнал может
содержать локальные пути. Если сам EXE повреждён или запуск блокирует ОС,
он физически не сможет показать диалог; проверьте подпись и распакуйте архив
заново из доверенного источника. Не отключайте средства защиты ОС.

Для диагностики в PowerShell есть неинтерактивный self-test:

```powershell
$p = Start-Process .\Kryptolith.exe -ArgumentList '--self-test' -PassThru -Wait
$p.ExitCode
```

Код 0 означает, что загрузились GUI, значок, Rust SDK, окна KMS и Update.
Ненулевой код — смотрите журнал.

## Состав

- Kryptolith.exe: нативный главный Windows-загрузчик с оригинальной иконкой.
- app: динамический GUI runtime (CPython, PySide6, Qt и отдельные DLL).
- bin: ранее подписанные CLI и Rust SDK Kryptolith.
- SHA256SUMS.txt: контрольные суммы всех остальных файлов нового пакета.
- third-party-notices: уведомления зависимостей и ссылки на исходники.
- USAGE_RU.md: подробное руководство по возможностям ядра.
- CLI_AND_BUNDLE_RU.md: прежняя инструкция для отдельного CLI-пакета.

Qt/PySide6 распространяются отдельными динамическими библиотеками, их можно
заменять совместимыми версиями в отдельной копии пакета; изменённые файлы не
будут соответствовать исходному подписанному архиву. Подпись — Sigstore
provenance, не Authenticode. Пакет остаётся экспериментальным, Windows
x86-64; независимый аудит и физические TPM/HSM не подтверждены. Managed только
на loopback. Не используйте единственную копию ценных файлов.
