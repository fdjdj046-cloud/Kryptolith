# Kryptolith 1.0.0 — Research Release

Первый полный исследовательский выпуск Kryptolith: открытое Rust-ядро, Qt 6 Studio, CLI и SDK для Windows/Linux. Включает Offline и локальный Managed, проверку целостности и подписей, лицензии, авторизацию устройства, KMS, резервное копирование/восстановление и проверку подписанных обновлений без автоматического запуска.

## Перед выпуском
- Устранены обнаруженные в RC1 уязвимые версии зависимостей ZIP и SQLite: libsodium-sys-stable 1.24.8, zip 9.10.0, rusqlite 0.41.1 / libsqlite3-sys 0.39.1.
- Обновлён zeroize до 1.9.2; вместо неподдерживаемого rustls-pemfile используется rustls-pki-types.
- Исправлен состав системных зависимостей Qt в CI для Linux.
- Условие публикации: все проверки CI успешно пройдены (Rust-тесты и release-сборки Windows/Linux, Linux интеграционные тесты, побайтовое сравнение независимых сборок, RustSec).

## Установка
Скачайте архив исходного кода или клонируйте репозиторий; используйте Rust 1.100.1, Cargo.lock и Qt-зависимости из requirements.txt.

- [Подробное руководство (RU)](https://github.com/fdjdj046-cloud/Kryptolith/blob/v1.0.0/docs/USAGE_RU.md)
- [Сборка и проверка](https://github.com/fdjdj046-cloud/Kryptolith/blob/v1.0.0/docs/releasing-rc1.md)
- [Политика безопасности](https://github.com/fdjdj046-cloud/Kryptolith/blob/v1.0.0/SECURITY.md)
- [Проверки GitHub Actions](https://github.com/fdjdj046-cloud/Kryptolith/actions)

## Ограничения
Экспериментальный исходный релиз Apache-2.0, не независимый аудит и не production-ready. Managed слушает только loopback. Не использовать единственную копию ценных файлов. Физические TPM/HSM, Windows аппаратный backend, GUI на Windows, полный binary SBOM и независимый аудит не подтверждены. Отзыв доступа не удаляет ранее выданные plaintext/ключи. Нет гарантии защиты от реверса или привилегированного хоста.

Отдельные бинарные дистрибутивы и доверенный пороговый пакет обновления не публикуются: настоящие ключи подписантов не настроены. GitHub предоставляет архивы исходного кода.
